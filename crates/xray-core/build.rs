#![allow(clippy::disallowed_macros, clippy::print_stdout, clippy::print_stderr)] // build script cargo 协议：println!("cargo:...") 为强制机制
//! 构建身份注入（GH #567）：VCS revision/dirty + 实际 rustc 版本。
//!
//! - `XRAY_BUILD` 显式覆盖优先（dist 手工/发布注入，对应 Go `build` 变量手工注入）；
//! - 否则从 git（`rev-parse HEAD` + `status --porcelain --untracked-files=no`） 派生
//!   `<short-sha>[-dirty]`，不可用回退 `Custom`（对齐 Go `debug.ReadBuildInfo`）；
//! - 实际编译器版本取 `$RUSTC --version`，不再拿 package MSRV 冒充 rustc。

#[path = "../xray-app-version/src/build_identity.rs"]
mod build_identity;

use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=XRAY_BUILD");
    let build = match std::env::var("XRAY_BUILD") {
        Ok(v) if !v.is_empty() => v,
        _ => git_build_identity().unwrap_or_else(|| build_identity::build_identity(None, false)),
    };
    println!("cargo:rustc-env=XRAY_BUILD={build}");

    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    let rustc_version = Command::new(&rustc)
        .arg("--version")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        // 取不到真实 rustc 版本时明确标 MSRV，不冒充 rustc（GH #567）。
        .unwrap_or_else(|| format!("MSRV {}", env!("CARGO_PKG_RUST_VERSION")));
    println!("cargo:rustc-env=XRAY_RUSTC_VERSION={rustc_version}");
}

fn git_output(manifest_dir: &str, args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).current_dir(manifest_dir).output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn git_build_identity() -> Option<String> {
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").ok()?;
    let revision = git_output(&manifest_dir, &["rev-parse", "HEAD"])?;
    // 忽略 untracked：与 Go vcs stamping 只把已跟踪改动标为 vcs.modified 一致。
    let status = git_output(&manifest_dir, &["status", "--porcelain", "--untracked-files=no"])?;
    Some(build_identity::build_identity(Some(&revision), !status.is_empty()))
}
