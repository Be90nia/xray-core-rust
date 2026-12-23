//! Xray 版本信息，对应 Go `core/core.go` 的 `Version_x/y/z` + `Version()` +
//! `VersionStatement()`。
//!
//! Go 端 `init()` 用 `debug.ReadBuildInfo()` 从构建信息注入 commit short SHA
//! （dirty 时追加 `-dirty`，不可用回退 `Custom`）。Rust 端由 `build.rs` 采集
//! git 元数据经 `xray_app_version::build_identity` 派生并注入 `XRAY_BUILD`；
//! 显式 `XRAY_BUILD=abc1234 cargo build` 仍可覆盖。实际编译器版本由 build.rs
//! 调 `$RUSTC --version` 注入（不再用 package MSRV 冒充 rustc，GH #567）。

/// 主/次/修订号（`X.Y.Z`）的字面量唯一定义在 [`xray_common::version`]
/// （`xray-reality` 的 REALITY 版本头同源，bd 4w092 f），此处 re-export 保持
/// `crate::VERSION_*` 公开面不变。
pub use xray_common::version::{VERSION_X, VERSION_Y, VERSION_Z};

/// 内部代号。对应 Go `codename`。
pub const CODENAME: &str = "Xray, Penetrates Everything.";

/// 项目简介。对应 Go `intro`。
pub const INTRO: &str = "A unified platform for anti-censorship.";

/// 构建标识：`<git short SHA>[-dirty]` 或 `Custom`；`XRAY_BUILD` 显式覆盖优先。
/// 由 `build.rs` 注入（GH #567）。
pub const BUILD: &str = env!("XRAY_BUILD");

/// 实际构建编译器版本（`build.rs` 调 `$RUSTC --version` 注入，GH #567）。
pub const RUSTC_VERSION: &str = env!("XRAY_RUSTC_VERSION");

/// 返回形如 `"26.11.9"` 的版本字符串（实际值见 [`xray_common::version`]，此处只是形状示例）。
///
/// 对应 Go `Version()`。注意 Go 文档说明常规发布可省略 `.z`，本 Rust 端始终带 z，
/// 避免下游解析分支。
pub fn version() -> String {
    format!("{VERSION_X}.{VERSION_Y}.{VERSION_Z}")
}

/// 返回完整版本声明列表，每行一个元素。对应 Go `VersionStatement()`。
///
/// 第 0 项是单行版本摘要（`Xray <version> (<codename>) <build> (<rustc-version> <os>/<arch>)`），
/// 第 1 项是项目简介。下游打印版本时按行输出。
pub fn version_statement() -> Vec<String> {
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    vec![
        format!("Xray {} ({}) {} ({} {}/{})", version(), CODENAME, BUILD, RUSTC_VERSION, os, arch,),
        INTRO.to_string(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_string_format() {
        let v = version();
        assert_eq!(v, format!("{VERSION_X}.{VERSION_Y}.{VERSION_Z}"));
        // 三个点号分隔的数字。
        let parts: Vec<&str> = v.split('.').collect();
        assert_eq!(parts.len(), 3);
    }

    #[test]
    fn version_statement_contains_key_info() {
        let stmts = version_statement();
        assert_eq!(stmts.len(), 2);
        let head = &stmts[0];
        assert!(head.contains("Xray"));
        assert!(head.contains(&version()));
        assert!(head.contains(CODENAME));
        assert_eq!(stmts[1], INTRO);
    }

    #[test]
    fn build_identity_is_reported_in_statement() {
        let stmts = version_statement();
        assert!(stmts[0].contains(BUILD), "statement must carry build identity: {}", stmts[0]);
        assert!(!BUILD.is_empty());
        // VCS clean/dirty/Custom 的格式化逻辑由 xray-app-version::build_identity 单测覆盖；
        // 此处不锁死格式，`XRAY_BUILD` 显式覆盖（如 `dist-...`）也须可用。
    }

    #[test]
    fn rustc_version_is_actual_compiler_not_msrv_label() {
        let head = &version_statement()[0];
        assert!(head.contains(RUSTC_VERSION), "statement must carry compiler version: {head}");
        // 旧实现把 CARGO_PKG_RUST_VERSION（MSRV）标成 rustc；注入后不得再是裸 MSRV。
        let msrv = env!("CARGO_PKG_RUST_VERSION");
        assert!(
            !head.contains(&format!("rustc {msrv},")),
            "must not report package MSRV as rustc: {head}"
        );
    }

    #[test]
    fn version_constants_are_u8() {
        let _x: u8 = VERSION_X;
        let _y: u8 = VERSION_Y;
        let _z: u8 = VERSION_Z;
        // 版本号非零由常量类型系统与 CI 构建保证，运行时布尔常量断言按 lint 建议移除。
        let _ = (VERSION_X, VERSION_Y, VERSION_Z);
    }

    #[test]
    fn go_style_min_version_gate_passes() {
        // 对拍基准是 Go v26.11.9（CLAUDE.md §0）：Go 侧合法的 `"min": "26.10.17"`
        // 必须在本端版本门上通过（bd 5uhaj：本端版本低于 min ⇒ 同一份配置被拒启）。
        assert_eq!(version(), "26.11.9");
        // 旧基准 min（26.10.17）低于本端版本 ⇒ 满足（compare(min, core) = -1）。
        let cmp = xray_app_version::compare_versions("26.10.17", &version()).unwrap();
        assert_eq!(cmp, -1, "min=26.10.17 低于本端版本 ⇒ 应满足");
        // 当前基准 min 与本端相等 ⇒ 满足。
        let cmp = xray_app_version::compare_versions("26.11.9", &version()).unwrap();
        assert_eq!(cmp, 0, "min=26.11.9 与本端版本应相等");
        // 更高要求仍应被拒。
        let cmp = xray_app_version::compare_versions("26.11.10", &version()).unwrap();
        assert_eq!(cmp, 1, "min=26.11.10 应判为不满足");
    }
}
