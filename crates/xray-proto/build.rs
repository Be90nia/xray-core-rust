#![allow(clippy::disallowed_macros, clippy::print_stdout, clippy::print_stderr)] // build script cargo 协议：println!/eprintln!("cargo:...") 为强制机制
use std::path::{Path, PathBuf};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let manifest = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".into());
    let proto_dir: PathBuf = Path::new(&manifest).join("..").join("..").join("protos");

    let mut proto_files: Vec<PathBuf> = Vec::new();
    collect_protos(&proto_dir, &mut proto_files)?;
    proto_files.sort();

    // 先落 watch 清单再判空：发现退化到 0 个 proto 时清单也只该有目录行（不残留旧清单）。
    emit_watches(&proto_dir, &proto_files)?;

    if proto_files.is_empty() {
        eprintln!("cargo:warning=No .proto files found in {}", proto_dir.display());
        return Ok(());
    }

    let proto_paths: Vec<_> = proto_files.iter().map(|p| p.as_path()).collect();

    // 启用 grpc-client feature 时用 tonic-prost-build 生成消息类型 + gRPC client stub
    let is_grpc_client = std::env::var("CARGO_FEATURE_GRPC_CLIENT").is_ok();
    let is_grpc_server = std::env::var("CARGO_FEATURE_GRPC_SERVER").is_ok();

    if is_grpc_client || is_grpc_server {
        tonic_prost_build::configure()
            .build_server(is_grpc_server)
            .build_client(is_grpc_client)
            // FileDescriptorSet：gRPC server reflection（tonic-reflection）注册用。
            .file_descriptor_set_path(
                std::path::Path::new(&std::env::var("OUT_DIR").unwrap_or_default())
                    .join("xray_descriptor.bin"),
            )
            .compile_protos(&proto_paths, &[&proto_dir])?;
    } else {
        prost_build::Config::new().compile_protos(&proto_paths, &[&proto_dir])?;
    }

    Ok(())
}

fn collect_protos(dir: &Path, files: &mut Vec<PathBuf>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_protos(&path, files)?;
        } else if path.extension().is_some_and(|ext| ext == "proto") {
            files.push(path);
        }
    }
    Ok(())
}

/// 目录级 + 逐文件双保险：目录行兜住新增/删除（依赖 cargo 对目录的递归扫描与目录 mtime，
/// NTFS 上目录 mtime 更新可延迟到小时级——实测删除深层 proto 后 cargo 有时仍判 Fresh）；
/// 逐文件行把每个被编译的 proto 显式登记，不依赖目录扫描语义。
/// 清单同时落 OUT_DIR，供 tests/rerun_watch.rs 断言 watch 集合 == 递归发现集合。
fn emit_watches(
    proto_dir: &Path,
    proto_files: &[PathBuf],
) -> Result<(), Box<dyn std::error::Error>> {
    let mut lines = vec![format!("cargo:rerun-if-changed={}", proto_dir.display())];
    lines.extend(proto_files.iter().map(|p| format!("cargo:rerun-if-changed={}", p.display())));
    for line in &lines {
        println!("{line}");
    }
    let out_dir = std::env::var("OUT_DIR")?;
    std::fs::write(Path::new(&out_dir).join("rerun-if-changed.txt"), lines.join("\n"))?;
    Ok(())
}
