//! 锁定「每个递归发现的 proto 都被 cargo:rerun-if-changed 显式登记」。
//!
//! 只靠目录级 watch 时，覆盖依赖 cargo 对目录的递归扫描，且 NTFS 目录 mtime 更新可延迟到
//! 小时级（bd 26ff3 实测：删除深层 proto 后 cargo 有时仍判 Fresh）；逐文件登记不依赖目录
//! mtime，也不依赖 cargo 内部扫描语义。此处独立重走一遍递归发现（不复用 build.rs 的函数），
//! 断言 build.rs 实际写出的 watch 清单与之逐字相等——删掉逐文件发射、或 discovery 退化成
//! 只扫一层，测试都会红。
use std::path::{Path, PathBuf};

#[test]
fn every_discovered_proto_is_watched() {
    let proto_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..").join("protos");

    let mut expected: Vec<PathBuf> = Vec::new();
    let mut stack = vec![proto_dir.clone()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("protos/ 应可读") {
            let path = entry.expect("dirent 应可读").path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|ext| ext == "proto") {
                expected.push(path);
            }
        }
    }
    expected.sort();
    assert!(expected.len() > 1, "protos/ 递归发现失败：{} 个", expected.len());

    let raw = std::fs::read_to_string(Path::new(env!("OUT_DIR")).join("rerun-if-changed.txt"))
        .expect("build.rs 应把 watch 清单落 OUT_DIR/rerun-if-changed.txt");
    let mut emitted: Vec<String> = raw.lines().map(str::to_owned).collect();

    let dir_line = format!("cargo:rerun-if-changed={}", proto_dir.display());
    assert_eq!(emitted.first().map(String::as_str), Some(dir_line.as_str()), "缺目录级兜底 watch");
    emitted.remove(0);

    let expected_lines: Vec<String> =
        expected.iter().map(|p| format!("cargo:rerun-if-changed={}", p.display())).collect();
    assert_eq!(emitted, expected_lines, "watch 集合必须逐字等于递归发现的 proto 集合");

    let depth = proto_dir.components().count();
    assert!(
        expected.iter().any(|p| p.components().count() > depth + 2),
        "递归发现未深入子目录（最深 {} 层）",
        expected.iter().map(|p| p.components().count()).max().unwrap_or(0) - depth
    );
}
