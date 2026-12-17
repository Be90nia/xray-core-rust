//! 构建身份（VCS revision + dirty 状态）格式化（GH #567）。
//!
//! 对齐 Go `core/core.go::init`：从构建信息取 `vcs.revision` 前 7 位，
//! `vcs.modified=true` 且取到 revision 时追加 `-dirty`；revision 缺失或
//! 短于 7 位回退 `"Custom"`（dirty 不单独产生 `-dirty`）。
//!
//! 纯函数：`xray-core/build.rs` 采集 git 元数据后经 [`build_identity`] 格式化，
//! 单测覆盖 clean / dirty / unavailable 三态。

/// 把 VCS 元数据格式化成版本声明里的 build identity。
///
/// - `revision = Some(rev)` 且前 7 字节是完整字符边界 → `rev[..7]`， `dirty = true` 时追加
///   `-dirty`。
/// - 其余（无 VCS / revision 过短或非 ASCII 边界）一律 `"Custom"`。
#[must_use]
pub fn build_identity(revision: Option<&str>, dirty: bool) -> String {
    match revision.and_then(|rev| rev.get(..7)) {
        Some(short) if dirty => format!("{short}-dirty"),
        Some(short) => short.to_string(),
        None => "Custom".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_vcs_reports_short_revision() {
        assert_eq!(build_identity(Some("ca2902576ee0a846"), false), "ca29025");
    }

    #[test]
    fn dirty_vcs_appends_dirty_suffix() {
        assert_eq!(build_identity(Some("ca2902576ee0a846"), true), "ca29025-dirty");
    }

    #[test]
    fn unavailable_vcs_reports_custom() {
        assert_eq!(build_identity(None, false), "Custom");
        assert_eq!(build_identity(None, true), "Custom");
        assert_eq!(build_identity(Some(""), true), "Custom");
    }

    #[test]
    fn short_or_non_ascii_boundary_revision_reports_custom() {
        assert_eq!(build_identity(Some("abc123"), true), "Custom");
        assert_eq!(build_identity(Some("abc1234"), true), "abc1234-dirty");
        // 7 字节切在 UTF-8 字符中间 → 不 panic，回退 Custom。
        assert_eq!(build_identity(Some("ééééé"), false), "Custom");
    }
}
