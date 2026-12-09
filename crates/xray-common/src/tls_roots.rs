//! 默认客户端信任根：对齐 Go `tls.Config{RootCAs: nil}` 的平台系统根池（GH #346）。
//!
//! Go 在 `RootCAs == nil` 时用 `x509.SystemCertPool()`（Windows/macOS 读 OS 信任库，
//! Linux 读发行版证书目录）。本仓此前多处生产 TLS 客户端（xray-tls 默认 config、
//! Router webhook、Geodata 下载器）只装 `webpki-roots`（Mozilla 捆绑），拒绝
//! 「OS 已信任、Mozilla 未收录」的企业/私有 CA，与 Go 行为分叉。
//!
//! 唯一策略 = **平台原生根 ∪ webpki-roots**，由本模块单点提供，消费方不得各自拼根池。
//!
//! ## 取舍（显式登记的信任扩张）
//!
//! - 取并集而非只用平台根：`rustls-native-certs` 读取失败/为空时仍有可用的公共根池 （失败记
//!   warn，不静默退化成空池）；代价是比单一系统库多信任 Mozilla 独有的根， 方向为"更宽松"。
//! - 显式定制根（配置 `certificates[]`、pin、`useSystemCA`）走各自配置路径逐条追加，
//!   优先级高于本默认，不受并集影响。
//! - 根池进程级装载一次（OS 信任库读取涉及文件/注册表，不应每连接重读）。

use std::sync::LazyLock;

use rustls::RootCertStore;

/// 默认客户端信任根：平台原生根 ∪ `webpki-roots`。
///
/// 返回副本以便调用方追加显式根（`RootCertStore::add`）；进程级只装载一次。
#[must_use]
pub fn default_client_root_store() -> RootCertStore {
    static ROOTS: LazyLock<RootCertStore> = LazyLock::new(|| {
        let mut store = RootCertStore::empty();
        store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

        let native = rustls_native_certs::load_native_certs();
        if !native.errors.is_empty() {
            tracing::warn!(
                target: "xray_common::tls_roots",
                errors = %native.errors.len(),
                "部分平台根证书读取失败；保留 webpki 根池（系统私有 CA 可能因此不可信）"
            );
        }
        let (added, ignored) = store.add_parsable_certificates(native.certs);
        tracing::debug!(
            target: "xray_common::tls_roots",
            webpki = webpki_roots::TLS_SERVER_ROOTS.len(),
            native_added = added,
            native_ignored = ignored,
            total = store.len(),
            "默认客户端信任根已装载（平台根 ∪ webpki）"
        );
        store
    });
    (*ROOTS).clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 公共 WebPKI 根全部在默认池内（并集不减少原有信任面——回归 #346 前的可用性）。
    #[test]
    fn default_store_contains_every_webpki_root() {
        let store = default_client_root_store();
        for anchor in webpki_roots::TLS_SERVER_ROOTS.iter() {
            assert!(
                store.roots.iter().any(|a| a.subject == anchor.subject),
                "default root store 缺 webpki 根 {:?}",
                anchor.subject
            );
        }
    }

    /// 平台原生根被并进默认池（并集方向）。宿主无原生根时显式跳过（CI 精简镜像）。
    #[test]
    fn default_store_includes_native_roots() {
        let native = rustls_native_certs::load_native_certs();
        if native.certs.is_empty() {
            return;
        }
        let mut native_only = RootCertStore::empty();
        native_only.add_parsable_certificates(native.certs);

        let store = default_client_root_store();
        for anchor in native_only.roots.iter() {
            assert!(
                store.roots.iter().any(|a| a.subject == anchor.subject),
                "default root store 缺平台根 {:?}",
                anchor.subject
            );
        }
    }
}
