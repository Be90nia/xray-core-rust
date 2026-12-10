//! OCSP 装订：`certificates[].ocspStapling > 0` 的证书在握手里附带 OCSP 响应。
//!
//! # Go 事实（XTLS/Xray-core@676eaf66 `transport/internet/tls/config.go:73-136`）
//! - 条目 `ocspStapling > 0` ⇒ 启用装订，周期 ticker = 该秒数；循环体**先取后睡** ⇒
//!   启动即取一次响应。
//! - `common/ocsp.GetOCSPForCert`：从证书链的 AIA 取 responder URL，向它发 DER 请求， 返回 DER
//!   响应；失败只 `LogWarningInner(..., "ignoring invalid OCSP")` ——
//!   **没响应也照常服务**，并保留上一次成功装订的那份。
//! - 响应装订在 `tls.Certificate.OCSPStaple`，客户端发 `status_request` 时随证书发出。
//!
//! # 本仓实现
//! - 证书链唯一真相 = [`CertSnapshot`]（`HotSlot`）：刷新 worker 每周期读**当前**快照，
//!   与证书热重载（`cert_reload`）同源同周期 ⇒ 换证书后装订的是新证书的响应。
//! - 取响应复用 `ocsp_stapler::Client`（AIA URL 提取 + HTTP + DER 解析 + `nextUpdate` 校验；
//!   客户端自带 3 s 连接 / 6 s 总超时——Go 用无超时的 `http.Post`，此处取有界失败并 warn）。
//! - 握手读路径 = [`OcspStaplingResolver`]：包一层 resolver，缓存命中才换带 `ocsp` 的
//!   `CertifiedKey`；未命中原样返回（首个握手可能无 staple，与 Go 首轮 ticker 之前的窗口一致）。
//! - 托管（CLAUDE.md §3.5.6 ①类）：worker 住 [`PROCESS_SCOPE`]——`build_server_config` 没有 scope
//!   入参（5 个生产调用点签名不可改），口径与 `cert_reload` 相同；worker 另持 `Weak` 指向 staple
//!   表，resolver（随 `ServerConfig` 释放）一 drop 即自行退出。

use std::{
    collections::HashMap,
    sync::{Arc, LazyLock, Weak},
    time::Duration,
};

use ocsp_stapler::Client;
use parking_lot::RwLock;
use rustls::{
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use sha2::{Digest, Sha256};
use xray_frame::{hot_slot::HotSlot, scope::ComponentScope};

use crate::server_config::CertSnapshot;

/// 进程级托管账本（同 `cert_reload::PROCESS_SCOPE`：无组件的装配点用进程寿命账本）。
static PROCESS_SCOPE: LazyLock<ComponentScope> =
    LazyLock::new(|| ComponentScope::new("xray_tls::ocsp_stapling"));

/// 证书叶子 DER 的 SHA-256 → 已装订的 `CertifiedKey`。
///
/// 按**内容**索引而非按位置：证书热重载换叶子后指纹随之改变，旧代次的 staple 不会
/// 被错发给新证书（每轮刷新整体换表，掉出快照的条目自然消失）。
type StapleMap = HashMap<[u8; 32], Arc<CertifiedKey>>;

fn fingerprint(leaf_der: &[u8]) -> [u8; 32] {
    Sha256::digest(leaf_der).into()
}

/// 握手期 resolver：命中装订缓存则返回带 OCSP 响应的证书，否则原样透传。
pub(crate) struct OcspStaplingResolver {
    inner: Arc<dyn ResolvesServerCert>,
    staples: Arc<RwLock<StapleMap>>,
}

impl OcspStaplingResolver {
    /// 握手读路径的实质：按叶子指纹换成装订过的证书。未命中返回原证书。
    fn stapled(&self, ckey: Arc<CertifiedKey>) -> Arc<CertifiedKey> {
        let hit = ckey.cert.first().and_then(|leaf| {
            // 读锁只跨一次哈希查找，不进握手后续路径。
            self.staples.read().get(&fingerprint(leaf.as_ref())).cloned()
        });
        hit.unwrap_or(ckey)
    }
}

impl std::fmt::Debug for OcspStaplingResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OcspStaplingResolver")
            .field("stapled_certificates", &self.staples.read().len())
            .finish()
    }
}

impl ResolvesServerCert for OcspStaplingResolver {
    fn resolve(&self, client_hello: ClientHello) -> Option<Arc<CertifiedKey>> {
        let ckey = self.inner.resolve(client_hello)?;
        Some(self.stapled(ckey))
    }
}

/// 装配期入口：给 `inner` 套上装订 resolver 并起刷新 worker。
///
/// 返回 `None` = 没有取响应能力（无 tokio runtime / 账本已关闸），调用方据此留痕并继续
/// 用未装订的 resolver——证书照常服务，绝不因装订失败拒启（Go 同语义）。
pub(crate) fn wrap(
    slot: Arc<HotSlot<CertSnapshot>>,
    inner: Arc<dyn ResolvesServerCert>,
    interval: Duration,
) -> Option<Arc<OcspStaplingResolver>> {
    if tokio::runtime::Handle::try_current().is_err() {
        tracing::warn!(
            target: "xray_tls::ocsp_stapling",
            "no tokio runtime at build time: OCSP stapling configured but no refresh worker was \
             started, certificates are served without a staple"
        );
        return None;
    }
    let staples = Arc::new(RwLock::new(StapleMap::new()));
    if let Err(e) = spawn_worker(&PROCESS_SCOPE, slot, Arc::downgrade(&staples), interval) {
        tracing::warn!(
            target: "xray_tls::ocsp_stapling",
            error = %e,
            "OCSP refresh worker rejected: certificates are served without a staple"
        );
        return None;
    }
    Some(Arc::new(OcspStaplingResolver { inner, staples }))
}

/// 周期刷新 worker（托管在 `scope` 内；`scope.drain` 即 abort 在途请求）。
///
/// # Errors
/// scope 已关闸（停机期拒发）。
fn spawn_worker(
    scope: &ComponentScope,
    slot: Arc<HotSlot<CertSnapshot>>,
    staples: Weak<RwLock<StapleMap>>,
    interval: Duration,
) -> std::io::Result<()> {
    // period 0 会让循环空转（busy spin）；生产给的是秒级常量，测试给短周期。
    let period = interval.max(Duration::from_millis(1));
    scope
        .spawn(async move {
            let client = Client::new();
            loop {
                // resolver（住在 `ServerConfig` 里）被释放 ⇒ 本 worker 退出：不让孤立
                // 任务继续按旧证书取响应（进程级账本 drain 之外的更早收敛点）。
                let Some(store) = staples.upgrade() else { return };
                refresh_once(&client, &slot, &store).await;
                tokio::time::sleep(period).await;
            }
        })
        .map(|_| ())
        .map_err(|_| std::io::Error::other("OCSP refresh worker rejected: component scope closed"))
}

/// 一轮刷新：逐张证书取响应，整体换表。
async fn refresh_once(client: &Client, slot: &HotSlot<CertSnapshot>, store: &RwLock<StapleMap>) {
    // 上一轮成功装订的结果：本轮取响应失败时沿用（Go 失败分支不动 `cert.OCSPStaple`）。
    let previous: StapleMap = store.read().clone();
    let snapshot = slot.current();
    let mut next: StapleMap = StapleMap::with_capacity(snapshot.entries().len());
    for entry in snapshot.entries() {
        let chain = &entry.key.cert;
        let Some(leaf) = chain.first() else { continue };
        let fp = fingerprint(leaf.as_ref());
        // Go：链不足 2 张 ⇒ `ocsp.CreateRequest` 失败 ⇒ "ignoring invalid OCSP"
        let Some(issuer) = chain.get(1) else {
            tracing::warn!(
                target: "xray_tls::ocsp_stapling",
                "ignoring invalid OCSP: certificate chain has no issuer certificate, cannot \
                 build the OCSP request"
            );
            continue;
        };
        match client.query(leaf.as_ref(), issuer.as_ref()).await {
            Ok(resp) => {
                let mut stapled = CertifiedKey::new(chain.clone(), Arc::clone(&entry.key.key));
                stapled.ocsp = Some(resp.raw);
                next.insert(fp, Arc::new(stapled));
            },
            Err(e) => {
                tracing::warn!(
                    target: "xray_tls::ocsp_stapling",
                    error = %e,
                    "ignoring invalid OCSP: keeping the previously stapled response, if any"
                );
                if let Some(old) = previous.get(&fp) {
                    next.insert(fp, Arc::clone(old));
                }
            },
        }
    }
    *store.write() = next;
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;

    use rasn::types::{BitString, GeneralizedTime, Integer, ObjectIdentifier, OctetString};
    use rasn_ocsp::{
        BasicOcspResponse, CertId, CertStatus, OcspResponse, OcspResponseStatus, ResponderId,
        ResponseBytes, ResponseData, SingleResponse,
    };
    use rasn_pkix::{AccessDescription, AlgorithmIdentifier, GeneralName};
    use rustls::{RootCertStore, server::ResolvesServerCert};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

    use super::*;
    use crate::server_config::{NamedCertKey, SniCertResolver};

    const ID_PKIX_OCSP: &[u32] = &[1, 3, 6, 1, 5, 5, 7, 48, 1];
    const ID_PKIX_OCSP_BASIC: &[u32] = &[1, 3, 6, 1, 5, 5, 7, 48, 1, 1];
    const SHA1_OID: &[u32] = &[1, 3, 14, 3, 2, 26];

    fn oid(arcs: &[u32]) -> ObjectIdentifier {
        ObjectIdentifier::new(arcs.to_vec()).expect("测试 OID 合法")
    }

    /// 叶子证书的 AIA 扩展：只带一个 `id-ad-ocsp` URI。
    fn aia_extension(responder_url: &str) -> rcgen::CustomExtension {
        let aia = vec![AccessDescription {
            access_method: oid(ID_PKIX_OCSP),
            access_location: GeneralName::Uri(
                rasn::types::Ia5String::from_iso646_bytes(responder_url.as_bytes())
                    .expect("测试 URL 是 ASCII"),
            ),
        }];
        rcgen::CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 5, 5, 7, 1, 1],
            rasn::der::encode(&aia).expect("AIA 可编码"),
        )
    }

    /// CA + 叶子（叶子带指向 `responder_url` 的 AIA）→ (CA PEM, 叶子+CA 链 PEM, 叶子私钥 PEM)。
    fn cert_chain_fixture(responder_url: Option<&str>) -> (String, String, String) {
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params = rcgen::CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.distinguished_name.push(rcgen::DnType::CommonName, "OCSP Test CA");
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let mut leaf_params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        if let Some(url) = responder_url {
            leaf_params.custom_extensions.push(aia_extension(url));
        }
        let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();

        let mut chain_pem = leaf_cert.pem();
        chain_pem.push_str(&ca_cert.pem());
        (ca_cert.pem(), chain_pem, leaf_key.serialize_pem())
    }

    /// 单张自签证书（链里没有 issuer）。
    fn self_signed_only() -> NamedCertKey {
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let cert = params.self_signed(&key).unwrap();
        NamedCertKey::from_pem_for_test(cert.pem().as_bytes(), key.serialize_pem().as_bytes())
            .unwrap()
    }

    /// 构造一份 `nextUpdate` 仍在有效期内的 OCSP 响应（客户端不解签，只解析 DER）。
    fn ocsp_response_der(marker: u8) -> Vec<u8> {
        let now = chrono::Utc::now();
        let next_update: GeneralizedTime = (now + chrono::Duration::hours(1)).fixed_offset();
        let sha1 = AlgorithmIdentifier { algorithm: oid(SHA1_OID), parameters: None };
        let mut signature = BitString::new();
        signature.push(false);
        let basic = BasicOcspResponse {
            tbs_response_data: ResponseData {
                version: Integer::from(0),
                responder_id: ResponderId::ByKey(OctetString::from(vec![marker; 20])),
                produced_at: now.fixed_offset(),
                responses: vec![SingleResponse {
                    cert_id: CertId {
                        hash_algorithm: sha1.clone(),
                        issuer_name_hash: OctetString::from(vec![marker; 20]),
                        issuer_key_hash: OctetString::from(vec![marker; 20]),
                        serial_number: Integer::from(1),
                    },
                    cert_status: CertStatus::Good,
                    this_update: now.fixed_offset(),
                    next_update: Some(next_update),
                    single_extensions: None,
                }],
                response_extensions: None,
            },
            signature_algorithm: sha1,
            signature,
            certs: None,
        };
        let response = OcspResponse {
            status: OcspResponseStatus::Successful,
            bytes: Some(ResponseBytes {
                r#type: oid(ID_PKIX_OCSP_BASIC),
                response: OctetString::from(rasn::der::encode(&basic).expect("BasicOCSP 可编码")),
            }),
        };
        rasn::der::encode(&response).expect("OCSPResponse 可编码")
    }

    /// 本地 OCSP responder：每个连接回 `body`（可在测试中替换，响应体即 DER）。
    struct MockResponder {
        url: String,
        body: Arc<parking_lot::Mutex<Vec<u8>>>,
        task: tokio::task::JoinHandle<()>,
    }

    impl MockResponder {
        async fn start(body: Vec<u8>) -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let body = Arc::new(parking_lot::Mutex::new(body));
            let served = Arc::clone(&body);
            // 测试基建：2 类豁免（§3.5.6），任务随 `MockResponder::drop` 中止。
            #[allow(clippy::disallowed_methods, reason = "测试：本地 OCSP responder 监听任务")]
            let task = tokio::spawn(async move {
                while let Ok((mut sock, _)) = listener.accept().await {
                    let served = Arc::clone(&served);
                    #[allow(clippy::disallowed_methods, reason = "测试：单个 OCSP 请求的应答任务")]
                    tokio::spawn(async move {
                        // 请求内容不参与断言（客户端按 AIA 发 GET/POST），读到即答。
                        let mut scratch = [0u8; 2048];
                        let _ = sock.read(&mut scratch).await;
                        let der = served.lock().clone();
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/ocsp-response\r\n\
                             Content-Length: {}\r\nConnection: close\r\n\r\n",
                            der.len()
                        );
                        let _ = sock.write_all(head.as_bytes()).await;
                        let _ = sock.write_all(&der).await;
                        let _ = sock.shutdown().await;
                    });
                }
            });
            Self { url: format!("http://{addr}/"), body, task }
        }

        fn set_body(&self, body: Vec<u8>) {
            *self.body.lock() = body;
        }
    }

    impl Drop for MockResponder {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    fn entry(chain_pem: &str, key_pem: &str) -> NamedCertKey {
        NamedCertKey::from_pem_for_test(chain_pem.as_bytes(), key_pem.as_bytes()).unwrap()
    }

    fn slot_of(entries: Vec<NamedCertKey>) -> Arc<HotSlot<CertSnapshot>> {
        Arc::new(HotSlot::new(Arc::new(CertSnapshot::new(entries, false))))
    }

    /// 有效 responder + 完整链 ⇒ 拉到响应并装订。
    #[tokio::test]
    async fn refresh_fetches_and_staples_response() {
        let der = ocsp_response_der(0xAA);
        let responder = MockResponder::start(der.clone()).await;
        let (_, chain_pem, key_pem) = cert_chain_fixture(Some(&responder.url));
        let entry = entry(&chain_pem, &key_pem);
        let leaf = entry.key.cert[0].as_ref().to_vec();
        let slot = slot_of(vec![entry]);
        let store = RwLock::new(StapleMap::new());

        refresh_once(&Client::new(), &slot, &store).await;

        let stapled = store.read().get(&fingerprint(&leaf)).cloned();
        assert_eq!(stapled.and_then(|c| c.ocsp.clone()), Some(der), "有效 responder 必须装订响应");
    }

    /// 链里没有 issuer ⇒ 不构造请求、不装订，只 warn（Go "ignoring invalid OCSP"）。
    #[tokio::test]
    async fn missing_issuer_certificate_is_served_unstapled() {
        let slot = slot_of(vec![self_signed_only()]);
        let store = RwLock::new(StapleMap::new());

        refresh_once(&Client::new(), &slot, &store).await;

        assert!(store.read().is_empty(), "无 issuer 的证书不得被装订");
    }

    /// responder 返回无效内容 ⇒ warn + 保留上一次成功的 staple（Go 失败分支同语义）。
    #[tokio::test]
    async fn invalid_response_keeps_previous_staple() {
        let good = ocsp_response_der(0xBB);
        let responder = MockResponder::start(good.clone()).await;
        let (_, chain_pem, key_pem) = cert_chain_fixture(Some(&responder.url));
        let entry = entry(&chain_pem, &key_pem);
        let leaf = entry.key.cert[0].as_ref().to_vec();
        let slot = slot_of(vec![entry]);
        let store = RwLock::new(StapleMap::new());
        let client = Client::new();

        refresh_once(&client, &slot, &store).await;
        assert!(store.read().contains_key(&fingerprint(&leaf)), "首轮必须拿到有效响应");

        responder.set_body(b"not an OCSP response".to_vec());
        refresh_once(&client, &slot, &store).await;
        let second = store.read().get(&fingerprint(&leaf)).cloned();
        assert_eq!(
            second.and_then(|c| c.ocsp.clone()),
            Some(good),
            "失败轮必须沿用上一份有效 staple"
        );
    }

    /// 握手读路径：缓存命中才换成装订证书，未命中原样透传。
    #[tokio::test]
    async fn resolve_swaps_in_stapled_certificate() {
        let der = ocsp_response_der(0xDD);
        let responder = MockResponder::start(der.clone()).await;
        let (_, chain_pem, key_pem) = cert_chain_fixture(Some(&responder.url));
        let named = entry(&chain_pem, &key_pem);
        let slot = slot_of(vec![named.clone()]);
        let inner: Arc<dyn ResolvesServerCert> =
            Arc::new(SniCertResolver::new(vec![named.clone()], false));
        // 测试自己持有一份 staple 表，才能断言读路径（生产由 `wrap` 内部创建）。
        let store = Arc::new(RwLock::new(StapleMap::new()));
        let resolver = OcspStaplingResolver { inner, staples: Arc::clone(&store) };

        assert_eq!(resolver.stapled(Arc::clone(&named.key)).ocsp, None, "未刷新时原样透传");
        refresh_once(&Client::new(), &slot, &store).await;
        assert_eq!(
            resolver.stapled(Arc::clone(&named.key)).ocsp,
            Some(der),
            "刷新后握手必须拿到装订证书"
        );
    }

    /// 客户端发 `status_request` 时，OCSP 响应必须真的出现在服务端握手中
    /// （TLS 1.2 的 CertificateStatus 是明文，可直接在字节流里找）。
    #[tokio::test]
    async fn handshake_carries_staple() {
        let der = ocsp_response_der(0xCC);
        let responder = MockResponder::start(der.clone()).await;
        let (ca_pem, chain_pem, key_pem) = cert_chain_fixture(Some(&responder.url));
        let json = serde_json::json!({
            "certificates": [{
                "certificate": chain_pem,
                "key": key_pem,
                "ocspStapling": 1
            }],
            "minVersion": "1.2",
            "maxVersion": "1.2"
        });
        let server_config = crate::server_config::build_server_config("tls", Some(&json))
            .expect("配置装配不得失败")
            .expect("tls 必须有 ServerConfig");

        // worker 的首轮取响应是异步的：握手重试到 staple 落地（loopback，毫秒级）。
        let mut seen = Vec::new();
        for _ in 0..50 {
            seen = handshake_bytes(Arc::clone(&server_config), &ca_pem).await;
            if seen.windows(der.len()).any(|w| w == der.as_slice()) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("握手字节里没有 OCSP 响应（收 {} 字节，staple {} 字节）", seen.len(), der.len());
    }

    /// resolver 释放后 worker 自行退出（不等进程级账本 drain）。
    #[tokio::test]
    async fn worker_stops_when_resolver_is_dropped() {
        let scope = ComponentScope::new("xray_tls::ocsp_stapling_test");
        let staples = Arc::new(RwLock::new(StapleMap::new()));
        spawn_worker(
            &scope,
            slot_of(vec![self_signed_only()]),
            Arc::downgrade(&staples),
            Duration::from_millis(20),
        )
        .unwrap();
        assert_eq!(scope.in_flight(), 1);

        drop(staples);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(scope.in_flight(), 0, "resolver 释放后 worker 必须退出");
    }

    /// `build_server_config` 未配 `ocspStapling` 时不包装 resolver（行为不变）。
    #[test]
    fn disabled_config_builds_without_stapling() {
        let (_, chain_pem, key_pem) = cert_chain_fixture(None);
        let json = serde_json::json!({
            "certificates": [{ "certificate": chain_pem, "key": key_pem }]
        });
        assert!(crate::server_config::build_server_config("tls", Some(&json)).unwrap().is_some());
    }

    /// 一次 TLS 1.2 握手，返回客户端收到的全部明文握手字节。
    async fn handshake_bytes(server_config: Arc<rustls::ServerConfig>, ca_pem: &str) -> Vec<u8> {
        xray_common::ensure_default_crypto_provider();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let seen = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let acceptor = tokio_rustls::TlsAcceptor::from(server_config);
        #[allow(clippy::disallowed_methods, reason = "测试：duplex TLS server 任务")]
        let server = tokio::spawn(async move {
            let _ = acceptor.accept(server_io).await;
        });

        let mut roots = RootCertStore::empty();
        for cert in rustls_pemfile::certs(&mut ca_pem.as_bytes()) {
            roots.add(cert.unwrap()).unwrap();
        }
        let cfg =
            rustls::ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
        let recording = Recording { inner: client_io, seen: Arc::clone(&seen) };
        let _ = connector.connect("localhost".try_into().unwrap(), recording).await;
        let _ = server.await;
        seen.lock().clone()
    }

    /// 记录客户端读到的每一字节（TLS 1.2 握手明文里能直接找到 OCSP 响应）。
    struct Recording<T> {
        inner: T,
        seen: Arc<parking_lot::Mutex<Vec<u8>>>,
    }

    impl<T: AsyncRead + Unpin> AsyncRead for Recording<T> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            let this = self.as_mut().get_mut();
            let before = buf.filled().len();
            let res = Pin::new(&mut this.inner).poll_read(cx, buf);
            if matches!(res, std::task::Poll::Ready(Ok(()))) {
                let fresh = buf.filled()[before..].to_vec();
                this.seen.lock().extend_from_slice(&fresh);
            }
            res
        }
    }

    impl<T: AsyncWrite + Unpin> AsyncWrite for Recording<T> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            Pin::new(&mut self.as_mut().get_mut().inner).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            Pin::new(&mut self.as_mut().get_mut().inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            Pin::new(&mut self.as_mut().get_mut().inner).poll_shutdown(cx)
        }
    }
}
