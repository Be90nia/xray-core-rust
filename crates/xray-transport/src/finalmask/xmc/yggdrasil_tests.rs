use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use base64::Engine as _;
use rsa::pkcs8::EncodePublicKey;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

use super::*;
use crate::finalmask::{
    Tcpmask,
    xmc::{
        Config, Profile, Yggdrasil, YggdrasilAllow,
        conn::{
            self, LoginProfile, LoginProperty, YggdrasilVerifyError, verify_yggdrasil_login_with,
        },
        derivation, protocol,
    },
};

#[derive(Debug)]
struct MockRequest {
    method: String,
    target: String,
    body: Vec<u8>,
}

#[derive(Debug)]
struct MockResponse {
    status: u16,
    body: String,
    delay: Duration,
}

impl MockResponse {
    fn json(status: u16, body: impl Into<String>) -> Self {
        Self { status, body: body.into(), delay: Duration::ZERO }
    }

    fn empty(status: u16) -> Self {
        Self { status, body: String::new(), delay: Duration::ZERO }
    }
}

type Handler = Arc<dyn Fn(&MockRequest) -> MockResponse + Send + Sync>;

struct MockServer {
    base: String,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MockServer {
    async fn start(handler: Handler) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock server");
        let addr = listener.local_addr().expect("local addr");
        #[allow(clippy::disallowed_methods, reason = "测试：Yggdrasil mock HTTP accept 环")]
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else { break };
                let handler = Arc::clone(&handler);
                #[allow(
                    clippy::disallowed_methods,
                    reason = "测试：Yggdrasil mock HTTP 每连接任务"
                )]
                tokio::spawn(async move { handle_connection(stream, handler).await });
            }
        });
        Self { base: format!("http://{addr}"), task }
    }

    fn api(&self) -> String {
        format!("{}/api/yggdrasil", self.base)
    }
}

async fn handle_connection(mut stream: TcpStream, handler: Handler) {
    let mut buf = Vec::new();
    let header_end = loop {
        let mut chunk = [0u8; 4096];
        let n = match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 64 * 1024 {
            return;
        }
    };
    let header_text = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();
    let content_length = lines
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.trim().parse::<usize>().ok())
        .unwrap_or(0);
    let body_start = header_end + 4;
    while buf.len() < body_start + content_length {
        let mut chunk = [0u8; 4096];
        let n = match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        buf.extend_from_slice(&chunk[..n]);
    }
    let body = buf[body_start..body_start + content_length].to_vec();
    let response = handler(&MockRequest { method, target, body });
    if !response.delay.is_zero() {
        tokio::time::sleep(response.delay).await;
    }
    let reason = match response.status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "Status",
    };
    let header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        response.status,
        reason,
        response.body.len()
    );
    let _ = stream.write_all(header.as_bytes()).await;
    let _ = stream.write_all(response.body.as_bytes()).await;
    let _ = stream.shutdown().await;
}

fn test_signing_key() -> rsa::RsaPrivateKey {
    rsa::RsaPrivateKey::new(&mut rsa::rand_core::OsRng, 1024).expect("generate signing key")
}

fn public_pem(key: &rsa::RsaPrivateKey) -> String {
    let der = rsa::RsaPublicKey::from(key).to_public_key_der().expect("public der");
    let b64 = base64::engine::general_purpose::STANDARD.encode(der.as_bytes());
    format!("-----BEGIN PUBLIC KEY-----\n{b64}\n-----END PUBLIC KEY-----\n")
}

fn sign_textures(key: &rsa::RsaPrivateKey, value: &str) -> String {
    let hashed = sha1_digest_info(value.as_bytes());
    let sig = key.sign(rsa::Pkcs1v15Sign::new_unprefixed(), &hashed).expect("sign");
    base64::engine::general_purpose::STANDARD.encode(sig)
}

struct FakeState {
    profile_id: String,
    profile_name: String,
    signing_key: rsa::RsaPrivateKey,
    public_key_pem: String,
    authenticate_calls: usize,
    refresh_calls: usize,
    join_calls: usize,
    has_joined_calls: usize,
    bound_profile: String,
    joined: HashMap<String, String>,
}

struct FakeYggdrasil {
    state: Arc<Mutex<FakeState>>,
    server: MockServer,
}

async fn fake_yggdrasil() -> FakeYggdrasil {
    let signing_key = test_signing_key();
    let public_key_pem = public_pem(&signing_key);
    let state = Arc::new(Mutex::new(FakeState {
        profile_id: "0123456789abcdef0123456789abcdef".into(),
        profile_name: "SkinUser".into(),
        signing_key,
        public_key_pem,
        authenticate_calls: 0,
        refresh_calls: 0,
        join_calls: 0,
        has_joined_calls: 0,
        bound_profile: String::new(),
        joined: HashMap::new(),
    }));
    let handler_state = Arc::clone(&state);
    let server = MockServer::start(Arc::new(move |req| fake_handler(&handler_state, req))).await;
    FakeYggdrasil { state, server }
}

fn query_value(target: &str, key: &str) -> String {
    let url = reqwest::Url::parse(&format!("http://mock{target}")).expect("parse target");
    url.query_pairs()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.to_string())
        .unwrap_or_default()
}

fn fake_handler(state: &Arc<Mutex<FakeState>>, req: &MockRequest) -> MockResponse {
    let path = req.target.split('?').next().unwrap_or("");
    match (req.method.as_str(), path) {
        ("GET", "/api/yggdrasil" | "/api/yggdrasil/") => {
            let guard = state.lock().expect("lock");
            MockResponse::json(
                200,
                serde_json::json!({
                    "meta": {"serverName": "Fake Skin"},
                    "skinDomains": ["example.com"],
                    "signaturePublickey": guard.public_key_pem,
                })
                .to_string(),
            )
        },
        ("POST", "/api/yggdrasil/authserver/authenticate") => {
            let request: serde_json::Value = serde_json::from_slice(&req.body).unwrap_or_default();
            if request["username"] != "user@example.com" || request["password"] != "password" {
                return MockResponse::json(
                    403,
                    r#"{"error":"ForbiddenOperationException","errorMessage":"bad credentials"}"#,
                );
            }
            let mut guard = state.lock().expect("lock");
            guard.authenticate_calls += 1;
            let id = guard.profile_id.clone();
            let name = guard.profile_name.clone();
            MockResponse::json(
                200,
                serde_json::json!({
                    "accessToken": "token-1",
                    "clientToken": "client-1",
                    "availableProfiles": [{"id": id, "name": name}],
                    "selectedProfile": {"id": id, "name": name},
                })
                .to_string(),
            )
        },
        ("POST", "/api/yggdrasil/authserver/refresh") => {
            let mut guard = state.lock().expect("lock");
            guard.refresh_calls += 1;
            let id = guard.profile_id.clone();
            let name = guard.profile_name.clone();
            MockResponse::json(
                200,
                serde_json::json!({
                    "accessToken": "token-2",
                    "clientToken": "client-1",
                    "selectedProfile": {"id": id, "name": name},
                })
                .to_string(),
            )
        },
        ("POST", "/api/yggdrasil/sessionserver/session/minecraft/join") => {
            let request: serde_json::Value = serde_json::from_slice(&req.body).unwrap_or_default();
            let mut guard = state.lock().expect("lock");
            guard.join_calls += 1;
            guard.bound_profile = request["selectedProfile"].as_str().unwrap_or("").to_string();
            let server_id = request["serverId"].as_str().unwrap_or("").to_string();
            let name = guard.profile_name.clone();
            guard.joined.insert(server_id, name);
            MockResponse::empty(204)
        },
        ("GET", "/api/yggdrasil/sessionserver/session/minecraft/hasJoined") => {
            let server_id = query_value(&req.target, "serverId");
            let username = query_value(&req.target, "username");
            let mut guard = state.lock().expect("lock");
            guard.has_joined_calls += 1;
            let Some(joined_name) = guard.joined.get(&server_id).cloned() else {
                return MockResponse::empty(204);
            };
            if joined_name != username {
                return MockResponse::empty(204);
            }
            let signature = sign_textures(&guard.signing_key, "textures-value");
            let id = guard.profile_id.clone();
            MockResponse::json(
                200,
                serde_json::json!({
                    "id": id,
                    "name": joined_name,
                    "properties": [
                        {"name": "textures", "value": "textures-value", "signature": signature},
                        {"name": "uploadableTextures", "value": "skin,cape"},
                    ],
                })
                .to_string(),
            )
        },
        _ => MockResponse::empty(404),
    }
}

fn test_auth(api: &str, player: &str) -> YggdrasilAuth {
    let config = new_yggdrasil_config(api, "user@example.com", "password", player)
        .expect("yggdrasil config");
    YggdrasilAuth::new(config).expect("yggdrasil auth")
}

#[test]
fn minecraft_server_id_matches_java_vectors() {
    for (input, want) in [
        ("Notch", "4ed1f46bbe04bc756bcb17c0c7ce3e4632f06a48"),
        ("jeb_", "-7c9d5b0044c130109a5d7b5fb5c317c02b4e28c1"),
        ("simon", "88e16a1019277b15d58faf0541e11910eb756f6"),
    ] {
        let got = minecraft_server_id(input, &[], &[]);
        assert_eq!(got, want, "server ID for {input:?}");
    }
}

#[test]
fn rejects_invalid_yggdrasil_api() {
    for api in [
        "",
        "ftp://example.com/api/yggdrasil",
        "https://example.com/api/yggdrasil?query=1",
        "https://example.com/api/yggdrasil#fragment",
        "/api/yggdrasil",
    ] {
        assert!(
            new_yggdrasil_config(api, "user", "password", "").is_err(),
            "api {api:?} was accepted"
        );
    }
}

#[test]
fn normalize_uuid_accepts_dashed_and_compact() {
    let dashed = normalize_minecraft_uuid("01234567-89ab-cdef-0123-456789abcdef").unwrap();
    let compact = normalize_minecraft_uuid("0123456789ABCDEF0123456789abcdef").unwrap();
    assert_eq!(dashed, compact);
    assert!(normalize_minecraft_uuid("not-a-uuid").is_err());
    assert!(normalize_minecraft_uuid("0011223344556677").is_err());
}

#[test]
fn parse_signature_public_key_accepts_pem_and_base64() {
    let key = test_signing_key();
    let pem = public_pem(&key);
    let der = rsa::RsaPublicKey::from(&key).to_public_key_der().unwrap();
    let encoded = base64::engine::general_purpose::STANDARD.encode(der.as_bytes());

    let from_pem = parse_yggdrasil_public_key(&pem).unwrap();
    let from_b64 = parse_yggdrasil_public_key(&encoded).unwrap();
    assert_eq!(from_pem, from_b64);

    let err = parse_yggdrasil_public_key("   ").unwrap_err();
    assert!(err.contains("does not expose signaturePublickey"), "{err}");
    assert!(parse_yggdrasil_public_key("!!!not-base64!!!").is_err());
}

#[test]
fn verify_property_signature_rejects_tampering() {
    let key = test_signing_key();
    let public = rsa::RsaPublicKey::from(&key);
    let signature = sign_textures(&key, "textures-value");

    verify_yggdrasil_property(&public, "textures-value", &signature).unwrap();
    let raw = signature.trim_end_matches('=');
    verify_yggdrasil_property(&public, "textures-value", raw).unwrap();

    let err = verify_yggdrasil_property(&public, "tampered-value", &signature).unwrap_err();
    assert!(err.contains("verify property signature"), "{err}");
}

#[tokio::test]
async fn authenticate_caches_token() {
    let fake = fake_yggdrasil().await;
    let auth = test_auth(&fake.server.api(), "SkinUser");

    let first = auth.login().await.unwrap();
    assert_eq!(first.profile.id, "0123456789abcdef0123456789abcdef");
    assert_eq!(first.profile.name, "SkinUser");
    let second = auth.login().await.unwrap();
    assert_eq!(second.access_token, first.access_token);

    let guard = fake.state.lock().unwrap();
    assert_eq!(guard.authenticate_calls, 1, "token must be cached");
    assert_eq!(guard.refresh_calls, 0, "selected profile is already bound");
}

#[tokio::test]
async fn selects_player_and_binds_token_with_refresh() {
    let state = Arc::new(Mutex::new(0usize));
    let refreshed = Arc::new(Mutex::new(String::new()));
    let handler_state = Arc::clone(&state);
    let handler_refreshed = Arc::clone(&refreshed);
    let server = MockServer::start(Arc::new(move |req| {
        match (req.method.as_str(), req.target.split('?').next().unwrap_or("")) {
            ("POST", "/api/yggdrasil/authserver/authenticate") => MockResponse::json(
                200,
                r#"{"accessToken":"token-1","clientToken":"client-1","availableProfiles":[{"id":"0123456789abcdef0123456789abcdef","name":"FirstPlayer"},{"id":"fedcba9876543210fedcba9876543210","name":"SecondPlayer"}]}"#,
            ),
            ("POST", "/api/yggdrasil/authserver/refresh") => {
                *handler_state.lock().unwrap() += 1;
                let request: serde_json::Value =
                    serde_json::from_slice(&req.body).unwrap_or_default();
                *handler_refreshed.lock().unwrap() =
                    request["selectedProfile"]["name"].as_str().unwrap_or("").to_string();
                MockResponse::json(
                    200,
                    r#"{"accessToken":"token-2","clientToken":"client-1","selectedProfile":{"id":"fedcba9876543210fedcba9876543210","name":"SecondPlayer"}}"#,
                )
            },
            _ => MockResponse::empty(404),
        }
    }))
    .await;

    let auth = test_auth(&server.api(), "SecondPlayer");
    let token = auth.login().await.unwrap();
    assert_eq!(token.profile.name, "SecondPlayer");
    assert_eq!(token.access_token, "token-2");
    assert_eq!(*refreshed.lock().unwrap(), "SecondPlayer");
    assert_eq!(*state.lock().unwrap(), 1);
}

#[tokio::test]
async fn rejects_multiple_profiles_without_selection() {
    let server = MockServer::start(Arc::new(|req| match req.method.as_str() {
        "POST" if req.target.ends_with("/authserver/authenticate") => MockResponse::json(
            200,
            r#"{"accessToken":"token-1","clientToken":"client-1","availableProfiles":[{"id":"0123456789abcdef0123456789abcdef","name":"FirstPlayer"},{"id":"fedcba9876543210fedcba9876543210","name":"SecondPlayer"}]}"#,
        ),
        _ => MockResponse::empty(404),
    }))
    .await;
    let auth = test_auth(&server.api(), "");
    let err = auth.login().await.unwrap_err().to_string();
    assert!(err.contains("multiple profiles"), "{err}");
}

#[tokio::test]
async fn login_failure_surfaces_api_error() {
    let server = MockServer::start(Arc::new(|req| match req.method.as_str() {
        "POST" if req.target.ends_with("/authserver/authenticate") => MockResponse::json(
            403,
            r#"{"error":"ForbiddenOperationException","errorMessage":"bad credentials"}"#,
        ),
        _ => MockResponse::empty(404),
    }))
    .await;
    let auth = test_auth(&server.api(), "");
    let err = auth.login().await.unwrap_err().to_string();
    assert!(
        err.contains("yggdrasil authenticate: ForbiddenOperationException: bad credentials"),
        "{err}"
    );
}

#[tokio::test]
async fn join_retries_after_forbidden() {
    let calls = Arc::new(Mutex::new((0usize, 0usize)));
    let state = Arc::clone(&calls);
    let server = MockServer::start(Arc::new(move |req| {
        match (req.method.as_str(), req.target.split('?').next().unwrap_or("")) {
            ("POST", "/api/yggdrasil/authserver/authenticate") => {
                let mut guard = state.lock().unwrap();
                guard.0 += 1;
                MockResponse::json(
                    200,
                    serde_json::json!({
                        "accessToken": format!("token-{}", guard.0),
                        "clientToken": "client-1",
                        "availableProfiles": [{"id":"0123456789abcdef0123456789abcdef","name":"SkinUser"}],
                        "selectedProfile": {"id":"0123456789abcdef0123456789abcdef","name":"SkinUser"},
                    })
                    .to_string(),
                )
            },
            ("POST", "/api/yggdrasil/sessionserver/session/minecraft/join") => {
                let mut guard = state.lock().unwrap();
                guard.1 += 1;
                if guard.1 == 1 {
                    MockResponse::json(
                        403,
                        r#"{"error":"ForbiddenOperationException","errorMessage":"Invalid token"}"#,
                    )
                } else {
                    MockResponse::empty(204)
                }
            },
            _ => MockResponse::empty(404),
        }
    }))
    .await;

    let auth = test_auth(&server.api(), "SkinUser");
    let token = auth.join("0123456789abcdef0123456789abcdef01234567").await.unwrap();
    assert_eq!(token.access_token, "token-2");
    let guard = calls.lock().unwrap();
    assert_eq!((guard.0, guard.1), (2, 2), "authenticate/join calls");
}

#[tokio::test]
async fn request_timeout_and_refused_paths() {
    // 连接被拒：请求错误带 "yggdrasil request" 上下文。
    let refused = test_auth("http://127.0.0.1:1/api/yggdrasil", "");
    let err = refused.login().await.unwrap_err().to_string();
    assert!(err.contains("yggdrasil authenticate: yggdrasil request:"), "{err}");

    // 响应超时：注入短超时 client，服务端延迟响应。
    let server = MockServer::start(Arc::new(|req| match req.method.as_str() {
        "POST" if req.target.ends_with("/authserver/authenticate") => MockResponse {
            status: 200,
            body: r#"{"accessToken":"token-1"}"#.into(),
            delay: Duration::from_millis(200),
        },
        _ => MockResponse::empty(404),
    }))
    .await;
    let config = new_yggdrasil_config(&server.api(), "user@example.com", "password", "").unwrap();
    let client = reqwest::Client::builder().timeout(Duration::from_millis(50)).build().unwrap();
    let err = config.authenticate(&client, "").await.unwrap_err().to_string();
    assert!(err.contains("yggdrasil request"), "{err}");
}

fn textures_profile(signed: bool, value: &str, signature: &str) -> LoginProfile {
    LoginProfile {
        username: "SkinUser".into(),
        uuid: [0x11; 16],
        properties: vec![LoginProperty {
            name: "textures".into(),
            value: value.into(),
            signature: signature.into(),
            signed,
        }],
    }
}

#[tokio::test]
async fn verifies_textures_signature_and_refreshes_rotated_key() {
    let fake = fake_yggdrasil().await;
    let auth = test_auth(&fake.server.api(), "SkinUser");
    let signature = {
        let guard = fake.state.lock().unwrap();
        sign_textures(&guard.signing_key, "textures-value")
    };
    let valid = textures_profile(true, "textures-value", &signature);
    auth.verify_login_profile(&valid).await.unwrap();

    let tampered = textures_profile(true, "tampered-value", &signature);
    let err = auth.verify_login_profile(&tampered).await.unwrap_err();
    assert!(err.contains("invalid textures signature"), "{err}");

    let unsigned = LoginProfile {
        username: "SkinUser".into(),
        uuid: [0x11; 16],
        properties: vec![LoginProperty {
            name: "textures".into(),
            value: "textures-value".into(),
            signature: String::new(),
            signed: false,
        }],
    };
    assert_eq!(
        auth.verify_login_profile(&unsigned).await.unwrap_err(),
        "textures property is not signed"
    );

    let empty_signature = textures_profile(true, "textures-value", "");
    assert_eq!(
        auth.verify_login_profile(&empty_signature).await.unwrap_err(),
        "textures property is not signed"
    );

    let missing =
        LoginProfile { username: "SkinUser".into(), uuid: [0x11; 16], properties: vec![] };
    assert_eq!(
        auth.verify_login_profile(&missing).await.unwrap_err(),
        "login success has no textures property"
    );

    // 密钥轮换：旧缓存校验失败后重取 metadata 公钥。
    let rotated = test_signing_key();
    {
        let mut guard = fake.state.lock().unwrap();
        guard.public_key_pem = public_pem(&rotated);
        guard.signing_key = rotated;
    }
    let rotated_signature = {
        let guard = fake.state.lock().unwrap();
        sign_textures(&guard.signing_key, "textures-value")
    };
    auth.verify_login_profile(&textures_profile(true, "textures-value", &rotated_signature))
        .await
        .unwrap();
}

#[tokio::test]
async fn has_joined_polls_until_account_and_surfaces_mismatches() {
    let calls = Arc::new(Mutex::new(0usize));
    let state = Arc::clone(&calls);
    let account_id = "0123456789abcdef0123456789abcdef";
    let server = MockServer::start(Arc::new(move |req| {
        if req.method != "GET" || !req.target.starts_with("/api/yggdrasil/sessionserver/session/minecraft/hasJoined") {
            return MockResponse::empty(404);
        }
        let mut guard = state.lock().unwrap();
        *guard += 1;
        if *guard == 1 {
            return MockResponse::empty(204);
        }
        let name = query_value(&req.target, "username");
        if name == "BadName" {
            return MockResponse::json(
                200,
                serde_json::json!({"id": account_id, "name": "OtherName", "properties": []}).to_string(),
            );
        }
        if name == "BadUuid" {
            return MockResponse::json(
                200,
                serde_json::json!({"id": "ffffffffffffffffffffffffffffffff", "name": name, "properties": []}).to_string(),
            );
        }
        if name == "NeverJoined" {
            return MockResponse::empty(204);
        }
        if name == "ApiDown" {
            return MockResponse::json(500, r#"{"error":"InternalError"}"#);
        }
        MockResponse::json(
            200,
            serde_json::json!({
                "id": account_id,
                "name": name,
                "properties": [
                    {"name": "textures", "value": "v", "signature": "sig"},
                    {"name": "uploadableTextures", "value": "skin,cape"},
                ],
            })
            .to_string(),
        )
    }))
    .await;
    let verifier = yggdrasil_verifier_for(&server.api()).unwrap();
    let uuid = normalize_minecraft_uuid(account_id).unwrap();

    let profile = verify_yggdrasil_login_with(
        &verifier,
        "SkinUser",
        &uuid,
        "server-id",
        Duration::from_secs(2),
        Duration::from_millis(5),
        Duration::from_millis(10),
    )
    .await
    .unwrap();
    assert_eq!(profile.username, "SkinUser");
    assert_eq!(profile.uuid, uuid);
    assert_eq!(profile.properties.len(), 2);
    assert!(profile.properties[0].signed);
    assert!(!profile.properties[1].signed);
    assert_eq!(profile.textures().unwrap().value, "v");

    let err = verify_yggdrasil_login_with(
        &verifier,
        "BadName",
        &uuid,
        "server-id",
        Duration::from_secs(1),
        Duration::from_millis(5),
        Duration::from_millis(10),
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("name mismatch"), "{err}");
    assert!(matches!(err, YggdrasilVerifyError::ProfileMismatch(_)));
    assert!(err.is_verification_failure());

    let err = verify_yggdrasil_login_with(
        &verifier,
        "BadUuid",
        &uuid,
        "server-id",
        Duration::from_secs(1),
        Duration::from_millis(5),
        Duration::from_millis(10),
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("UUID mismatch"), "{err}");
    assert!(matches!(err, YggdrasilVerifyError::ProfileMismatch(_)));
    assert!(err.is_verification_failure());

    let err = verify_yggdrasil_login_with(
        &verifier,
        "NeverJoined",
        &uuid,
        "server-id",
        Duration::from_secs(1),
        Duration::from_millis(5),
        Duration::from_millis(500),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, YggdrasilVerifyError::NotJoined(_)), "{err}");
    assert!(err.is_verification_failure());
    assert!(err.to_string().contains("did not join"), "{err}");

    let err = verify_yggdrasil_login_with(
        &verifier,
        "ApiDown",
        &uuid,
        "server-id",
        Duration::from_secs(1),
        Duration::from_millis(5),
        Duration::from_millis(10),
    )
    .await
    .unwrap_err();
    assert!(!err.is_verification_failure(), "{err}");
    assert!(err.to_string().contains("yggdrasil hasJoined"), "{err}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handshake_with_yggdrasil_roundtrips_data() {
    let fake = fake_yggdrasil().await;
    let api = fake.server.api();
    let seed = "yggdrasil-rsa-seed";
    let private_key = derivation::derive_rsa_key(seed).unwrap();
    let private_der =
        rsa::pkcs1::EncodeRsaPrivateKey::to_pkcs1_der(&private_key).unwrap().as_bytes().to_vec();
    let public_key = rsa::RsaPublicKey::from(&private_key);
    let public_der = public_key.to_public_key_der().unwrap().as_bytes().to_vec();

    let server_config = Config {
        profiles: vec![],
        password: String::new(),
        rsa_private_key: private_der,
        rsa_public_key: public_der,
        hostname: "localhost".into(),
        paddings: vec![],
        no_padding: true,
        data_channel: String::new(),
        padding_channel: String::new(),
        protocol_version: 0,
        yggdrasil: Some(Yggdrasil {
            api: api.clone(),
            username: String::new(),
            password: String::new(),
            player: String::new(),
            allow: Vec::new(),
        }),
    };
    let client_config = Config {
        profiles: vec![],
        password: String::new(),
        rsa_private_key: vec![],
        rsa_public_key: vec![],
        hostname: "localhost".into(),
        paddings: vec![],
        no_padding: true,
        data_channel: String::new(),
        padding_channel: String::new(),
        protocol_version: 0,
        yggdrasil: Some(Yggdrasil {
            api: api.clone(),
            username: "user@example.com".into(),
            password: "password".into(),
            player: "SkinUser".into(),
            allow: Vec::new(),
        }),
    };

    let (client_raw, server_raw) = tokio::io::duplex(256 * 1024);
    let wrapped_client = client_config.wrap_conn_client(Box::new(client_raw)).unwrap();
    let wrapped_server = server_config.wrap_conn_server(Box::new(server_raw)).unwrap();
    let (mut cr, mut cw) = tokio::io::split(wrapped_client);
    let (mut sr, mut sw) = tokio::io::split(wrapped_server);

    let server_task = async move {
        let mut buf = vec![0u8; "hello server".len()];
        sr.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello server");
        sw.write_all(b"hello client").await.unwrap();
        sw.flush().await.unwrap();
    };
    let client_task = async move {
        cw.write_all(b"hello server").await.unwrap();
        cw.flush().await.unwrap();
        let mut response = vec![0u8; "hello client".len()];
        cr.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"hello client");
    };
    let (_, _) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(server_task, client_task)
    })
    .await
    .expect("yggdrasil handshake timed out");

    let guard = fake.state.lock().unwrap();
    assert_eq!(guard.join_calls, 1, "join calls");
    assert!(guard.has_joined_calls >= 1, "server must verify through hasJoined");
    assert_eq!(guard.bound_profile, guard.profile_id);
}

#[tokio::test]
async fn handshake_fails_when_yggdrasil_login_fails() {
    let config = Config {
        profiles: vec![],
        password: String::new(),
        rsa_private_key: vec![],
        rsa_public_key: vec![],
        hostname: "localhost".into(),
        paddings: vec![],
        no_padding: true,
        data_channel: String::new(),
        padding_channel: String::new(),
        protocol_version: 0,
        yggdrasil: Some(Yggdrasil {
            api: "http://127.0.0.1:1/api/yggdrasil".into(),
            username: "user@example.com".into(),
            password: "password".into(),
            player: String::new(),
            allow: Vec::new(),
        }),
    };
    let (_keep, raw) = tokio::io::duplex(1024);
    let err = crate::finalmask::xmc::conn::handshake_phase(
        Box::new(raw),
        true,
        &config,
        &[],
        "xmc:pad",
        None,
    )
    .await
    .err()
    .expect("login should fail");
    assert!(err.to_string().contains("yggdrasil login:"), "{err}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn yggdrasil_allow_list_rejects_unlisted_player() {
    let fake = fake_yggdrasil().await;
    let api = fake.server.api();
    let profile_uuid = normalize_minecraft_uuid("0123456789abcdef0123456789abcdef").unwrap();

    let private_key = derivation::derive_rsa_key("yggdrasil-allow-seed").unwrap();
    let private_der =
        rsa::pkcs1::EncodeRsaPrivateKey::to_pkcs1_der(&private_key).unwrap().as_bytes().to_vec();
    let public_der =
        rsa::RsaPublicKey::from(&private_key).to_public_key_der().unwrap().as_bytes().to_vec();
    let server_config = Config {
        profiles: vec![],
        password: String::new(),
        rsa_private_key: private_der,
        rsa_public_key: public_der,
        hostname: "localhost".into(),
        paddings: vec![],
        no_padding: true,
        data_channel: String::new(),
        padding_channel: String::new(),
        protocol_version: 777,
        yggdrasil: Some(Yggdrasil {
            api: api.clone(),
            username: String::new(),
            password: String::new(),
            player: String::new(),
            allow: vec![YggdrasilAllow { uuid: [0x99; 16], name: "Other".into() }],
        }),
    };

    let (mut client, server_raw) = tokio::io::duplex(256 * 1024);
    #[allow(clippy::disallowed_methods, reason = "测试：Yggdrasil allow-list 握手服务端任务")]
    let server_task = tokio::spawn(async move {
        conn::handshake_phase(Box::new(server_raw), false, &server_config, &[], "xmc:pad", None)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    });

    let mut handshake = Vec::new();
    protocol::write_varint(&mut handshake, 777).unwrap();
    protocol::write_string(&mut handshake, "localhost").unwrap();
    protocol::write_u16_be(&mut handshake, 25565).unwrap();
    protocol::write_varint(&mut handshake, 2).unwrap();
    let mut packet = Vec::new();
    protocol::write_packet(&mut packet, 0x00, &handshake).unwrap();
    client.write_all(&packet).await.unwrap();

    let mut start = Vec::new();
    protocol::write_string(&mut start, "SkinUser").unwrap();
    protocol::write_uuid(&mut start, &profile_uuid).unwrap();
    packet.clear();
    protocol::write_packet(&mut packet, 0x00, &start).unwrap();
    client.write_all(&packet).await.unwrap();

    let (packet_id, data) = conn::read_packet_async(&mut client).await.unwrap();
    assert_eq!(packet_id, 0x01, "encryption request");
    let mut cursor = std::io::Cursor::new(data.as_slice());
    let server_id_field = protocol::read_string(&mut cursor).unwrap();
    let server_public_key = protocol::read_bytes(&mut cursor).unwrap();
    let verify_token = protocol::read_bytes(&mut cursor).unwrap();
    assert!(protocol::read_bool(&mut cursor).unwrap());

    let shared_secret = [0x33; 16];
    let server_id = minecraft_server_id(&server_id_field, &shared_secret, &server_public_key);
    let auth = test_auth(&api, "SkinUser");
    auth.join(&server_id).await.unwrap();

    let public =
        <rsa::RsaPublicKey as rsa::pkcs8::DecodePublicKey>::from_public_key_der(&server_public_key)
            .unwrap();
    let mut rng = rsa::rand_core::OsRng;
    let encrypted_shared = public.encrypt(&mut rng, rsa::Pkcs1v15Encrypt, &shared_secret).unwrap();
    let encrypted_token = public.encrypt(&mut rng, rsa::Pkcs1v15Encrypt, &verify_token).unwrap();
    let mut response = Vec::new();
    protocol::write_bytes(&mut response, &encrypted_shared).unwrap();
    protocol::write_bytes(&mut response, &encrypted_token).unwrap();
    packet.clear();
    protocol::write_packet(&mut packet, 0x01, &response).unwrap();
    client.write_all(&packet).await.unwrap();

    let result = server_task.await.unwrap().expect_err("allow list must reject");
    assert!(result.contains("authentication rejected"), "{result}");
    let mut encrypted = Vec::new();
    client.read_to_end(&mut encrypted).await.unwrap();
    assert!(!encrypted.is_empty(), "allow-list rejection must send Login Disconnect");
    let mut plain = encrypted;
    crate::finalmask::xmc::cfb8::Cfb8Dec::new(&shared_secret, &shared_secret).decrypt(&mut plain);
    let mut cursor = std::io::Cursor::new(plain.as_slice());
    let (packet_id, data) = protocol::read_packet(&mut cursor).unwrap();
    assert_eq!(packet_id, 0, "login disconnect");
    let reason = protocol::read_string(&mut std::io::Cursor::new(data.as_slice())).unwrap();
    assert_eq!(reason, r#"{"translate":"multiplayer.disconnect.not_whitelisted"}"#);
}

#[test]
fn verifier_cache_reuses_same_api_root() {
    let first = yggdrasil_verifier_for("https://skin.example.com/api/yggdrasil").unwrap();
    let second = yggdrasil_verifier_for("https://skin.example.com/api/yggdrasil/").unwrap();
    assert!(Arc::ptr_eq(&first, &second), "verifier must be reused for the same API root");
}

#[test]
fn auth_for_requires_client_credentials() {
    let err = yggdrasil_auth_for("https://skin.example.com/api/yggdrasil", "", "p", "")
        .err()
        .expect("missing username must reject");
    assert_eq!(err, "yggdrasil username and password are required on client");
    let err = yggdrasil_auth_for("https://skin.example.com/api/yggdrasil", "u", "", "")
        .err()
        .expect("missing password must reject");
    assert_eq!(err, "yggdrasil username and password are required on client");
}

#[test]
fn legacy_profile_only_has_signed_textures_property() {
    let profile = Profile {
        username: "TestUser".into(),
        uuid: [0x42; 16],
        textures_value: "tv".into(),
        textures_signature: "ts".into(),
    };
    let login = LoginProfile::from_config(&profile);
    assert_eq!(login.properties.len(), 1);
    let textures = login.textures().unwrap();
    assert!(textures.signed);
    assert_eq!(textures.value, "tv");
    assert_eq!(textures.signature, "ts");
}
