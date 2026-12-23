//! `google-drive` 槽位/媒体帧线协议行为锚（Go `drive.go` @ `c932fd8f`）：
//! fake Drive HTTP 服务（`/token`、`/files/generateIds`、`/files` 目录查询、
//! `/files/{id}` 读/PATCH/DELETE、`/upload/files` multipart 写 + 256KiB block tag
//! + Range 206）+ 真 `DriveStorage` + 真 `dial`/`serve` 槽位端到端。

#![allow(clippy::disallowed_methods)]
#![allow(clippy::unwrap_used)]
#![allow(clippy::print_stderr)]

use std::{
    collections::BTreeMap,
    convert::Infallible,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::{body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use serde_json::json;
use tokio::{net::TcpListener, sync::Mutex};
use xray_transport::dialer::StreamSettings;
use xray_transport_xdrive::{
    Config, DriveStorage, dial, serve,
    slots::{SLOT_BODY_HEADER, SLOT_STREAM, SLOT_TAG_BLOCK, SlotFrame},
    storage::{
        DriveFile, SlotStore, Storage, reset_shared_storage, reset_test_storage_factory,
        set_test_storage_factory,
    },
};

static SERIAL: Mutex<()> = Mutex::const_new(());

#[derive(Clone, Default)]
struct FakeFile {
    id: String,
    name: String,
    description: String,
    properties: BTreeMap<String, String>,
    data: Vec<u8>,
    mime_type: String,
    parents: Vec<String>,
    created_time: String,
}

#[derive(Default)]
struct MockState {
    files: BTreeMap<String, FakeFile>,
    next_id: usize,
    tokens: usize,
    token_status: u16,
    token_body: String,
    unauthorized_left: usize,
    fail_once_upload: bool,
    /// 下一次写（POST/PATCH）在落盘后返回该状态（模拟回复丢失）。
    storage_fail_after_store: Option<u16>,
    /// 下一次写（POST/PATCH）直接返回该状态（不落盘）。
    fail_without_store: Option<u16>,
    /// 首次 alt=media GET 返回截断的 200（触发 Range 续传）。
    truncate_media_once: bool,
    media_ranges: Vec<Option<String>>,
    generate_ids_calls: usize,
    generate_ids_invalid: bool,
    redirect_status: Option<(u16, String)>,
    upload_calls: usize,
    media_calls: usize,
}

fn find_sub(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn rfind_sub(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).rposition(|w| w == needle)
}

fn query_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            },
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                if let Ok(v) = u8::from_str_radix(hex, 16) {
                    out.push(v);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            },
            b => {
                out.push(b);
                i += 1;
            },
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

fn query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(query_decode(v));
            }
        }
    }
    None
}

/// 解析 q 里的 `name = 'x'` / `name contains 'x'`（反斜杠转义 `\'`/`\\`）。
fn query_name_conditions(q: &str) -> Vec<(bool, String)> {
    let mut out = Vec::new();
    let bytes = q.as_bytes();
    for marker in ["name = '", "name contains '"] {
        let exact = marker.starts_with("name =");
        let mut search_from = 0;
        while let Some(pos) = q[search_from..].find(marker) {
            let start = search_from + pos + marker.len();
            let mut value = String::new();
            let mut i = start;
            while i < bytes.len() {
                match bytes[i] {
                    b'\\' if i + 1 < bytes.len() => {
                        value.push(bytes[i + 1] as char);
                        i += 2;
                    },
                    b'\'' => break,
                    b => {
                        value.push(b as char);
                        i += 1;
                    },
                }
            }
            out.push((exact, value));
            search_from = (i + 1).min(q.len());
        }
    }
    out
}

fn parse_multipart(content_type: &str, body: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let boundary = content_type
        .split_once("boundary=")
        .map(|(_, b)| b.trim().trim_matches('"').to_string())?;
    let start = format!("--{boundary}\r\n").into_bytes();
    if !body.starts_with(&start) {
        return None;
    }
    let first_head = find_sub(&body[start.len()..], b"\r\n\r\n")? + start.len();
    let meta_start = first_head + 4;
    let mid_marker =
        format!("\r\n--{boundary}\r\nContent-Type: application/octet-stream\r\n\r\n").into_bytes();
    let mid = find_sub(&body[meta_start..], &mid_marker)? + meta_start;
    let metadata = body[meta_start..mid].to_vec();
    let data_start = mid + mid_marker.len();
    let tail = format!("\r\n--{boundary}--\r\n").into_bytes();
    let data_end = rfind_sub(&body[data_start..], &tail)? + data_start;
    Some((metadata, body[data_start..data_end].to_vec()))
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m as u32, d as u32)
}

fn utc_parts(t: SystemTime) -> (i64, u32, u32, u32, u32, u32) {
    let secs = t.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    (y, m, d, (rem / 3600) as u32, ((rem % 3600) / 60) as u32, (rem % 60) as u32)
}

fn rfc3339_now(t: SystemTime) -> String {
    let (y, m, d, hh, mm, ss) = utc_parts(t);
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

fn http_date_now(t: SystemTime) -> String {
    let (y, m, d, hh, mm, ss) = utc_parts(t);
    let days = t.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64 / 86_400;
    let weekday = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][(days.rem_euclid(7)) as usize];
    let month =
        ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
            [(m - 1) as usize];
    format!("{weekday}, {d:02} {month} {y:04} {hh:02}:{mm:02}:{ss:02} GMT")
}

fn full(status: StatusCode, body: impl Into<Bytes>) -> Result<Response<Full<Bytes>>, Infallible> {
    Ok(Response::builder().status(status).body(Full::new(body.into())).unwrap())
}

fn full_with_headers(
    status: StatusCode,
    headers: Vec<(&'static str, String)>,
    body: impl Into<Bytes>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let mut builder = Response::builder().status(status);
    for (k, v) in headers {
        builder = builder.header(k, v);
    }
    Ok(builder.body(Full::new(body.into())).unwrap())
}

fn file_json(f: &FakeFile) -> serde_json::Value {
    json!({
        "id": f.id,
        "name": f.name,
        "mimeType": f.mime_type,
        "description": f.description,
        "trashed": false,
        "parents": f.parents,
        "properties": f.properties,
        "createdTime": f.created_time,
    })
}

fn apply_metadata(file: &mut FakeFile, meta: &serde_json::Value, create: bool) {
    if let Some(v) = meta.get("description").and_then(|v| v.as_str()) {
        file.description = v.to_string();
    }
    if let Some(props) = meta.get("properties").and_then(|v| v.as_object()) {
        for (k, v) in props {
            if let Some(s) = v.as_str() {
                file.properties.insert(k.clone(), s.to_string());
            }
        }
    }
    if create {
        file.name = meta.get("name").and_then(|v| v.as_str()).unwrap_or_default().to_string();
        file.mime_type = meta
            .get("mimeType")
            .and_then(|v| v.as_str())
            .unwrap_or("application/octet-stream")
            .to_string();
        if let Some(arr) = meta.get("parents").and_then(|v| v.as_array()) {
            file.parents = arr.iter().filter_map(|x| x.as_str().map(ToString::to_string)).collect();
        }
        file.created_time = rfc3339_now(SystemTime::now());
    }
}

async fn handle(
    req: Request<Incoming>,
    state: Arc<Mutex<MockState>>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let method = req.method().clone();
    let path_q = req.uri().path_and_query().map(|p| p.as_str().to_string()).unwrap_or_default();
    let (path, query) = path_q.split_once('?').unwrap_or((path_q.as_str(), ""));
    let range_header =
        req.headers().get("range").and_then(|v| v.to_str().ok()).map(ToString::to_string);
    let content_type = req
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let body = req.into_body().collect().await.map(|c| c.to_bytes()).unwrap_or_default();

    let mut st = state.lock().await;

    if path == "/token" {
        st.tokens += 1;
        if st.token_status != 0 {
            return full(StatusCode::from_u16(st.token_status).unwrap(), st.token_body.clone());
        }
        return full(StatusCode::OK, r#"{"access_token":"fake-token","expires_in":3600}"#);
    }
    if let Some((status, location)) = st.redirect_status.take() {
        return full_with_headers(
            StatusCode::from_u16(status).unwrap(),
            vec![("Location", location)],
            "",
        );
    }
    if st.unauthorized_left > 0 {
        st.unauthorized_left -= 1;
        return full(StatusCode::UNAUTHORIZED, "");
    }

    // GET /files/generateIds
    if method == http::Method::GET && path == "/files/generateIds" {
        st.generate_ids_calls += 1;
        let count: usize = query_param(query, "count").and_then(|v| v.parse().ok()).unwrap_or(0);
        if st.generate_ids_invalid {
            return full(StatusCode::OK, json!({"ids": ["bad/id"]}).to_string());
        }
        let ids: Vec<String> = (0..count)
            .map(|_| {
                st.next_id += 1;
                format!("gid_{}", st.next_id)
            })
            .collect();
        return full(StatusCode::OK, json!({"ids": ids}).to_string());
    }

    // POST/PATCH /upload/files[/{id}]?uploadType=multipart
    if path == "/upload/files" || path.starts_with("/upload/files/") {
        st.upload_calls += 1;
        if st.fail_once_upload {
            st.fail_once_upload = false;
            return full(StatusCode::TOO_MANY_REQUESTS, "");
        }
        if let Some(code) = st.fail_without_store.take() {
            return full(StatusCode::from_u16(code).unwrap(), "");
        }
        let Some((meta_bytes, media)) = parse_multipart(&content_type, &body) else {
            return full(StatusCode::BAD_REQUEST, "bad multipart");
        };
        let meta: serde_json::Value = serde_json::from_slice(&meta_bytes).unwrap_or(json!({}));
        let patch_id = path.strip_prefix("/upload/files/").map(|s| s.to_string());
        let create = patch_id.is_none();
        let id = if let Some(id) = patch_id.clone() {
            if !st.files.contains_key(&id) {
                return full(StatusCode::NOT_FOUND, "");
            }
            id
        } else {
            let meta_id = meta.get("id").and_then(|v| v.as_str()).unwrap_or_default().to_string();
            if meta_id.is_empty() {
                st.next_id += 1;
                format!("fid_{}", st.next_id)
            } else {
                meta_id
            }
        };
        let file = st.files.entry(id.clone()).or_default();
        file.id = id.clone();
        apply_metadata(file, &meta, create);
        file.data = media;
        if let Some(code) = st.storage_fail_after_store.take() {
            return full(StatusCode::from_u16(code).unwrap(), "");
        }
        return full(StatusCode::OK, json!({"id": id}).to_string());
    }

    // POST /files —— inline 创建（metadata JSON，description 携带载荷）。
    if method == http::Method::POST && path == "/files" {
        if let Some(code) = st.fail_without_store.take() {
            return full(StatusCode::from_u16(code).unwrap(), "");
        }
        let meta: serde_json::Value = serde_json::from_slice(&body).unwrap_or(json!({}));
        let id = {
            let meta_id = meta.get("id").and_then(|v| v.as_str()).unwrap_or_default().to_string();
            if meta_id.is_empty() {
                st.next_id += 1;
                format!("fid_{}", st.next_id)
            } else {
                meta_id
            }
        };
        let file = st.files.entry(id.clone()).or_default();
        file.id = id.clone();
        apply_metadata(file, &meta, true);
        if let Some(code) = st.storage_fail_after_store.take() {
            return full(StatusCode::from_u16(code).unwrap(), "");
        }
        return full(StatusCode::OK, json!({"id": id}).to_string());
    }

    // GET /files?q=... (listing)
    if method == http::Method::GET && path == "/files" {
        let q = query_param(query, "q").unwrap_or_default();
        let conditions = query_name_conditions(&q);
        let mut files = Vec::new();
        for f in st.files.values() {
            let matched = conditions.iter().any(|(exact, value)| {
                if *exact { f.name == *value } else { f.name.starts_with(value.as_str()) }
            });
            if matched {
                files.push(file_json(f));
            }
        }
        return full_with_headers(
            StatusCode::OK,
            vec![("Date", http_date_now(SystemTime::now()))],
            json!({"files": files}).to_string(),
        );
    }

    // /files/{id}
    if let Some(rest) = path.strip_prefix("/files/") {
        let id = query_decode(rest);
        if method == http::Method::DELETE {
            return if st.files.remove(&id).is_some() {
                full(StatusCode::NO_CONTENT, "")
            } else {
                full(StatusCode::NOT_FOUND, "")
            };
        }
        if method == http::Method::PATCH {
            if let Some(code) = st.fail_without_store.take() {
                return full(StatusCode::from_u16(code).unwrap(), "");
            }
            let meta: serde_json::Value = serde_json::from_slice(&body).unwrap_or(json!({}));
            let Some(file) = st.files.get_mut(&id) else {
                return full(StatusCode::NOT_FOUND, "");
            };
            apply_metadata(file, &meta, false);
            if let Some(code) = st.storage_fail_after_store.take() {
                return full(StatusCode::from_u16(code).unwrap(), "");
            }
            return full(StatusCode::OK, json!({"id": id}).to_string());
        }
        let Some(file) = st.files.get(&id).cloned() else {
            return full(StatusCode::NOT_FOUND, "");
        };
        if query.contains("alt=media") {
            st.media_calls += 1;
            st.media_ranges.push(range_header.clone());
            if st.truncate_media_once && range_header.is_none() {
                st.truncate_media_once = false;
                let cut = (SLOT_BODY_HEADER + SLOT_TAG_BLOCK + SLOT_BODY_HEADER + 500)
                    .min(file.data.len());
                return full(StatusCode::OK, file.data[..cut].to_vec());
            }
            if let Some(range) = range_header {
                let spec = range.strip_prefix("bytes=").unwrap_or_default();
                let (start, end) = spec.split_once('-').unwrap_or((spec, ""));
                let start: usize = start.parse().unwrap_or(0);
                let total = file.data.len();
                if start >= total {
                    return full(StatusCode::RANGE_NOT_SATISFIABLE, "");
                }
                let end: usize = end.parse().unwrap_or(total - 1).min(total - 1);
                let slice = file.data[start..=end].to_vec();
                return full_with_headers(
                    StatusCode::PARTIAL_CONTENT,
                    vec![("Content-Range", format!("bytes {start}-{end}/{total}"))],
                    slice,
                );
            }
            return full(StatusCode::OK, file.data);
        }
        return full(StatusCode::OK, file_json(&file).to_string());
    }

    full(StatusCode::NOT_FOUND, "")
}

async fn start_mock() -> (Arc<Mutex<MockState>>, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let state = Arc::new(Mutex::new(MockState::default()));
    let server_state = Arc::clone(&state);
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else { break };
            let state = Arc::clone(&server_state);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let state = Arc::clone(&state);
                    async move { handle(req, state).await }
                });
                let _ = http1::Builder::new().serve_connection(TokioIo::new(tcp), svc).await;
            });
        }
    });
    (state, base)
}

fn drive_settings(service: &str) -> StreamSettings {
    StreamSettings::from_json(Some(&json!({
        "network": "xdrive",
        "xdriveSettings": {
            "service": service,
            "remoteFolder": "folder-id",
            "secrets": ["client", "secret", "refresh"],
            "concurrency": 4,
            "segmentBytes": 524288,
            "pollIntervalMs": 5,
            "maxPollIntervalMs": 20,
            "eagerWindowMs": 200,
            "sessionTtlSeconds": 1,
        },
    })))
}

fn new_storage(base: &str) -> Arc<DriveStorage> {
    let settings = drive_settings("google-drive");
    let config = Config::from_settings(&settings).unwrap();
    Arc::new(DriveStorage::new(&settings, &config).unwrap().with_base_url(base))
}

#[tokio::test]
async fn drive_token_cached_across_requests() {
    let (state, base) = start_mock().await;
    let storage = new_storage(&base);
    for _ in 0..3 {
        storage.list("sessions").await.unwrap();
    }
    assert_eq!(state.lock().await.tokens, 1, "token endpoint must be hit once");
}

#[tokio::test]
async fn drive_base_close_stops_client() {
    let (state, base) = start_mock().await;
    let storage = new_storage(&base);
    storage.list("sessions").await.unwrap();
    Storage::close(storage.as_ref()).await.unwrap();
    let err = storage.list("sessions").await.unwrap_err();
    assert!(err.to_string().contains("closed"), "{err}");
    assert_eq!(state.lock().await.tokens, 1, "token fetch once; closed base sends no request");
}

#[tokio::test]
async fn drive_take_ids_contract() {
    let (state, base) = start_mock().await;
    let storage = new_storage(&base);
    let ids = SlotStore::take_ids(storage.as_ref(), 4).await.unwrap();
    assert_eq!(ids.len(), 2 * (4 + 1) + 1);
    for id in &ids {
        assert!(xray_transport_xdrive::slots::slot_id_pattern(id), "bad id {id}");
    }
    assert_eq!(state.lock().await.generate_ids_calls, 1);
    state.lock().await.generate_ids_invalid = true;
    let err = SlotStore::take_ids(storage.as_ref(), 4).await.unwrap_err();
    assert!(err.to_string().contains("invalid Drive ID batch"), "got {err}");
}

#[tokio::test]
async fn drive_lookup_create_and_delete_cleanup() {
    let (state, base) = start_mock().await;
    let storage = new_storage(&base);
    let create = |id: &'static str, name: &'static str, desc: &'static str| {
        let storage = Arc::clone(&storage);
        async move {
            SlotStore::write_file(
                storage.as_ref(),
                id,
                name,
                DriveFile { description: desc.to_string(), ..DriveFile::default() },
                None,
                &[],
                None,
            )
            .await
        }
    };
    create("a1", "streams/sess/c2s/s0", "d1").await.unwrap();
    create("a2", "streams/sess/s2c/s0", "d2").await.unwrap();
    create("a3", "streams/other/c2s/s0", "d3").await.unwrap();
    create("ann1", "sessions/123-sess", "cmluZw==").await.unwrap();

    let streams = storage.list("streams").await.unwrap();
    let names: Vec<&str> = streams.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec!["other", "sess"]);

    let sessions = storage.list("sessions").await.unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].name, "123-sess");
    assert_eq!(sessions[0].drive_id, "ann1");
    assert_eq!(sessions[0].drive_description, "cmluZw==");
    assert!(sessions[0].created.is_some());

    let cleanup = SlotStore::lookup(storage.as_ref(), "streams/sess", true).await.unwrap();
    let mut ids: Vec<&String> = cleanup.keys().collect();
    ids.sort();
    assert_eq!(ids, vec!["a1", "a2"]);
    assert!(SlotStore::lookup(storage.as_ref(), "bad/path/x", true).await.is_err());
    assert!(
        SlotStore::lookup(storage.as_ref(), "streams", false).await.unwrap().contains_key("sess")
    );

    storage.delete("streams/sess").await.unwrap();
    let st = state.lock().await;
    assert!(st.files.contains_key("a3"), "other session must stay");
    assert!(!st.files.contains_key("a1") && !st.files.contains_key("a2"));
}

#[tokio::test]
async fn drive_write_file_block_tags_and_range_resume() {
    let (state, base) = start_mock().await;
    let storage = new_storage(&base);
    let payload: Vec<u8> = (0..(SLOT_TAG_BLOCK + 1000)).map(|i| (i % 251) as u8).collect();
    let seq = 42i64;
    let tag = seq.to_be_bytes();
    SlotStore::write_file(
        storage.as_ref(),
        "media1",
        "streams/s/c2s/m1",
        DriveFile { description: "frame".to_string(), ..DriveFile::default() },
        Some(&payload),
        &tag,
        None,
    )
    .await
    .unwrap();
    {
        let st = state.lock().await;
        let data = &st.files["media1"].data;
        assert_eq!(data.len(), payload.len() + 2 * SLOT_BODY_HEADER);
        assert_eq!(&data[..8], &tag);
        assert_eq!(&data[8..8 + SLOT_TAG_BLOCK], &payload[..SLOT_TAG_BLOCK]);
        let second = 8 + SLOT_TAG_BLOCK;
        assert_eq!(&data[second..second + 8], &tag);
        assert_eq!(&data[second + 8..], &payload[SLOT_TAG_BLOCK..]);
    }

    let frame = SlotFrame {
        request_w1: false,
        seq,
        mode: SLOT_STREAM,
        size: payload.len(),
        ..SlotFrame::default()
    };
    let read_all = |storage: Arc<DriveStorage>, frame: SlotFrame| async move {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let verified = Arc::new(std::sync::atomic::AtomicI64::new(-1));
        let writer = tokio::spawn(async move {
            SlotStore::read_frame_stream(storage.as_ref(), "media1", &frame, tx, verified).await
        });
        let mut out = Vec::new();
        while let Some(chunk) = rx.recv().await {
            out.extend_from_slice(&chunk);
        }
        writer.await.unwrap().unwrap();
        out
    };
    let got = read_all(Arc::clone(&storage), frame.clone()).await;
    assert_eq!(got, payload);
    {
        let st = state.lock().await;
        assert_eq!(st.media_calls, 1);
        assert!(st.media_ranges[0].is_none(), "first read should not use Range");
    }

    // 首次 200 截断（合法 Content-Length 但只到第二块中段）→ 第二次带 Range 续传。
    state.lock().await.truncate_media_once = true;
    state.lock().await.media_ranges.clear();
    let got = read_all(Arc::clone(&storage), frame.clone()).await;
    assert_eq!(got, payload, "range resume must reassemble the payload");
    {
        let st = state.lock().await;
        let ranges: Vec<&Option<String>> = st.media_ranges.iter().collect();
        assert!(
            ranges.iter().any(|r| r.as_deref().is_some_and(|v| v.starts_with("bytes=262152-"))),
            "expected a Range resume from the second block, got {ranges:?}"
        );
        assert!(st.media_ranges.iter().filter(|r| r.is_some()).count() == 1);
    }
}

#[tokio::test]
async fn drive_write_file_claim_readback_and_refusal() {
    let (state, base) = start_mock().await;
    let storage = new_storage(&base);
    let mut props = std::collections::HashMap::new();
    props.insert("xdriveAccepted".to_string(), "owner1".to_string());
    // 落盘后回复 409（歧义失败）：claim 读回属性匹配 → 成功。
    state.lock().await.storage_fail_after_store = Some(409);
    SlotStore::write_file(
        storage.as_ref(),
        "claim1",
        "sessions/1-claim",
        DriveFile { properties: props, ..DriveFile::default() },
        None,
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        state.lock().await.files["claim1"].properties.get("xdriveAccepted").map(String::as_str),
        Some("owner1")
    );

    // 既有 claim 对象 + 不同 owner：写失败后读回属性不匹配 → AnnouncementClaimed。
    let mut props2 = std::collections::HashMap::new();
    props2.insert("xdriveAccepted".to_string(), "owner2".to_string());
    state.lock().await.fail_without_store = Some(409);
    let err = SlotStore::write_file(
        storage.as_ref(),
        "claim1",
        "",
        DriveFile { properties: props2, ..DriveFile::default() },
        None,
        &[],
        None,
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("already claimed"), "got {err}");

    // 400/413 on POST → refused payload（不可重试/不可读回）。
    state.lock().await.fail_without_store = Some(413);
    let err = SlotStore::write_file(
        storage.as_ref(),
        "claim2",
        "sessions/2-claim",
        DriveFile::default(),
        None,
        &[],
        None,
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("HTTP 413"), "got {err}");
}

#[tokio::test]
async fn drive_redirect_rules() {
    let (state, base2) = start_mock().await;
    let storage2 = new_storage(&base2);
    // GET 到 http 目标（非 https）不跟随 → 302 按错误返回。
    state.lock().await.redirect_status = Some((302, "http://127.0.0.1:1/plain".to_string()));
    let err = SlotStore::get_media(storage2.as_ref(), "x", 16).await.unwrap_err();
    assert!(err.to_string().contains("HTTP 302"), "got {err}");
    // POST 即使 https 也不跟随（仅 GET 重定向）；claim 属性让失败后走一次
    // 非重试读回面，避免 45s exact probe 宽限窗。
    state.lock().await.redirect_status = Some((302, "https://example.invalid/upload".to_string()));
    let mut props = std::collections::HashMap::new();
    props.insert("xdriveAccepted".to_string(), "owner".to_string());
    let err = SlotStore::write_file(
        storage2.as_ref(),
        "x",
        "sessions/redir",
        DriveFile { properties: props, ..DriveFile::default() },
        None,
        &[],
        None,
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("HTTP 302"), "got {err}");
}

/// 端到端：真 `dial` → 真 `serve` 经 fake Drive HTTP（generateIds/lookup/
/// writeFile multipart + block tag/readFrameStream Range）双向 300KB。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn drive_slot_transport_e2e() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use xray_common::net::{
        address::Address, destination::Destination, network::Network, port::Port,
    };
    use xray_transport::listener_registry::ConnHandler;

    let _guard = SERIAL.lock().await;
    let (state, base) = start_mock().await;
    reset_shared_storage();
    let factory_base = base.clone();
    set_test_storage_factory(Arc::new(move |s: &StreamSettings| {
        let config = Config::from_settings(s)?;
        let storage: Arc<dyn Storage> =
            Arc::new(DriveStorage::new(s, &config)?.with_base_url(&factory_base));
        Ok(storage)
    }));
    let settings = drive_settings("google-drive");
    let (conn_tx, mut conn_rx) =
        tokio::sync::mpsc::channel::<Box<dyn xray_transport::connection::Connection>>(4);
    let handler: ConnHandler = Arc::new(move |conn| {
        let conn_tx = conn_tx.clone();
        tokio::spawn(async move {
            let _ = conn_tx.send(conn).await;
        });
    });
    let listener =
        serve("127.0.0.1:0".parse().unwrap(), settings.clone(), Default::default(), handler)
            .await
            .unwrap();
    let dest = Destination::new(Address::new_domain("xdrive.test"), Port::new(443), Network::TCP);
    let client = dial(&dest, &Default::default(), &settings).await.unwrap();
    let mut server = tokio::time::timeout(Duration::from_secs(10), conn_rx.recv())
        .await
        .expect("listener must accept the announced session in time")
        .expect("handler channel closed");

    let payload: Vec<u8> = (0..300_000usize).map(|i| (i % 251) as u8).collect();
    let expected = payload.clone();
    let expected_for_client = expected.clone();
    let client_task = tokio::spawn(async move {
        let mut client = client;
        client.write_all(&payload).await.unwrap();
        let mut echoed = vec![0u8; expected_for_client.len()];
        tokio::time::timeout(Duration::from_secs(30), client.read_exact(&mut echoed))
            .await
            .expect("downlink must arrive in time")
            .unwrap();
        assert_eq!(echoed, expected_for_client);
        client
    });
    let mut received = vec![0u8; expected.len()];
    tokio::time::timeout(Duration::from_secs(30), server.read_exact(&mut received))
        .await
        .expect("uplink must arrive in time")
        .unwrap();
    assert_eq!(received, expected);
    server.write_all(&received).await.unwrap();
    let mut client = client_task.await.unwrap();

    let (cres, sres) = tokio::join!(client.shutdown(), server.shutdown());
    cres.unwrap();
    sres.unwrap();
    drop(listener);

    let mut reclaimed = false;
    for _ in 0..60 {
        tokio::time::sleep(Duration::from_millis(250)).await;
        let st = state.lock().await;
        if !st.files.values().any(|f| f.name.starts_with("streams~")) {
            reclaimed = true;
            break;
        }
    }
    let st = state.lock().await;
    assert!(reclaimed, "collector must reclaim the streams objects");
    assert!(st.generate_ids_calls >= 1, "slot path must use generateIds");
    assert!(st.upload_calls >= 2, "multipart uploads must be used for slot writes");
    assert!(st.media_calls >= 1, "slot stream media reads must use alt=media");
    assert!(
        st.files.values().any(|f| f.name.starts_with("sessions~")),
        "Drive announcement must be retained for the readback window"
    );
    drop(st);
    reset_test_storage_factory();
    reset_shared_storage();
}
