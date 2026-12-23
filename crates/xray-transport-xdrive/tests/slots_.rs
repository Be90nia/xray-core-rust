//! xdrive 槽位 wire v2 端到端行为锚（Go `slots.go` @ c932fd8f）：
//! 真 dial → 真 serve → `take_ids` 槽位分配 → lazy 环公告 → `xdriveAccepted`
//! claim → 双向数据（inline ≤16KiB / stream + 256KiB block tag）→ collector 回收。
//!
//! 夹具 [`MemSlots`] 实现新 [`SlotStore`] 契约（读取/写入/媒体帧/环/目录列举），
//! 字节语义对齐 Go `drive.go` 的 `writeFile`/`readFrameStream`（tag 前缀、Range
//! 由 `tests/drive_.rs` 的 HTTP fake 覆盖）。

#![allow(clippy::disallowed_methods)]
#![allow(clippy::unwrap_used)]
#![allow(clippy::print_stderr)]

use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, SystemTime},
};

use tokio::sync::Mutex;
use xray_transport::{dialer::StreamSettings, listener_registry::ConnHandler};
use xray_transport_xdrive::{
    Config, dial, serve,
    slots::{
        Ring, SLOT_BODY_HEADER, SLOT_INLINE, SLOT_READ_CHUNK, SLOT_STREAM, SLOT_TAG_BLOCK,
        SlotFrame, SlotTable, decode_slot, slot_blocks,
    },
    storage::{
        DriveFile, Entry, RefusedPayloadError, SlotStore, Storage, WriteCreditCheck, not_found,
        reset_test_storage_factory, set_test_storage_factory,
    },
};

static SERIAL: Mutex<()> = Mutex::const_new(());

#[derive(Clone)]
struct MemObject {
    id: String,
    name: String,
    description: String,
    properties: HashMap<String, String>,
    body: Vec<u8>,
    mime_type: String,
    parents: Vec<String>,
    created: SystemTime,
}

#[derive(Default)]
struct MemCore {
    next_id: usize,
    objects: HashMap<String, MemObject>,
    take_ids_calls: usize,
    claims: usize,
    /// (payload bytes, blocks) of each tagged media frame written.
    media_frames: Vec<(usize, usize)>,
}

struct MemSlots {
    core: Arc<parking_lot::Mutex<MemCore>>,
    /// 拒绝指定 seq 的 inline/stream 帧写（Go refusedPayload 面）。
    refuse_seq: parking_lot::Mutex<Option<i64>>,
}

fn flatten(name: &str) -> String {
    name.replace('/', "~")
}

fn tagged_body(payload: &[u8], tag: &[u8]) -> Vec<u8> {
    if tag.is_empty() {
        return payload.to_vec();
    }
    let mut body =
        Vec::with_capacity(payload.len() + slot_blocks(payload.len()) * SLOT_BODY_HEADER);
    for block in payload.chunks(SLOT_TAG_BLOCK) {
        body.extend_from_slice(tag);
        body.extend_from_slice(block);
    }
    body
}

impl MemSlots {
    fn new() -> Self {
        Self {
            core: Arc::new(parking_lot::Mutex::new(MemCore::default())),
            refuse_seq: parking_lot::Mutex::new(None),
        }
    }
}

#[async_trait::async_trait]
impl SlotStore for MemSlots {
    async fn take_ids(&self, depth: usize) -> std::io::Result<Vec<String>> {
        let mut core = self.core.lock();
        core.take_ids_calls += 1;
        let count = 2 * (depth + 1) + 1;
        let mut ids = Vec::with_capacity(count);
        for _ in 0..count {
            core.next_id += 1;
            ids.push(format!("id_{}", core.next_id));
        }
        Ok(ids)
    }

    async fn read_file(&self, id: &str, _fields: &str) -> std::io::Result<DriveFile> {
        let core = self.core.lock();
        let obj = core.objects.get(id).ok_or_else(not_found)?;
        Ok(DriveFile {
            properties: obj.properties.clone(),
            mime_type: obj.mime_type.clone(),
            trashed: false,
            created_time: String::new(),
            id: obj.id.clone(),
            name: obj.name.clone(),
            description: obj.description.clone(),
            parents: obj.parents.clone(),
        })
    }

    async fn write_file(
        &self,
        id: &str,
        name: &str,
        file: DriveFile,
        payload: Option<&[u8]>,
        tag: &[u8],
        _check_ack: Option<Arc<dyn WriteCreditCheck>>,
    ) -> std::io::Result<()> {
        if let Some(frame) = decode_slot(&file.description) {
            let refuse = *self.refuse_seq.lock() == Some(frame.seq)
                && matches!(frame.mode, SLOT_INLINE | SLOT_STREAM);
            if refuse {
                return Err(std::io::Error::other(RefusedPayloadError(
                    "injected refusal".to_string(),
                )));
            }
        }
        let mut core = self.core.lock();
        if !name.is_empty() {
            let created = core.objects.get(id).map(|o| o.created).unwrap_or_else(SystemTime::now);
            let body = payload.map(|p| tagged_body(p, tag)).unwrap_or_default();
            core.objects.insert(
                id.to_string(),
                MemObject {
                    id: id.to_string(),
                    name: flatten(name),
                    description: file.description,
                    properties: file.properties,
                    body,
                    mime_type: if file.mime_type.is_empty() {
                        "application/octet-stream".to_string()
                    } else {
                        file.mime_type
                    },
                    parents: file.parents,
                    created,
                },
            );
        } else {
            let Some(obj) = core.objects.get_mut(id) else {
                return Err(not_found());
            };
            if !file.description.is_empty() {
                obj.description = file.description;
            }
            if !file.properties.is_empty() {
                for (k, v) in file.properties {
                    obj.properties.insert(k, v);
                }
            }
            if let Some(payload) = payload {
                obj.body = tagged_body(payload, tag);
            }
        }
        if let Some(payload) = payload {
            if !tag.is_empty() {
                core.media_frames.push((payload.len(), slot_blocks(payload.len())));
            }
        }
        Ok(())
    }

    async fn read_frame_stream(
        &self,
        id: &str,
        frame: &SlotFrame,
        out: tokio::sync::mpsc::Sender<Vec<u8>>,
        _verified: Arc<std::sync::atomic::AtomicI64>,
    ) -> std::io::Result<()> {
        let body = {
            let core = self.core.lock();
            core.objects.get(id).map(|o| o.body.clone()).ok_or_else(not_found)?
        };
        let blocks = slot_blocks(frame.size);
        let wire = |i: usize| i * SLOT_BODY_HEADER + (i * SLOT_TAG_BLOCK).min(frame.size);
        if body.len() != wire(blocks) {
            return Err(std::io::Error::other(format!(
                "media body has {} bytes, want {}",
                body.len(),
                wire(blocks)
            )));
        }
        for block in 0..blocks {
            let tag_off = block * (SLOT_TAG_BLOCK + SLOT_BODY_HEADER);
            let seq = i64::from_be_bytes(
                body[tag_off..tag_off + SLOT_BODY_HEADER].try_into().unwrap_or_default(),
            );
            if seq != frame.seq {
                return Err(std::io::Error::other(format!(
                    "block {block} tag {seq} != frame seq {}",
                    frame.seq
                )));
            }
            let start = block * SLOT_TAG_BLOCK;
            let end = (start + SLOT_TAG_BLOCK).min(frame.size);
            let mut at = start;
            while at < end {
                let mut size = SLOT_READ_CHUNK.min(end - at);
                if at == 0 {
                    size = size.min(4 << 10);
                }
                let off = tag_off + SLOT_BODY_HEADER + (at - start);
                out.send(body[off..off + size].to_vec())
                    .await
                    .map_err(|_| std::io::Error::other("body channel closed"))?;
                at += size;
            }
        }
        Ok(())
    }

    async fn read_ring(&self, session: &str, entry: &Entry) -> std::io::Result<Option<Ring>> {
        let data = if entry.drive_description.is_empty() {
            let core = self.core.lock();
            core.objects.get(&entry.drive_id).map(|o| o.body.clone()).unwrap_or_default()
        } else {
            match std_ext::encode::base64_decode(
                &entry.drive_description,
                std_ext::encode::Base64Alphabet::Std,
            ) {
                Ok(data) => data,
                Err(_) => return Ok(None),
            }
        };
        let mut unchecked = HashMap::new();
        Ok(xray_transport_xdrive::slots::decode_ring(&data, session, &mut unchecked))
    }

    async fn claim_announcement(&self, table: &mut SlotTable, owner: &str) -> std::io::Result<()> {
        let last = table
            .slots
            .len()
            .checked_sub(1)
            .ok_or_else(|| std::io::Error::other("empty slot table"))?;
        let mut properties = HashMap::new();
        properties.insert("xdriveAccepted".to_string(), owner.to_string());
        let file = DriveFile { properties, ..DriveFile::default() };
        self.write_file(
            &table.slots[last],
            &format!("{}/s{}", table.name, last),
            file,
            None,
            &[],
            None,
        )
        .await?;
        table.claimed = true;
        self.core.lock().claims += 1;
        Ok(())
    }

    async fn lookup(&self, path: &str, cleanup: bool) -> std::io::Result<HashMap<String, Entry>> {
        let dir = path.split('/').next().unwrap_or_default();
        if dir != "sessions" && dir != "streams" {
            return Err(std::io::Error::other(
                "Drive file does not belong to the announced session",
            ));
        }
        let core = self.core.lock();
        let mut entries = HashMap::new();
        let flat = flatten(path);
        if cleanup {
            for obj in core.objects.values() {
                let hit = if dir == "streams" {
                    obj.name == flat || obj.name.starts_with(&format!("{flat}~"))
                } else {
                    obj.name == flat
                };
                if hit {
                    entries.insert(obj.id.clone(), Entry::default());
                }
            }
            return Ok(entries);
        }
        if dir == "sessions" {
            let prefix = "sessions~";
            for obj in core.objects.values() {
                let Some(rest) = obj.name.strip_prefix(prefix) else { continue };
                if rest.contains('~') || rest.is_empty() {
                    continue;
                }
                entries.insert(
                    rest.to_string(),
                    Entry {
                        name: rest.to_string(),
                        created: Some(obj.created),
                        drive_id: obj.id.clone(),
                        drive_description: obj.description.clone(),
                        ..Entry::default()
                    },
                );
            }
        } else {
            let prefix = "streams~";
            for obj in core.objects.values() {
                let Some(rest) = obj.name.strip_prefix(prefix) else { continue };
                let sid = rest.split('~').next().unwrap_or("");
                if sid.is_empty() {
                    continue;
                }
                entries
                    .insert(sid.to_string(), Entry { name: sid.to_string(), ..Entry::default() });
            }
        }
        Ok(entries)
    }

    async fn delete_file(&self, id: &str) -> std::io::Result<()> {
        self.core.lock().objects.remove(id);
        Ok(())
    }

    async fn get_media(&self, id: &str, limit: usize) -> std::io::Result<Vec<u8>> {
        let core = self.core.lock();
        let obj = core.objects.get(id).ok_or_else(not_found)?;
        if obj.body.len() > limit {
            return Err(std::io::Error::other(xray_transport_xdrive::storage::DriveSizeError));
        }
        Ok(obj.body.clone())
    }

    fn cooling(&self) -> bool {
        false
    }
}

#[async_trait::async_trait]
impl Storage for MemSlots {
    async fn put(&self, name: &str, data: &[u8]) -> std::io::Result<()> {
        let mut core = self.core.lock();
        core.next_id += 1;
        let id = format!("obj_{}", core.next_id);
        core.objects.insert(
            id.clone(),
            MemObject {
                id,
                name: flatten(name),
                description: if data.len() <= 12 << 10 {
                    std_ext::encode::base64_encode(data, std_ext::encode::Base64Alphabet::Std, true)
                } else {
                    String::new()
                },
                properties: HashMap::new(),
                body: if data.len() <= 12 << 10 { Vec::new() } else { data.to_vec() },
                mime_type: "application/octet-stream".to_string(),
                parents: Vec::new(),
                created: SystemTime::now(),
            },
        );
        Ok(())
    }

    async fn get(&self, name: &str) -> std::io::Result<Vec<u8>> {
        let flat = flatten(name);
        let core = self.core.lock();
        let obj = core.objects.values().find(|o| o.name == flat).ok_or_else(not_found)?;
        if !obj.body.is_empty() {
            return Ok(obj.body.clone());
        }
        std_ext::encode::base64_decode(&obj.description, std_ext::encode::Base64Alphabet::Std)
            .map_err(|e| std::io::Error::other(format!("bad inline base64: {e}")))
    }

    async fn delete(&self, name: &str) -> std::io::Result<()> {
        let flat = flatten(name);
        let prefix = format!("{flat}~");
        let mut core = self.core.lock();
        core.objects.retain(|_, o| o.name != flat && !o.name.starts_with(&prefix));
        Ok(())
    }

    async fn list(&self, prefix: &str) -> std::io::Result<Vec<Entry>> {
        let mut entries: Vec<Entry> = self.lookup(prefix, false).await?.into_values().collect();
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }

    async fn close(&self) -> std::io::Result<()> {
        Ok(())
    }

    fn as_slot_store(&self) -> Option<&dyn SlotStore> {
        Some(self)
    }

    fn slot_store(self: Arc<Self>) -> Option<Arc<dyn SlotStore>> {
        Some(self)
    }
}

fn slot_settings() -> StreamSettings {
    StreamSettings::from_json(Some(&serde_json::json!({
        "network": "xdrive",
        "xdriveSettings": {
            "service": "local",
            "remoteFolder": "/tmp/xdrive-slots-e2e",
            "segmentBytes": 16384,
            "concurrency": 2,
            "flushIntervalMs": 5,
            "pollIntervalMs": 5,
            "maxPollIntervalMs": 20,
            "eagerWindowMs": 50,
            "sessionTtlSeconds": 1,
        },
    })))
}

fn large_settings() -> StreamSettings {
    StreamSettings::from_json(Some(&serde_json::json!({
        "network": "xdrive",
        "xdriveSettings": {
            "service": "local",
            "remoteFolder": "/tmp/xdrive-slots-large",
            "segmentBytes": 524288,
            "concurrency": 4,
            "pollIntervalMs": 5,
            "maxPollIntervalMs": 20,
            "eagerWindowMs": 200,
            "sessionTtlSeconds": 1,
        },
    })))
}

async fn start_pair_with(
    store: Arc<MemSlots>,
    settings: StreamSettings,
) -> (
    Box<dyn xray_transport::connection::Connection>,
    Box<dyn xray_transport::connection::Connection>,
) {
    use xray_common::net::{
        address::Address, destination::Destination, network::Network, port::Port,
    };
    let store_for_factory = Arc::clone(&store);
    set_test_storage_factory(Arc::new(move |s: &StreamSettings| {
        let _ = Config::from_settings(s)?;
        Ok(Arc::clone(&store_for_factory) as Arc<dyn Storage>)
    }));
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
    let server = tokio::time::timeout(Duration::from_secs(10), conn_rx.recv())
        .await
        .expect("listener must accept the announced session in time")
        .expect("handler channel closed");
    drop(listener);
    (client, server)
}

async fn start_pair(
    store: Arc<MemSlots>,
) -> (
    Box<dyn xray_transport::connection::Connection>,
    Box<dyn xray_transport::connection::Connection>,
) {
    start_pair_with(store, slot_settings()).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slots_transport_lifecycle_roundtrip_and_reclaim() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let _guard = SERIAL.lock().await;
    let store = Arc::new(MemSlots::new());
    let (client, mut server) = start_pair(Arc::clone(&store)).await;

    {
        let core = store.core.lock();
        assert!(core.take_ids_calls >= 1, "the slot path must call take_ids");
        assert!(core.claims >= 1, "the listener must claim the announcement slot");
        assert!(
            core.objects.keys().any(|id| id.starts_with("id_")),
            "lazy slots must use the reserved IDs"
        );
        assert!(
            core.objects.values().any(|o| o.name.starts_with("sessions~")),
            "the announcement object must be created via writeFile"
        );
        assert!(
            !core.objects.values().any(|o| o.name.contains(".seg")),
            "slot sessions must not go in WAL segments"
        );
    }

    let payload: Vec<u8> = (0..300_000).map(|i| (i % 251) as u8).collect();
    let expected = payload.clone();
    let expected_for_client = expected.clone();
    let client_task = tokio::spawn(async move {
        let mut client = client;
        client.write_all(&payload).await.unwrap();
        let mut echoed = vec![0u8; expected_for_client.len()];
        tokio::time::timeout(Duration::from_secs(60), client.read_exact(&mut echoed))
            .await
            .expect("downlink must arrive in time")
            .unwrap();
        assert_eq!(echoed, expected_for_client, "downlink must arrive byte-equal");
        client
    });
    let mut received = vec![0u8; expected.len()];
    tokio::time::timeout(Duration::from_secs(60), server.read_exact(&mut received))
        .await
        .expect("uplink must arrive in time")
        .unwrap();
    assert_eq!(received, expected, "uplink must arrive byte-equal");
    server.write_all(&received).await.unwrap();
    let mut client = client_task.await.unwrap();

    let (cres, sres) = tokio::join!(client.shutdown(), server.shutdown());
    cres.unwrap();
    sres.unwrap();

    // collector: TTL=1s、两次扫描空闲 → streams/ 前缀清理；Drive 公告保留 105s。
    let mut reclaimed = false;
    for _ in 0..48 {
        tokio::time::sleep(Duration::from_millis(250)).await;
        let core = store.core.lock();
        if !core.objects.values().any(|o| o.name.starts_with("streams~")) {
            reclaimed = true;
            break;
        }
    }
    assert!(reclaimed, "collector must reclaim the streams/ objects of the closed session");
    {
        let core = store.core.lock();
        assert!(
            core.objects.values().any(|o| o.name.starts_with("sessions~")),
            "Drive announcements must be retained for the publisher readback window (105s)"
        );
    }
    reset_test_storage_factory();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slots_slow_reader_backpressure_preserves_payload() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let _guard = SERIAL.lock().await;
    let store = Arc::new(MemSlots::new());
    let (mut client, mut server) = start_pair(Arc::clone(&store)).await;

    let payload: Vec<u8> = (0..400_000u32).map(|i| (i % 249) as u8).collect();
    let expected = payload.clone();
    let writer = tokio::spawn(async move {
        client.write_all(&payload).await.unwrap();
        client.shutdown().await.unwrap();
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut received = Vec::new();
    let read = server.read_to_end(&mut received);
    tokio::time::timeout(Duration::from_secs(60), read).await.expect("read timed out").unwrap();
    let (writer_res, server_res) = tokio::join!(writer, server.shutdown());
    writer_res.unwrap();
    server_res.unwrap();
    assert_eq!(received.len(), expected.len(), "slow reader length mismatch");
    if let Some(pos) = received.iter().zip(&expected).position(|(a, b)| a != b) {
        let lo = pos.saturating_sub(4);
        panic!(
            "first mismatch at {pos}: got {:?} want {:?}",
            &received[lo..(lo + 16).min(received.len())],
            &expected[lo..(lo + 16).min(expected.len())]
        );
    }
    reset_test_storage_factory();
}

/// 大帧（>256KiB）走 stream 模式：multipart 媒体体按 256KiB 块前置 8B 序列 tag，
/// 读侧逐块校验 tag 重组。`segmentBytes=512KiB` 使首帧为 512KiB（2 块 tag）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slots_large_media_frame_uses_block_tags() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let _guard = SERIAL.lock().await;
    let store = Arc::new(MemSlots::new());
    let (mut client, mut server) = start_pair_with(Arc::clone(&store), large_settings()).await;

    let payload: Vec<u8> = (0..700_000usize).map(|i| (i % 241) as u8).collect();
    let expected = payload.clone();
    let writer = tokio::spawn(async move {
        client.write_all(&payload).await.unwrap();
        client.shutdown().await.unwrap();
    });
    let mut got = Vec::new();
    let read = server.read_to_end(&mut got);
    tokio::time::timeout(Duration::from_secs(60), read)
        .await
        .expect("large frame must arrive")
        .unwrap();
    let (writer_res, server_res) = tokio::join!(writer, server.shutdown());
    writer_res.unwrap();
    server_res.unwrap();
    assert_eq!(got, expected);
    {
        let core = store.core.lock();
        let big =
            core.media_frames.iter().any(|(len, blocks)| *len > SLOT_TAG_BLOCK && *blocks >= 2);
        assert!(
            big,
            "expected a stream frame >256KiB with ≥2 block tags, got {:?}",
            core.media_frames
        );
    }
    reset_test_storage_factory();
}

/// 写侧 refusedPayload（Go 400/413）→ 落 slotErr 帧 → 读侧报 "peer could not store segment"。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slots_refused_write_surfaces_peer_error() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let _guard = SERIAL.lock().await;
    let store = Arc::new(MemSlots::new());
    *store.refuse_seq.lock() = Some(0);
    let (mut client, mut server) = start_pair(Arc::clone(&store)).await;
    client.write_all(b"lost").await.unwrap();
    let mut buf = [0u8; 16];
    let err = tokio::time::timeout(Duration::from_secs(10), server.read(&mut buf))
        .await
        .expect("reader must report the refused segment")
        .unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("peer could not store segment 0") || msg.contains("injected refusal"),
        "the reader got: {msg}"
    );
    {
        let core = store.core.lock();
        let wrote_err = core.objects.values().any(|o| {
            decode_slot(&o.description)
                .is_some_and(|f| f.mode == xray_transport_xdrive::slots::SLOT_ERR)
        });
        assert!(wrote_err, "a refused write must publish a slotErr frame");
    }
    reset_test_storage_factory();
}
