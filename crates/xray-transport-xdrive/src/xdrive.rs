//! Dial/Serve/Listener。对应 Go `xdrive.go` @ `c932fd8f`（v26.12.22）。
//!
//! 槽位路径：`takeIDs` 预留 ID → `lazyRing` → 公告经 `writeFile`（inline ≤12KiB
//! 走 description base64；否则媒体体）→ `newSlotConn`；入站 `readRing` +
//! `claimAnnouncement`（`xdriveAccepted` 末槽位）后建槽位连接。Drive 公告保留
//! `driveAnnouncementTimeout`（105s）供发布者读回确认，过期后清理。
//!
//! 生命周期（Go `storage.go`/`xdrive.go` 对齐）：`StorageOwner` refcount +
//! `session(id)` 独占清理租约（活会话/清理中即 `errSessionInUse`）、末持有者
//! `release` 摘除共享表并 `Close`；collector 双轮空闲 + 独占租约；公告清理
//! 单飞 + accepted Drive file id 直删 + deleted 标记跳过 stale listing。

use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

use std_ext::{
    encode::{Base64Alphabet, HexCase, base64_encode, hex_encode},
    id::RandomId,
};
use xray_common::net::destination::Destination;
use xray_transport::{
    connection::Connection,
    dialer::StreamSettings,
    listener_registry::{ConnHandler, TransportListener},
    sockopt::SocketOptions,
};

use crate::{
    LOG,
    config::Config,
    conn::{Conn, SessionTasks},
    drive::{DRIVE_INLINE_LIMIT, is_auth_error},
    params::Params,
    slots::{Ring, SLOT_INLINE_LIMIT, encode_ring, lazy_ring, new_slot_reader, new_slot_writer},
    storage::{
        DriveFile, Entry, SlotStore, Storage, StorageOwner, is_announcement_claimed,
        is_refused_payload, new_storage_owner,
    },
};

pub(crate) const PROTOCOL_NAME: &str = "xdrive";
const SESSIONS_DIR: &str = "sessions";
const STREAMS_DIR: &str = "streams";
const UPLINK_DIR: &str = "c2s";
const DOWNLINK_DIR: &str = "s2c";
/// Go `driveAnnouncementTimeout` = driveTimeout(60s) + driveReconnectGrace(45s).
const DRIVE_ANNOUNCEMENT_TIMEOUT: Duration = Duration::from_secs(105);
const CLEANUP_SESSION_PAUSE: Duration = Duration::from_secs(1);

fn now_instant() -> Instant {
    xray_frame::compat::clock().now_instant()
}

/// 会话 ID（Go `newSessionID`：16 随机字节 hex）。
pub(crate) fn new_session_id() -> io::Result<String> {
    let id = RandomId::new()
        .map_err(|e| io::Error::other(format!("failed to generate session id: {e}")))?;
    Ok(hex_encode(&id.as_u128().to_be_bytes(), HexCase::Lower))
}

/// announce 对象名（Go `announceName`）：`sessions/<unixNano>-<session>`。
pub(crate) fn announce_name(session: &str, unix_nanos: i64) -> String {
    format!("{SESSIONS_DIR}/{unix_nanos}-{session}")
}

/// announce 条目 → (会话, 时间戳)（Go `announceParts`）。
#[must_use]
pub(crate) fn parse_announce(entry: &str) -> Option<(String, i64)> {
    let dash = entry.find('-')?;
    if dash == 0 || dash == entry.len() - 1 {
        return None;
    }
    let nanos = entry[..dash].parse::<i64>().ok()?;
    Some((entry[dash + 1..].to_string(), nanos))
}

/// 会话 ID 成对象名：拒路径分隔、点边界、Windows 保留设备名（Go `safeSessionID`）。
#[must_use]
pub(crate) fn safe_session_id(session: &str) -> bool {
    safe_name_chars(session) && !reserved_name(session)
}

fn safe_name_chars(name: &str) -> bool {
    if name.is_empty() || name.len() > 255 {
        return false;
    }
    let bytes = name.as_bytes();
    if bytes[0] == b'.' || bytes[bytes.len() - 1] == b'.' {
        return false;
    }
    bytes.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn reserved_name(name: &str) -> bool {
    let base = name.split('.').next().unwrap_or("");
    let upper = base.to_ascii_uppercase();
    if matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL") {
        return true;
    }
    let bytes = upper.as_bytes();
    if bytes.len() == 4
        && (b'1'..=b'9').contains(&bytes[3])
        && (bytes[..3].eq_ignore_ascii_case(b"COM") || bytes[..3].eq_ignore_ascii_case(b"LPT"))
    {
        return true;
    }
    false
}

pub(crate) fn session_prefix(session: &str) -> String {
    format!("{STREAMS_DIR}/{session}")
}

pub(crate) fn uplink_prefix(session: &str) -> String {
    format!("{}/{}", session_prefix(session), UPLINK_DIR)
}

pub(crate) fn downlink_prefix(session: &str) -> String {
    format!("{}/{}", session_prefix(session), DOWNLINK_DIR)
}

fn unix_nanos_now(clock: &Arc<dyn skeleton::clock::Clock>) -> i64 {
    clock
        .now_system()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// announce 任务（Go Dial `conn.publishWG.Go`）：等首段 ≤25ms；内联容量内走
/// description base64，否则媒体体。
async fn announce_slot_session(
    store: Arc<dyn SlotStore>,
    session: String,
    ring: Ring,
    file_id: String,
    mut first_rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    writer: Arc<crate::slots::SlotWriter>,
    reader: Arc<crate::slots::ReaderShared>,
) {
    let mut announce = encode_ring(&ring);
    let inline = announce.len() <= DRIVE_INLINE_LIMIT;
    if inline {
        let first =
            tokio::time::timeout(Duration::from_millis(25), first_rx.recv()).await.ok().flatten();
        if let Some(first) = first.filter(|f| !f.is_empty() && f.len() <= SLOT_INLINE_LIMIT) {
            let mut with_first = ring;
            with_first.first = first;
            let encoded = encode_ring(&with_first);
            if encoded.len() <= DRIVE_INLINE_LIMIT {
                announce = encoded;
            }
        }
    }
    let clock = xray_frame::compat::clock();
    let name = announce_name(&session, unix_nanos_now(&clock));
    let (file, payload) = if inline {
        (
            DriveFile {
                description: base64_encode(&announce, Base64Alphabet::Std, true),
                ..DriveFile::default()
            },
            None,
        )
    } else {
        (DriveFile::default(), Some(announce.clone()))
    };
    let outcome = tokio::time::timeout(
        DRIVE_ANNOUNCEMENT_TIMEOUT,
        store.write_file(&file_id, &name, file, payload.as_deref(), &[], None),
    )
    .await;
    let result = match outcome {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(e),
        Err(_) => {
            Err(io::Error::new(io::ErrorKind::TimedOut, "Drive announcement deadline exceeded"))
        },
    };
    if let Err(e) = result {
        let err = io::Error::other(format!("failed to announce session {session}: {e}"));
        writer.fail(err.to_string());
        reader.set_err(err);
    }
}

/// 会话缓冲账面闸（GH #729 / bd 8e4fn）：归一化 `Params` 派生的每会话最坏
/// 缓冲上界超实例预算 ⇒ 端点拒用（fail-visible）。
fn ensure_session_budget(config: &Config) -> io::Result<()> {
    ensure_session_budget_with(config, xray_frame::budget::plan::MemoryPlan::cached().total_budget)
}

fn ensure_session_budget_with(config: &Config, budget: usize) -> io::Result<()> {
    let params = Params::for_config(config);
    let booked = params.session_wal_buffer_bytes();
    if booked > budget {
        return Err(io::Error::other(format!(
            "xdrive: per-session session buffer bound {booked}B (segmentBytes={} x \
             (2 x concurrency={} + 2); WAL formula, slot mode approximated) exceeds the \
             instance memory budget {budget}B; lower segmentBytes/concurrency",
            params.segment_bytes, params.concurrency
        )));
    }
    Ok(())
}

/// 出站拨号（Go `Dial`）：Drive 槽位后端走 `takeIDs` + `lazyRing` + 槽位连接；
/// 其余走 WAL 分段路径。
pub async fn dial(
    dest: &Destination,
    sockopt: &SocketOptions,
    settings: &StreamSettings,
) -> io::Result<Box<dyn Connection>> {
    let _ = (dest, sockopt);
    let config = Config::from_settings(settings)?;
    ensure_session_budget(&config)?;
    let root = new_storage_owner(settings)?;
    let session = new_session_id()?;
    let storage = match root.session(&session) {
        Ok(storage) => storage,
        Err(e) => {
            let _ = root.release("").await;
            return Err(e);
        },
    };
    // Go Dial：root 计数在会话租约建立后即释放（会话租约仍持有 refcount）。
    let _ = root.release("").await;
    let params = Params::for_storage(&config, storage.as_ref());

    if let Some(store) = Arc::clone(&storage).slot_store() {
        let depth = params.concurrency.max(2);
        let ids = match store.take_ids(depth).await {
            Ok(ids) => ids,
            Err(e) => {
                let _ = storage.close().await;
                return Err(io::Error::other(format!(
                    "failed to allocate the slots of session {session}: {e}"
                )));
            },
        };
        let ring = lazy_ring(&session, depth, &ids);
        LOG.info(format!("opened session {session} in {depth} slots"));
        let (first_tx, first_rx) = tokio::sync::mpsc::channel(1);
        let tasks = SessionTasks::new(&format!("{PROTOCOL_NAME}-dialer:{session}"));
        let writer = new_slot_writer(
            Arc::clone(&store),
            ring.up.clone(),
            &params,
            tasks.clone(),
            Some(first_tx),
        );
        let reader = new_slot_reader(
            Arc::clone(&store),
            ring.down.clone(),
            &params,
            tasks.clone(),
            None,
            writer.shared_handle(),
        );
        let file_id = ids[ids.len() - 1].clone();
        let announce_store = Arc::clone(&store);
        let announce_session = session.clone();
        let announce_ring = ring.clone();
        let writer_handle = Arc::clone(&writer);
        let reader_handle = reader.shared_handle();
        let announce = async move {
            announce_slot_session(
                announce_store,
                announce_session,
                announce_ring,
                file_id,
                first_rx,
                writer_handle,
                reader_handle,
            )
            .await;
        };
        if let Err(e) = tasks.spawn(announce) {
            LOG.warn(format!("xdrive: announce task spawn rejected: {e}"));
        }
        return Ok(Box::new(Conn::new_slot_parts(writer, reader, storage, tasks, None)));
    }

    let clock = xray_frame::compat::clock();
    if let Err(e) = storage.put(&announce_name(&session, unix_nanos_now(&clock)), &[]).await {
        let _ = storage.close().await;
        return Err(io::Error::other(format!("failed to announce session {session}: {e}")));
    }
    LOG.info(format!("opened session {session}"));
    Ok(Box::new(Conn::new_wal(
        storage,
        &uplink_prefix(&session),
        &downlink_prefix(&session),
        &params,
        &format!("{PROTOCOL_NAME}-dialer:{session}"),
        false,
        None,
    )))
}

// ── Listener ────────────────────────────────────────────────────────────────

struct AcceptedAnnouncement {
    /// 仅记被接管的那个 Drive 文件 id（来自 scoped listing；Go `acceptedAnnouncement.id`）。
    id: String,
    /// 该物理文件已删（stale listing 不再重复删；Go `acceptedAnnouncement.deleted`）。
    deleted: AtomicBool,
}

#[derive(Clone)]
struct SeenAnnouncement {
    first: SystemTime,
    last: Instant,
    warned: bool,
    accepted: Option<Arc<AcceptedAnnouncement>>,
}

#[derive(Default)]
struct ListenerState {
    handled: HashMap<String, Instant>,
    announcements: HashMap<String, SeenAnnouncement>,
    idle: HashMap<String, Instant>,
}

/// xdrive 监听器（Go `Listener`）。
pub struct Listener {
    storage: Arc<StorageOwner>,
    params: Params,
    handler: ConnHandler,
    tasks: SessionTasks,
    state: parking_lot::Mutex<ListenerState>,
    claimant: String,
    /// 一次只跑一个公告清理任务（Go `cleaning` TryLock）。
    cleaning: AtomicBool,
}

/// 入站监听（Go `Serve`）。
pub async fn serve(
    addr: SocketAddr,
    settings: StreamSettings,
    sockopt: SocketOptions,
    handler: ConnHandler,
) -> io::Result<Box<dyn TransportListener>> {
    let _ = sockopt;
    let config = Config::from_settings(&settings)?;
    ensure_session_budget(&config)?;
    let storage = new_storage_owner(&settings)?;
    let params = Params::for_storage(&config, storage.backend().as_ref());

    let tasks = SessionTasks::new(&format!("{PROTOCOL_NAME}-listener:{addr}"));
    let listener = Arc::new(Listener {
        storage: Arc::clone(&storage),
        params,
        handler,
        tasks: tasks.clone(),
        state: parking_lot::Mutex::new(ListenerState::default()),
        claimant: new_session_id()?,
        cleaning: AtomicBool::new(false),
    });

    tasks
        .spawn(accept_loop(Arc::clone(&listener)))
        .map_err(|e| io::Error::other(format!("xdrive accept loop spawn rejected: {e}")))?;
    tasks
        .spawn(collect_loop(Arc::clone(&listener)))
        .map_err(|e| io::Error::other(format!("xdrive collect loop spawn rejected: {e}")))?;

    Ok(Box::new(ListenerHandle { addr, storage, tasks }))
}

async fn accept_loop(listener: Arc<Listener>) {
    let mut delay = listener.params.min_poll_interval;
    let mut active = now_instant();
    loop {
        let accepted = match listener.accept_pending().await {
            Ok(accepted) => accepted,
            Err(e) => {
                if !is_auth_error(&e) {
                    LOG.warn(format!("xdrive: failed to list sessions: {e}"));
                }
                false
            },
        };
        if accepted {
            active = now_instant();
        }
        if now_instant().saturating_duration_since(active) < listener.params.eager_window {
            delay = listener.params.min_poll_interval;
        } else {
            delay = (delay * 2).min(listener.params.max_poll_interval);
        }
        if listener.tasks.token.run_until_cancelled(tokio::time::sleep(delay)).await.is_none() {
            return;
        }
    }
}

impl Listener {
    async fn accept_pending(self: &Arc<Self>) -> io::Result<bool> {
        let sessions = self.storage.list(SESSIONS_DIR).await?;
        let now_sys = xray_frame::compat::clock().now_system();
        let now_inst = now_instant();
        let slot_backend = self.storage.as_slot_store().is_some();
        let app_data =
            slot_backend && self.storage.as_slot_store().is_some_and(SlotStore::app_data_folder);
        let mut accepted = false;
        let mut discard: Vec<(String, String, Option<Arc<AcceptedAnnouncement>>)> = Vec::new();
        for listed in &sessions {
            let entry_name = listed.name.clone();
            let Some((session, _)) = parse_announce(&entry_name) else {
                if safe_session_id(&entry_name) {
                    discard.push((entry_name, listed.drive_id.clone(), None));
                }
                continue;
            };
            if !safe_session_id(&session) {
                continue;
            }
            // 首见簿记（Go `a.first = cmp.Or(a.first, listed.created, now)`）。
            let (a_first, handled) = {
                let mut state = self.state.lock();
                let seen = state.announcements.entry(entry_name.clone()).or_insert_with(|| {
                    SeenAnnouncement {
                        first: listed.created.unwrap_or(now_sys),
                        last: now_inst,
                        warned: false,
                        accepted: None,
                    }
                });
                seen.last = now_inst;
                (seen.first, state.handled.contains_key(&session))
            };
            let expires_in = self.params.session_ttl;
            let expires_at = now_inst + expires_in;
            let before_expiry = now_sys < a_first + expires_in;
            if !handled && before_expiry {
                match self.accept(&session, listed, expires_at).await {
                    Ok(Some(conn)) => {
                        accepted = true;
                        let mut state = self.state.lock();
                        state.handled.insert(session.clone(), now_inst);
                        if let Some(seen) = state.announcements.get_mut(&entry_name) {
                            if app_data && !listed.drive_id.is_empty() && seen.accepted.is_none() {
                                seen.accepted = Some(Arc::new(AcceptedAnnouncement {
                                    id: listed.drive_id.clone(),
                                    deleted: AtomicBool::new(false),
                                }));
                            }
                        }
                        drop(state);
                        (self.handler)(Box::new(conn));
                    },
                    Ok(None) => {
                        // 租约竞争（另一 listener 持有）或声明环未就绪：下轮重试。
                        let mut state = self.state.lock();
                        if let Some(seen) = state.announcements.get_mut(&entry_name) {
                            seen.last = now_inst;
                        }
                        continue;
                    },
                    Err(e) => {
                        let claimed = is_announcement_claimed(&e);
                        let refused = is_refused_payload(&e);
                        if !claimed {
                            let mut state = self.state.lock();
                            if let Some(seen) = state.announcements.get_mut(&entry_name) {
                                if !seen.warned {
                                    LOG.warn(format!(
                                        "xdrive: failed to accept the announcement of session {session}: {e}"
                                    ));
                                    seen.warned = true;
                                }
                                seen.last = now_inst;
                            }
                            if !refused {
                                // Go：非 refused 的失败公告下一轮成功 poll 再试。
                                continue;
                            }
                        }
                        // claim 冲突/拒绝载荷：按已处理记账并进入保留/清理路径。
                        let mut state = self.state.lock();
                        state.handled.insert(session.clone(), now_inst);
                        if let Some(seen) = state.announcements.get_mut(&entry_name) {
                            if app_data && !listed.drive_id.is_empty() && seen.accepted.is_none() {
                                seen.accepted = Some(Arc::new(AcceptedAnnouncement {
                                    id: listed.drive_id.clone(),
                                    deleted: AtomicBool::new(false),
                                }));
                            }
                        }
                    },
                }
            } else {
                let mut state = self.state.lock();
                state.handled.insert(session.clone(), now_inst);
                if let Some(seen) = state.announcements.get_mut(&entry_name) {
                    seen.last = now_inst;
                }
            }
            // Drive 公告保留 105s（发布者读回确认窗）；其余/过期进清理。
            let (first, accepted_file) = {
                let state = self.state.lock();
                let seen = state.announcements.get(&entry_name);
                (seen.map(|s| s.first).unwrap_or(now_sys), seen.and_then(|s| s.accepted.clone()))
            };
            if slot_backend && now_sys < first + DRIVE_ANNOUNCEMENT_TIMEOUT {
                continue;
            }
            if let Some(file) = accepted_file.filter(|f| f.id == listed.drive_id) {
                if file.deleted.load(Ordering::SeqCst) {
                    continue; // stale listing：物理文件已删成功。
                }
                discard.push((entry_name, listed.drive_id.clone(), Some(file)));
            } else {
                discard.push((entry_name, listed.drive_id.clone(), None));
            }
        }
        self.schedule_drop(discard);
        // 周期裁剪（Go 每 sessionTTL）：2×TTL 前的簿记收敛。
        {
            let mut state = self.state.lock();
            let cutoff = now_inst.checked_sub(2 * self.params.session_ttl);
            if let Some(cutoff) = cutoff {
                state.announcements.retain(|_, a| a.last >= cutoff);
                // Go: 只剔除「2×TTL 前且无会话持有」的 handled 记账。
                state
                    .handled
                    .retain(|id, last| *last >= cutoff || self.storage.session_count(id) != 0);
            }
        }
        Ok(accepted)
    }

    async fn accept(
        self: &Arc<Self>,
        session: &str,
        listed: &Entry,
        expires_at: Instant,
    ) -> io::Result<Option<Conn>> {
        let Ok(session_view) = self.storage.session(session) else {
            // 另一 listener 持有清理租约（Go errSessionInUse → nil, nil）。
            return Ok(None);
        };
        let label = format!("{PROTOCOL_NAME}-acceptor:{}", &session[..session.len().min(8)]);
        let store = Arc::clone(&session_view).slot_store();
        if let Some(store) = store {
            let mut ring = match store.read_ring(session, listed).await {
                Ok(Some(ring)) => ring,
                Ok(None) => {
                    let _ = session_view.close().await;
                    return Ok(None);
                },
                Err(e) => {
                    let _ = session_view.close().await;
                    return Err(e);
                },
            };
            if let Err(e) = store.claim_announcement(&mut ring.down, &self.claimant).await {
                let _ = session_view.close().await;
                return Err(e);
            }
            if now_instant() < expires_at {
                LOG.info(format!("accepted session {session} in {} slots", ring.down.slots.len()));
                let first = (!ring.first.is_empty()).then_some(ring.first);
                return Ok(Some(Conn::new_slots(
                    store,
                    session_view,
                    ring.down,
                    ring.up,
                    &self.params,
                    first,
                    &label,
                    None,
                )));
            }
            let _ = session_view.close().await;
            return Ok(None);
        }
        if now_instant() < expires_at {
            LOG.info(format!("accepted session {session}"));
            return Ok(Some(Conn::new_wal(
                session_view,
                &downlink_prefix(session),
                &uplink_prefix(session),
                &self.params,
                &label,
                true,
                None,
            )));
        }
        let _ = session_view.close().await;
        Ok(None)
    }

    /// 单飞公告清理（Go `drop` + `cleaning` TryLock）：失败退避后由新一轮列举重试。
    fn schedule_drop(
        self: &Arc<Self>,
        list: Vec<(String, String, Option<Arc<AcceptedAnnouncement>>)>,
    ) {
        if list.is_empty() || self.cleaning.swap(true, Ordering::SeqCst) {
            return; // 稍后的完整列举会重新发现仍存在的条目。
        }
        let listener = Arc::clone(self);
        let spawned = self.tasks.spawn(async move {
            listener.run_drop(list).await;
            listener.cleaning.store(false, Ordering::SeqCst);
        });
        if spawned.is_err() {
            self.cleaning.store(false, Ordering::SeqCst);
        }
    }

    async fn run_drop(
        self: &Arc<Self>,
        list: Vec<(String, String, Option<Arc<AcceptedAnnouncement>>)>,
    ) {
        let drive = self.storage.slot_store_arc();
        let mut backoff = Duration::ZERO;
        for (entry_name, drive_id, accepted) in list {
            if self.tasks.token.is_cancelled() {
                return;
            }
            let name = format!("{SESSIONS_DIR}/{entry_name}");
            let result = match accepted {
                Some(file) if !drive_id.is_empty() && file.id == drive_id => {
                    if file.deleted.load(Ordering::SeqCst) {
                        continue;
                    }
                    match drive.as_ref() {
                        Some(store) => store.delete_file(&file.id).await.map(|_| {
                            file.deleted.store(true, Ordering::SeqCst);
                        }),
                        None => Ok(()),
                    }
                },
                _ => self.storage.delete(&name).await,
            };
            if let Err(e) = result {
                if !is_not_found_or_scope(&e) {
                    LOG.debug(format!("xdrive: failed to drop {name}: {e}"));
                }
                backoff = crate::drive::CLEANUP_RETRY_DELAY
                    + crate::drive::jitter(crate::drive::CLEANUP_RETRY_DELAY);
            }
        }
        // 剩余名字留待新一轮列举重试（Go sleepContext(backoff)）。
        if !backoff.is_zero() {
            let _ = self.tasks.token.run_until_cancelled(tokio::time::sleep(backoff)).await;
        }
    }

    async fn collect(&self) -> io::Result<()> {
        if self.storage.as_slot_store().is_some_and(SlotStore::cooling) {
            return Ok(());
        }
        let sessions = self.storage.list(STREAMS_DIR).await?;
        let sweep = now_instant();
        let mut error: Option<io::Error> = None;
        for listed in sessions {
            let id = listed.name;
            if !safe_session_id(&id) {
                continue;
            }
            // 独占清理租约（Go hold(id, -1)）：活会话/已在清理即让位。
            if !self.storage.hold(&id, -1) {
                self.state.lock().idle.remove(&id);
                continue;
            }
            let expired = {
                let mut state = self.state.lock();
                match state.idle.insert(id.clone(), sweep) {
                    Some(last) => last != sweep,
                    None => false,
                }
            };
            if expired {
                match self.storage.backend().delete(&session_prefix(&id)).await {
                    Ok(()) => {
                        self.state.lock().idle.remove(&id);
                    },
                    Err(e) => {
                        if error.is_none() {
                            error = Some(e);
                        }
                    },
                }
            }
            let released = self.storage.release(&id).await;
            if let Err(e) = released {
                if error.is_none() {
                    error = Some(e);
                }
            }
            if expired
                && self
                    .tasks
                    .token
                    .run_until_cancelled(tokio::time::sleep(CLEANUP_SESSION_PAUSE))
                    .await
                    .is_none()
            {
                return Ok(());
            }
        }
        self.state.lock().idle.retain(|_, last| *last == sweep);
        match error {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

fn is_not_found_or_scope(e: &io::Error) -> bool {
    crate::storage::is_not_found(e) || crate::storage::is_drive_scope(e)
}

async fn collect_loop(listener: Arc<Listener>) {
    loop {
        if listener
            .tasks
            .token
            .run_until_cancelled(tokio::time::sleep(listener.params.session_ttl))
            .await
            .is_none()
        {
            return;
        }
        if let Err(e) = listener.collect().await {
            LOG.warn(format!("xdrive: failed to collect abandoned sessions: {e}"));
        }
    }
}

/// `TransportListener` 句柄：close 通知 + 配置地址（xdrive 无真实 bind）。
struct ListenerHandle {
    addr: SocketAddr,
    storage: Arc<StorageOwner>,
    tasks: SessionTasks,
}

impl TransportListener for ListenerHandle {
    fn close(&self) -> io::Result<()> {
        self.tasks.close();
        let storage = Arc::clone(&self.storage);
        if let Err(e) = xray_frame::compat::spawn(async move {
            // Go Listener.Close：cancel + 等 loopWG 后 release("") root。
            if let Err(e) = storage.release("").await {
                LOG.warn(format!("xdrive: listener storage release failed: {e}"));
            }
        }) {
            LOG.warn(format!("xdrive: listener close spawn rejected: {e}"));
        }
        Ok(())
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.addr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_id_is_32_hex_chars_and_unique() {
        let a = new_session_id().unwrap();
        let b = new_session_id().unwrap();
        assert_eq!(a.len(), 32);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }

    #[test]
    fn announce_roundtrip_matches_go() {
        assert_eq!(
            announce_name("cafe1234", 1_700_000_000_123_456_789),
            "sessions/1700000000123456789-cafe1234"
        );
        let (session, nanos) = parse_announce("1700000000123456789-cafe1234").unwrap();
        assert_eq!(session, "cafe1234");
        assert_eq!(nanos, 1_700_000_000_123_456_789);
        assert!(parse_announce("nodash").is_none());
        assert!(parse_announce("-lead").is_none());
        assert!(parse_announce("trail-").is_none());
        assert!(parse_announce("notanum-cafe").is_none());
    }

    #[test]
    fn prefixes_match_go_layout() {
        assert_eq!(session_prefix("s1"), "streams/s1");
        assert_eq!(uplink_prefix("s1"), "streams/s1/c2s");
        assert_eq!(downlink_prefix("s1"), "streams/s1/s2c");
    }

    #[test]
    fn safe_session_id_matches_go() {
        for ok in ["abc", "0123456789abcdef", "a-b_c.d", "A1", "COM10", "CONX"] {
            assert!(safe_session_id(ok), "{ok:?} must be accepted");
        }
        for bad in [
            "", ".", "..", ".a", "a.", "a/b", "a\\b", "a b", "a:b", "CON", "prn", "NUL", "com1",
            "LPT9", "CON.txt", "NUL.old",
        ] {
            assert!(!safe_session_id(bad), "{bad:?} must be rejected");
        }
        assert!(!safe_session_id(&"a".repeat(256)));
        assert!(safe_session_id(&"a".repeat(255)));
    }

    #[test]
    fn ensure_session_budget_rejects_oversized_session_buffer() {
        let config = Config { service: "google-drive".to_string(), ..Config::default() };
        let err = ensure_session_budget_with(&config, 40 * 1024 * 1024)
            .expect_err("the tiny budget must reject the slot session buffer");
        assert!(
            err.to_string().contains("per-session session buffer bound"),
            "the rejection must name the session buffer bound: {err}"
        );
        assert!(
            ensure_session_budget_with(&config, 96 * 1024 * 1024).is_ok(),
            "the small budget must pass the slot session buffer"
        );
    }
}
