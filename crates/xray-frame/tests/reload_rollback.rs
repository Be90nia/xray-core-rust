//! P1-6 热替换回滚验收（任务书指定四例 + 监听编排/deadline 超时面）。
//!
//! 临时目录用 `std::env::temp_dir()`（workspace 外）+ 唯一目录名 + Drop 守卫
//! 清理——本仓无 tempfile 依赖，禁新增 crate。
//! 日志 capture 用 `set_default` + `with_writer` 闭环 writer（LogFacade emit
//! 是运行期分发，无 callsite interest 缓存；同 tests/log_discipline.rs 手法）。

// 时钟禁令只约束生产路径；集成测试为独立编译单元，lib.rs 的 cfg_attr(test) 豁免不覆盖，
// 文件顶显式豁免（惯例同 xray-app-router/tests/router_parallel_build.rs）。
#![allow(clippy::disallowed_methods)]

use std::{
    collections::VecDeque,
    fs,
    future::Future,
    io::Write,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use xray_frame::{
    HotSlot,
    logging::LogFacade,
    reload::{
        CommitToken, ConfigChange, ConfigReloadListener, ConfigSource, FileReloadListener,
        PreparedApply, PreparedGeneration, RecoveryOutcome, ReloadError, ReloadScope, ReloadTx,
        RetiredApply, Stage, Swap, clean, recover, swap_all,
    },
};

// ── 临时目录守卫（workspace 外 + Drop 清理）──

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn unique_dir(tag: &str) -> TempDirGuard {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock after epoch").as_nanos();
    let dir = std::env::temp_dir()
        .join(format!("xray-frame-reload-{tag}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).expect("create temp dir");
    TempDirGuard(dir)
}

fn write_file(path: &Path, content: &str) {
    fs::write(path, content).expect("write fixture");
}

fn read_file(path: &Path) -> String {
    fs::read_to_string(path).expect("read file")
}

/// 目录内容清单（排序），用于「零残留」断言。
fn dir_entries(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .expect("read_dir")
        .map(|e| e.expect("dir entry").file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

// ── 日志 capture（同 tests/log_discipline.rs 手法）──

#[derive(Clone, Default)]
struct SharedBuf(Arc<Mutex<Vec<u8>>>);

impl SharedBuf {
    fn snapshot(&self) -> String {
        String::from_utf8(self.0.lock().expect("no poison").clone()).expect("utf8")
    }
}

impl Write for SharedBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("no poison").extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn capture(buf: SharedBuf) -> tracing::subscriber::DefaultGuard {
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || buf.clone())
        .finish();
    tracing::subscriber::set_default(subscriber)
}

// ── 订阅源测试替身 ──

struct MockSource {
    pending: VecDeque<ConfigChange>,
}

impl MockSource {
    fn new(changes: Vec<ConfigChange>) -> Self {
        Self { pending: changes.into() }
    }
}

impl ConfigSource for MockSource {
    fn next_change(&mut self) -> impl Future<Output = Option<ConfigChange>> + Send {
        let next = self.pending.pop_front();
        async move { next }
    }
}

// ── 任务书指定四例 ──

/// 例①：交换成功 → commit 后 target 是新内容、backup 已删（目录零残留）。
#[test]
fn swap_commit_replaces_target_and_drops_backup() {
    let guard = unique_dir("commit");
    let dir = guard.0.clone();
    let target = dir.join("a.dat");
    write_file(&target, "old");
    let temp = dir.join(".a.dat.staged.tmp");
    write_file(&temp, "new");

    let log = LogFacade::new("reload", vec![]);
    let stage = Stage { target, temp };
    let tx = swap_all(&[stage], &log).expect("swap ok");

    assert_eq!(read_file(&dir.join("a.dat")), "new", "swap 后 target 已是新内容");
    tx.commit().expect("commit ok");
    assert_eq!(dir_entries(&dir), vec!["a.dat"], "backup 已删、temp 已消耗，仅剩 target");
}

/// 例②：第 2 个 stage 交换失败（temp 缺失）→ 第 1 个已交换者被回滚（原内容恢复）。
#[test]
fn swap_all_failure_rolls_back_earlier_stage() {
    let guard = unique_dir("multi");
    let dir = guard.0.clone();
    let t1 = dir.join("one.dat");
    let t2 = dir.join("two.dat");
    write_file(&t1, "old1");
    write_file(&t2, "old2");
    let temp1 = dir.join(".one.tmp");
    write_file(&temp1, "new1");
    let temp2 = dir.join(".two.missing.tmp"); // 不存在 → rename(temp,t2) 必败

    let log = LogFacade::new("reload", vec![]);
    let stages = [Stage { target: t1, temp: temp1 }, Stage { target: t2, temp: temp2 }];
    let err = swap_all(&stages, &log).expect_err("第 2 个 stage 失败 → 整体 Err");

    assert!(matches!(err, ReloadError::RenameFailed { .. }), "归类 RenameFailed: {err:?}");
    assert_eq!(read_file(&dir.join("one.dat")), "old1", "第 1 个已交换者回滚恢复原内容");
    assert_eq!(read_file(&dir.join("two.dat")), "old2", "失败 stage 的 target 未被触碰");
    assert_eq!(dir_entries(&dir), vec!["one.dat", "two.dat"], "回滚后无 backup/temp 残留");
}

/// 例③：had_original=false 的首次创建失败 → 无 backup 可恢复，temp 被 clean，
/// 目录零残留。
#[test]
fn first_creation_failure_cleans_temp_without_backup() {
    let guard = unique_dir("first");
    let dir = guard.0.clone();
    let target = dir.join("fresh.dat"); // 不存在 → had_original=false
    let temp = dir.join("ghost.tmp"); // 不存在 → rename 必败

    let log = LogFacade::new("reload", vec![]);
    let stages = [Stage { target, temp: temp.clone() }];
    let err = swap_all(&stages, &log).expect_err("temp 缺失 → 交换失败");
    assert!(matches!(err, ReloadError::RenameFailed { .. }), "归类 RenameFailed: {err:?}");

    // 编排纪律（对齐原型 reload_with_update）：swap 失败 → clean temp。
    clean(&stages, &log);

    assert_eq!(dir_entries(&dir), Vec::<String>::new(), "无 backup 残留、temp 已清、target 未创建");
    assert!(!temp.exists());
}

/// 例④：回滚路径的错误归类 + `error!` 留痕含 stage（target）路径。
#[test]
fn rollback_failure_logs_error_with_target_path() {
    let guard = unique_dir("rblog");
    let dir = guard.0.clone();
    let target = dir.join("a.dat");
    write_file(&target, "current");
    let backup = dir.join("ghost.bak"); // backup 缺失 → 恢复 rename 必败

    let buf = SharedBuf::default();
    let _log_guard = capture(buf.clone());
    let log = LogFacade::new("reload", vec![]);

    let mut tx = ReloadTx::new();
    tx.push(Swap { target: target.clone(), backup, had_original: true });

    let err = tx.rollback(&log).expect_err("backup 缺失 → 回滚失败");
    assert!(
        matches!(&err, ReloadError::RenameFailed { to, .. } if to.contains("a.dat")),
        "回滚错误归类 RenameFailed 且含 target 路径: {err:?}"
    );

    let out = buf.snapshot();
    assert!(out.contains("xray_frame::reload"), "error! target 留痕: {out}");
    assert!(out.contains("a.dat"), "error! 留痕含 stage 路径: {out}");
}

// ── 监听编排集成（L5 fail-visible + deadline 件限时）──

/// prepare 失败：文件未发布、旧运行时保持、error! 含 target 留痕、目录零残留。
#[tokio::test]
async fn listener_apply_failure_rolls_back_and_logs() {
    let guard = unique_dir("listener");
    let dir = guard.0.clone();
    let target = dir.join("cfg.dat");
    write_file(&target, "old");

    let buf = SharedBuf::default();
    let _log_guard = capture(buf.clone());
    let log = LogFacade::new("reload", vec![]);

    let source =
        MockSource::new(vec![ConfigChange { target: target.clone(), content: b"new".to_vec() }]);
    let listener = ConfigReloadListener::new(
        source,
        |_: &[Stage], _: CommitToken| async {
            Err::<Box<dyn PreparedApply>, _>(ReloadError::ApplyFailed {
                target: "cfg.dat".into(),
                reason: "boom".into(),
            })
        },
        Duration::from_secs(1),
        log,
    );

    let err = listener.run().await.expect_err("prepare 失败 → run 返回 Err");
    assert!(matches!(err, ReloadError::ApplyFailed { .. }), "归类 ApplyFailed: {err:?}");
    assert_eq!(read_file(&target), "old", "prepare 失败 → 文件保持旧代");
    assert_eq!(dir_entries(&dir), vec!["cfg.dat"], "暂存 temp 已清理、无残留");

    let out = buf.snapshot();
    assert!(out.contains("xray_frame::reload"), "error! target 留痕: {out}");
    assert!(out.contains("cfg.dat"), "error! 留痕含 stage 路径: {out}");
    assert!(out.contains("prepare failed"), "留痕标明 prepare 失败: {out}");
}

/// deadline 面：prepare 超时走 [`xray_frame::reload::ConfigReloadListener`] 内的
/// deadline 件限时 → ApplyTimeout 归类 + 候选失效 + 文件保持旧代 + error! 留痕。
#[tokio::test]
async fn listener_apply_timeout_rolls_back() {
    let guard = unique_dir("timeout");
    let dir = guard.0.clone();
    let target = dir.join("cfg.dat");
    write_file(&target, "old");

    let buf = SharedBuf::default();
    let _log_guard = capture(buf.clone());
    let log = LogFacade::new("reload", vec![]);

    let source =
        MockSource::new(vec![ConfigChange { target: target.clone(), content: b"new".to_vec() }]);
    let listener = ConfigReloadListener::new(
        source,
        |_: &[Stage], _: CommitToken| async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            Err::<Box<dyn PreparedApply>, _>(ReloadError::ApplyFailed {
                target: "late".into(),
                reason: "must be cancelled by timeout".into(),
            })
        },
        Duration::from_millis(50),
        log,
    );

    let err = listener.run().await.expect_err("prepare 超时 → run 返回 Err");
    assert!(
        matches!(&err, ReloadError::ApplyTimeout { target, timeout_ms }
            if target.contains("cfg.dat") && *timeout_ms == 50),
        "归类 ApplyTimeout 且含 target 与时限: {err:?}"
    );
    assert_eq!(read_file(&target), "old", "超时 → 文件保持旧代");
    assert_eq!(dir_entries(&dir), vec!["cfg.dat"], "暂存 temp 已清理");

    let out = buf.snapshot();
    assert!(out.contains("xray_frame::reload"), "error! target 留痕: {out}");
    assert!(out.contains("cfg.dat"), "error! 留痕含 stage 路径: {out}");
}

// ── GH #8 运行时事务验收 ──

#[derive(Debug)]
struct RuntimeGeneration {
    id: u64,
    paired: u64,
}

impl RuntimeGeneration {
    fn new(id: u64) -> Self {
        Self { id, paired: id }
    }
}

struct RuntimeComponent {
    value: Mutex<String>,
}

impl RuntimeComponent {
    fn new(value: &str) -> Self {
        Self { value: Mutex::new(value.to_owned()) }
    }

    fn get(&self) -> String {
        self.value.lock().expect("component lock").clone()
    }

    fn set(&self, value: &str) {
        *self.value.lock().expect("component lock") = value.to_owned();
    }
}

/// 回调在 publish 中修改一个 runtime component 后返回错误；abort 负责回滚该组件。
struct MutatingFailCandidate {
    component: Arc<RuntimeComponent>,
    previous: String,
    abort_calls: Arc<AtomicUsize>,
    restored: bool,
}

impl PreparedApply for MutatingFailCandidate {
    fn publish(&mut self) -> Result<RetiredApply, ReloadError> {
        self.component.set("partial-new");
        Err(ReloadError::PublishFailed {
            target: "cfg.dat".into(),
            reason: "publish failed after partial runtime mutation".into(),
        })
    }

    fn abort(&mut self) {
        if !self.restored {
            self.component.set(&self.previous);
            self.restored = true;
        }
        self.abort_calls.fetch_add(1, Ordering::SeqCst);
    }
}

impl Drop for MutatingFailCandidate {
    fn drop(&mut self) {
        if !self.restored {
            self.component.set(&self.previous);
        }
    }
}

/// 验收①：回调修改 runtime component 后返回错误 → 文件与 runtime 都回到旧代。
#[tokio::test]
async fn failed_runtime_mutation_rolls_back_file_and_runtime() {
    let guard = unique_dir("rt-fail");
    let dir = guard.0.clone();
    let target = dir.join("cfg.dat");
    write_file(&target, "old");

    let component = Arc::new(RuntimeComponent::new("old-runtime"));
    let abort_calls = Arc::new(AtomicUsize::new(0));
    let component_prepare = Arc::clone(&component);
    let abort_prepare = Arc::clone(&abort_calls);

    let buf = SharedBuf::default();
    let _log_guard = capture(buf.clone());
    let source =
        MockSource::new(vec![ConfigChange { target: target.clone(), content: b"new".to_vec() }]);
    let listener = ConfigReloadListener::new(
        source,
        move |_stages: &[Stage], _token: CommitToken| {
            let component = Arc::clone(&component_prepare);
            let abort_calls = Arc::clone(&abort_prepare);
            async move {
                let previous = component.get();
                let candidate =
                    MutatingFailCandidate { component, previous, abort_calls, restored: false };
                Ok(Box::new(candidate) as Box<dyn PreparedApply>)
            }
        },
        Duration::from_secs(1),
        LogFacade::new("reload", vec![]),
    );

    let err = listener.run().await.expect_err("publish 失败 → run 返回 Err");
    assert!(matches!(err, ReloadError::PublishFailed { .. }), "归类 PublishFailed: {err:?}");
    assert_eq!(read_file(&target), "old", "文件回滚到旧代");
    assert_eq!(component.get(), "old-runtime", "runtime component 回滚到旧代");
    assert_eq!(abort_calls.load(Ordering::SeqCst), 1, "候选 abort 执行一次");
    assert_eq!(dir_entries(&dir), vec!["cfg.dat"], "回滚后无临时/备份残留");

    let out = buf.snapshot();
    assert!(out.contains("xray_frame::reload"), "error! target 留痕: {out}");
    assert!(out.contains("cfg.dat"), "error! 留痕含 stage 路径: {out}");
    assert!(out.contains("rolling back"), "留痕标明已回滚: {out}");
}

/// 验收②：prepare 之后发生 timeout → 候选 token 失效，rollback 后 detached 任务无法发布。
#[tokio::test]
async fn timeout_after_prepare_blocks_detached_publish_after_rollback() {
    let guard = unique_dir("rt-timeout");
    let dir = guard.0.clone();
    let target = dir.join("cfg.dat");
    write_file(&target, "old");

    let slot = Arc::new(HotSlot::new(Arc::new(RuntimeGeneration::new(0))));
    let slot_prepare = Arc::clone(&slot);
    let (prepared_tx, mut prepared_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
    let go = Arc::new(tokio::sync::Notify::new());
    let go_prepare = Arc::clone(&go);
    let (publish_tx, mut publish_rx) = tokio::sync::mpsc::unbounded_channel::<Result<(), String>>();
    let source =
        MockSource::new(vec![ConfigChange { target: target.clone(), content: b"new".to_vec() }]);
    let listener = ConfigReloadListener::new(
        source,
        move |_stages: &[Stage], token: CommitToken| {
            let slot = Arc::clone(&slot_prepare);
            let prepared_tx = prepared_tx.clone();
            let go = Arc::clone(&go_prepare);
            let publish_tx = publish_tx.clone();
            async move {
                let detached_token = token.clone();
                tokio::spawn(async move {
                    go.notified().await;
                    let result = detached_token
                        .publish_generation(&slot, Arc::new(RuntimeGeneration::new(1)))
                        .map(|_| ())
                        .map_err(|e| e.to_string());
                    let _ = publish_tx.send(result);
                });
                // prepare 已建完候选并 spawn detached publisher，但截止前未返回。
                let _ = prepared_tx.send(());
                std::future::pending::<Result<Box<dyn PreparedApply>, ReloadError>>().await
            }
        },
        Duration::from_millis(50),
        LogFacade::new("reload", vec![]),
    );

    let err = listener.run().await.expect_err("prepare 超时 → run 返回 Err");
    assert!(matches!(err, ReloadError::ApplyTimeout { .. }), "归类 ApplyTimeout: {err:?}");
    prepared_rx.recv().await.expect("prepare reached candidate stage");
    go.notify_one();
    let publish = publish_rx.recv().await.expect("detached publish result");
    assert!(
        matches!(&publish, Err(reason) if reason.contains("invalidated")),
        "detached publish rejected: {publish:?}"
    );
    assert_eq!(slot.current().id, 0, "timeout/rollback 后 detached 任务不得发布新代");
    assert_eq!(read_file(&target), "old", "timeout 后文件保持旧代");
    assert_eq!(dir_entries(&dir), vec!["cfg.dat"], "暂存 temp 已清理");
}

/// 验收③：成功 commit 后 readers 只看到 old 或 new 代，绝不混合；旧代 post-commit retire。
#[tokio::test]
async fn successful_commit_never_exposes_mixed_generation() {
    let guard = unique_dir("rt-commit");
    let dir = guard.0.clone();
    let target = dir.join("cfg.dat");
    write_file(&target, "old");

    let slot = Arc::new(HotSlot::new(Arc::new(RuntimeGeneration::new(0))));
    let slot_prepare = Arc::clone(&slot);
    let cleanup_ran = Arc::new(AtomicBool::new(false));
    let cleanup_prepare = Arc::clone(&cleanup_ran);
    let retired_ids = Arc::new(Mutex::new(Vec::new()));
    let retired_prepare = Arc::clone(&retired_ids);

    let stop = Arc::new(AtomicBool::new(false));
    let mixed = Arc::new(AtomicUsize::new(0));
    let mut readers = Vec::new();
    for _ in 0..4 {
        let slot = Arc::clone(&slot);
        let stop = Arc::clone(&stop);
        let mixed = Arc::clone(&mixed);
        readers.push(std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                let generation = slot.current();
                if generation.id != generation.paired || generation.id > 1 {
                    mixed.fetch_add(1, Ordering::Relaxed);
                }
            }
        }));
    }

    let source =
        MockSource::new(vec![ConfigChange { target: target.clone(), content: b"new".to_vec() }]);
    let listener = ConfigReloadListener::new(
        source,
        move |_stages: &[Stage], token: CommitToken| {
            let slot = Arc::clone(&slot_prepare);
            let cleanup_ran = Arc::clone(&cleanup_prepare);
            let retired_ids = Arc::clone(&retired_prepare);
            async move {
                let candidate =
                    PreparedGeneration::new(slot, Arc::new(RuntimeGeneration::new(1)), token)
                        .with_cleanup(move || cleanup_ran.store(true, Ordering::SeqCst))
                        .with_retire(move |old| {
                            retired_ids.lock().expect("retire lock").push(old.id);
                        });
                Ok(Box::new(candidate) as Box<dyn PreparedApply>)
            }
        },
        Duration::from_secs(1),
        LogFacade::new("reload", vec![]),
    );

    let result = listener.run().await;
    stop.store(true, Ordering::Relaxed);
    for reader in readers {
        reader.join().expect("reader join");
    }
    result.expect("commit ok");

    assert_eq!(mixed.load(Ordering::SeqCst), 0, "readers 绝不可见混合代");
    assert_eq!(slot.current().id, 1, "提交后最新代 = new");
    assert_eq!(slot.current().paired, 1, "提交后新代完整");
    assert_eq!(read_file(&target), "new", "文件为新代");
    assert!(!cleanup_ran.load(Ordering::SeqCst), "成功发布不执行候选 cleanup");
    assert_eq!(*retired_ids.lock().expect("retire lock"), vec![0], "旧代 post-commit retire 一次");
    assert_eq!(dir_entries(&dir), vec!["cfg.dat"], "commit 清理备份与账本");
}

/// 验收④：显式不支持的 partial apply 路径被拒绝而非假成功。
#[tokio::test]
async fn unsupported_partial_apply_is_rejected_without_fake_success() {
    let guard = unique_dir("partial");
    let dir = guard.0.clone();
    let target = dir.join("cfg.dat");
    write_file(&target, "old");
    let change = ConfigChange { target: target.clone(), content: b"new".to_vec() };

    let file_listener = FileReloadListener::new(
        MockSource::new(vec![change.clone()]),
        LogFacade::new("reload", vec![]),
    );
    let err = file_listener
        .apply_change_for(&change, ReloadScope::Runtime)
        .await
        .expect_err("file-only listener must reject runtime apply");
    assert!(
        matches!(&err, ReloadError::UnsupportedPartialApply { target, .. } if target.contains("cfg.dat")),
        "归类 UnsupportedPartialApply: {err:?}"
    );
    assert_eq!(read_file(&target), "old", "被拒绝的 apply 不得改文件");
    assert_eq!(dir_entries(&dir), vec!["cfg.dat"], "被拒绝的 apply 不留下暂存件");

    let transactional = ConfigReloadListener::new(
        MockSource::new(vec![change.clone()]),
        |_: &[Stage], _: CommitToken| async {
            Err::<Box<dyn PreparedApply>, _>(ReloadError::ApplyFailed {
                target: "must-not-run".into(),
                reason: "prepare must not run for rejected partial scope".into(),
            })
        },
        Duration::from_secs(1),
        LogFacade::new("reload", vec![]),
    );
    let err = transactional
        .apply_change_for(&change, ReloadScope::FileOnly)
        .await
        .expect_err("transactional listener must reject skipped runtime partial apply");
    assert!(matches!(err, ReloadError::UnsupportedPartialApply { .. }), "{err:?}");
    assert_eq!(read_file(&target), "old", "partial runtime skip 不得假成功写文件");

    // 显式 file-only listener 在 FileOnly scope 下正常工作。
    file_listener.apply_change(&change).await.expect("explicit file-only apply");
    assert_eq!(read_file(&target), "new", "file-only 显式范围正常替换文件");
}

/// close 必须在 publish 前失效候选：返回 CandidateInvalidated、旧代保持、候选 cleanup 执行。
#[tokio::test]
async fn close_invalidates_candidate_before_publish() {
    let guard = unique_dir("close");
    let dir = guard.0.clone();
    let target = dir.join("cfg.dat");
    write_file(&target, "old");

    let slot = Arc::new(HotSlot::new(Arc::new(RuntimeGeneration::new(0))));
    let slot_prepare = Arc::clone(&slot);
    let cleanup_ran = Arc::new(AtomicBool::new(false));
    let cleanup_prepare = Arc::clone(&cleanup_ran);
    let (prepared_tx, mut prepared_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
    let resume = Arc::new(tokio::sync::Notify::new());
    let resume_prepare = Arc::clone(&resume);
    let listener = ConfigReloadListener::new(
        MockSource::new(vec![ConfigChange { target: target.clone(), content: b"new".to_vec() }]),
        move |_stages: &[Stage], token: CommitToken| {
            let slot = Arc::clone(&slot_prepare);
            let cleanup_ran = Arc::clone(&cleanup_prepare);
            let prepared_tx = prepared_tx.clone();
            let resume = Arc::clone(&resume_prepare);
            async move {
                let _ = prepared_tx.send(());
                resume.notified().await;
                let candidate =
                    PreparedGeneration::new(slot, Arc::new(RuntimeGeneration::new(1)), token)
                        .with_cleanup(move || cleanup_ran.store(true, Ordering::SeqCst));
                Ok(Box::new(candidate) as Box<dyn PreparedApply>)
            }
        },
        Duration::from_secs(1),
        LogFacade::new("reload", vec![]),
    );
    let handle = listener.close_handle();
    let run = tokio::spawn(listener.run());
    prepared_rx.recv().await.expect("prepare started");
    handle.close();
    resume.notify_one();
    let err = run.await.expect("join run").expect_err("close invalidates candidate");
    assert!(matches!(err, ReloadError::CandidateInvalidated { .. }), "{err:?}");
    assert_eq!(slot.current().id, 0, "close 后旧运行时保持");
    assert_eq!(read_file(&target), "old", "close 后文件保持旧代");
    assert!(cleanup_ran.load(Ordering::SeqCst), "aborted candidate cleanup 执行");
}

/// GH #7：多文件事务未 commit 即崩溃 → `recover` 确定性回到完整旧代；
/// commit 后崩溃 → 新代保留；重复恢复幂等且零残留。
#[test]
fn recover_multi_file_transaction_is_complete_old_or_new_generation() {
    let guard = unique_dir("recover-multi");
    let dir = guard.0.clone();
    let a = dir.join("a.cfg");
    let b = dir.join("b.cfg");
    write_file(&a, "old-a");
    write_file(&b, "old-b");
    let temp_a = dir.join(".stage-a.tmp");
    let temp_b = dir.join(".stage-b.tmp");
    write_file(&temp_a, "new-a");
    write_file(&temp_b, "new-b");

    let log = LogFacade::new("reload", vec![]);
    let stages =
        [Stage { target: a.clone(), temp: temp_a }, Stage { target: b.clone(), temp: temp_b }];
    let tx = swap_all(&stages, &log).expect("swap ok");
    assert_eq!(read_file(&a), "new-a");
    assert_eq!(read_file(&b), "new-b");
    // 崩溃：内存事务丢失（未 commit / 未 rollback；ReloadTx 无 Drop 清理）。
    drop(tx);
    let outcome = recover(&dir, &log).expect("recover uncommitted");
    assert_eq!(outcome, RecoveryOutcome::RolledBackOldGeneration);
    assert_eq!(read_file(&a), "old-a", "完整旧代");
    assert_eq!(read_file(&b), "old-b", "完整旧代");
    assert_eq!(dir_entries(&dir), vec!["a.cfg", "b.cfg"], "零残留");
    assert_eq!(recover(&dir, &log).expect("idempotent"), RecoveryOutcome::NothingToRecover);

    // 新代：重新 stage → swap → commit。
    let temp_a = dir.join(".stage2-a.tmp");
    let temp_b = dir.join(".stage2-b.tmp");
    write_file(&temp_a, "new2-a");
    write_file(&temp_b, "new2-b");
    let stages =
        [Stage { target: a.clone(), temp: temp_a }, Stage { target: b.clone(), temp: temp_b }];
    let tx = swap_all(&stages, &log).expect("swap ok");
    tx.commit().expect("commit ok");
    assert_eq!(read_file(&a), "new2-a");
    assert_eq!(read_file(&b), "new2-b");
    assert_eq!(dir_entries(&dir), vec!["a.cfg", "b.cfg"], "commit 清理备份/账本");
    assert_eq!(recover(&dir, &log).expect("clean"), RecoveryOutcome::NothingToRecover);
}

/// GH #7（Unix）：替换保留既有权限位。
#[cfg(unix)]
#[test]
fn replacement_preserves_existing_permissions() {
    use std::os::unix::fs::PermissionsExt as _;
    let guard = unique_dir("perms");
    let dir = guard.0.clone();
    let target = dir.join("secret.dat");
    write_file(&target, "old");
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).expect("chmod");
    let temp = dir.join(".secret.tmp");
    write_file(&temp, "new");
    let log = LogFacade::new("reload", vec![]);
    let tx = swap_all(&[Stage { target: target.clone(), temp }], &log).expect("swap ok");
    tx.commit().expect("commit ok");
    assert_eq!(read_file(&target), "new");
    let mode = fs::metadata(&target).expect("metadata").permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "权限位随替换保留");
}
