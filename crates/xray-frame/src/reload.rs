//! 配置热更回滚语义件（P1-6；坑约束 7/8 + L5 fail-visible）。
//!
//! 语义对齐主仓原型 `xray_app_geodata::swap`（Stage/Swap/Tx/swap_one/swap_all/
//! clean），框架化为 xray-frame 自有件——**不是搬迁**：日志走 [`LogFacade`]
//! （回滚路径的错误 `error!` 留痕含 stage 路径），错误归类为本件
//! [`ReloadError`]（禁吞错、禁静默半更新）。TLS 热重载不属本件（P3 另批）。
//!
//! 编排纪律（文件面）：
//! stage（temp 暂存）→ swap（文件发布）→ commit（账本标记+清备份）；
//! 任一步失败 → clean/rollback + error! 留痕。
//!
//! # 运行时事务契约（GH #8 / 06jcz）
//!
//! 本件只提供**单组件级**运行时候选与文件事务编排，**不是** whole-Instance 协调器
//! （跨 DNS/Router/Inbound/Outbound 的协调归 #147，当前不存在）。两种范围显式分离：
//!
//! - [`FileReloadListener`]：仅替换配置文件；不触碰也不声称重载运行时。
//! - [`ConfigReloadListener`]：prepare（deadline 限时、构建不可见候选）→ 文件 swap → 单次原子
//!   publish（[`CommitToken::publish_generation`]）→ 文件 commit → post-commit retire。prepare
//!   返回带有 rollback/cleanup 所有权的 [`PreparedApply`]。
//!
//! 失败语义：
//! - prepare 失败/超时/close：候选无效，文件未发布（或已 clean），旧运行时保持可用；
//! - 文件 swap 失败：abort 候选，旧运行时保持可用；
//! - publish 失败：abort 候选（执行其 rollback/cleanup）并回滚文件事务，旧运行时保持可用；
//! - publish 成功后：新代权威；旧代经 [`RetiredApply`] 在文件 commit 后单独 retire。
//! - deadline 只包 prepare 异步阶段；超时即取消（drop）prepare future 并**失效**
//!   [`CommitToken`]——回调若 spawn 了 detached 任务，其迟到的 publish 会被 token 拒绝
//!   （[`ReloadError::CandidateInvalidated`]），绝不能把旧文件+新运行时混合态报成功。
//! - 请求与本 listener 能力不匹配的范围（如 file-only listener 被要求 runtime apply， 或
//!   transactional listener 被要求跳过 runtime 的 partial apply）显式返回
//!   [`ReloadError::UnsupportedPartialApply`]，不假装成功。
//!
//! # 崩溃一致性契约（GH #7 / j35a2）
//!
//! - **单文件**：暂存件必须与 target 同目录（同文件系统，[`Stage`] 校验拒绝跨目录）， 发布前
//!   `sync_all` 暂存件、沿用既有 target 权限位，再以**原子 rename 覆盖** 发布（POSIX `rename(2)` /
//!   Windows `MoveFileExW(MOVEFILE_REPLACE_EXISTING)`）： 任何时刻 target
//!   路径都存在（旧内容或新内容），不存在「先挪走旧文件露出缺 失窗口」。Unix 侧另对父目录做尽力
//!   fsync（失败不改变返回值）；Windows 无 目录 fsync 通道，目录项持久度由 NTFS
//!   日志保证——**不声称**超出平台 FS fsync 语义的掉电保证。
//! - **多文件**：在事务目录（默认 = 首个 target 的父目录）先原子写入预写账本
//!   `.xray-frame.reload-journal`（`Prepared` + 每个 stage 的 target/temp/backup/
//!   had_original），再逐个原子 rename 发布；全部发布后由 [`ReloadTx::commit`] 写入 `Committed`
//!   标记并清理备份。崩溃在 commit 标记之前 → 重启 [`recover`] 逆序恢复完整旧集合；崩溃在 commit
//!   标记之后 → [`recover`] 清 理备份保留完整新集合；崩溃在回滚中途 → 账本仍为
//!   `Prepared`，恢复重放幂等
//!   回滚。**永不**把混合集合呈现为已提交；恢复结果只可能是完整旧代或完整新代。
//! - **保留旧内容用硬链接/复制备份，不把 target rename 走**（消除缺失窗口）。 备份在 `Prepared`
//!   写盘前完成；任何构建备份失败都不触碰 target。
//! - [`recover`] 同时清扫本件前缀 `.xray-frame.` 的残留 temp/backup（启动恢复；
//!   同目录单写者约束，禁多进程并发操作同一事务目录）。
//! - **运行时激活与文件持久化分离**：文件事务只负责文件系统 stage/swap/rollback 边界；
//!   单组件运行时发布走显式 [`PreparedApply`]/[`CommitToken`] 契约，不协调 whole-Instance
//!   热重载（运行时协调器另票 #147）。
//! - 跨不同文件系统的多 target 不声称单次原子性；每文件仍原子 rename 且有
//!   账本可恢复（完整旧/新集合由恢复决定），但恢复依赖事务目录可达。
//!
//! 命名注记：本件 `Stage`/`Swap` 与观测件 `observe::Stage`（事件阶段枚举）
//! 同名不同型——观测枚举挂根 re-export，本件类型走 `reload::` 模块路径。

use std::{
    fmt, fs,
    future::Future,
    io::{self, Write as _},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use skeleton::clock::{Clock as _, SystemClock};

use crate::{hot_slot::HotSlot, logging::LogFacade};

/// 事务账本文件名（位于事务目录；[`recover`] 的唯一发现入口）。
const TX_JOURNAL_FILE: &str = ".xray-frame.reload-journal";
/// 本件所有临时/备份/账本替身文件的前缀（恢复清扫只认这个前缀）。
const ARTIFACT_PREFIX: &str = ".xray-frame.";
/// 账本 schema 版本（不匹配 = fail-visible 拒绝）。
const TX_JOURNAL_VERSION: u32 = 1;

/// 热更路径的归类错误（坑约束 8：每变体携带定位路径，禁静默兜底）。
#[derive(Debug)]
pub enum ReloadError {
    /// 建暂存目录失败。
    MkdirFailed { path: String, reason: String },
    /// 建暂存 temp 文件失败（含 16 次撞名耗尽）。
    TempFileCreate { dir: String, reason: String },
    /// target 路径无文件名成分（如以路径分隔符结尾）。
    InvalidFilePath(String),
    /// temp 暂存件内容写失败。
    WriteFailed { path: String, reason: String },
    /// rename 失败（swap 替换 / 回滚恢复共用此归类，from/to 标明方向）。
    RenameFailed { from: String, to: String, reason: String },
    /// 文件删除失败（backup 清理 / 回滚移除共用此归类）。
    RemoveFailed { path: String, reason: String },
    /// prepare/apply 回调失败（候选未发布，旧运行时保持）。
    ApplyFailed { target: String, reason: String },
    /// 运行时单次 publish 失败（候选将 abort，旧运行时保持）。
    PublishFailed { target: String, reason: String },
    /// prepare 超出 deadline（走 [`crate::deadline`] 件限时）；候选 token 已失效。
    ApplyTimeout { target: String, timeout_ms: u64 },
    /// 候选 token 已被 timeout/close/abort 失效，迟到发布被拒绝。
    CandidateInvalidated { target: String },
    /// 请求的 apply 范围不受当前 listener 支持（file-only vs runtime 的 partial apply）。
    UnsupportedPartialApply { target: String, reason: String },
    /// 主失败之外回滚也失败——两个错误都要上报，禁吞回滚错误。
    RollbackFailed { primary: Box<ReloadError>, rollback: Box<ReloadError> },
    /// 多个 swap 回滚失败聚合（对齐原型 `combine_errs`：首个 + 总数）。
    Multiple { first: Box<ReloadError>, total: usize },
    /// 事务账本损坏/版本不匹配/不可读（fail-visible，禁猜）。
    CorruptJournal { path: String, reason: String },
}

impl fmt::Display for ReloadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReloadError::MkdirFailed { path, reason } => write!(f, "mkdir {path}: {reason}"),
            ReloadError::TempFileCreate { dir, reason } => {
                write!(f, "create temp file in {dir}: {reason}")
            },
            ReloadError::InvalidFilePath(path) => write!(f, "invalid file path: {path}"),
            ReloadError::WriteFailed { path, reason } => {
                write!(f, "write temp {path}: {reason}")
            },
            ReloadError::RenameFailed { from, to, reason } => {
                write!(f, "rename {from} -> {to}: {reason}")
            },
            ReloadError::RemoveFailed { path, reason } => write!(f, "remove {path}: {reason}"),
            ReloadError::ApplyFailed { target, reason } => {
                write!(f, "apply reload for {target}: {reason}")
            },
            ReloadError::PublishFailed { target, reason } => {
                write!(f, "publish reload generation for {target}: {reason}")
            },
            ReloadError::ApplyTimeout { target, timeout_ms } => {
                write!(f, "apply reload for {target}: deadline exceeded ({timeout_ms}ms)")
            },
            ReloadError::CandidateInvalidated { target } => {
                write!(f, "reload candidate for {target} was invalidated before publication")
            },
            ReloadError::UnsupportedPartialApply { target, reason } => {
                write!(f, "unsupported reload apply for {target}: {reason}")
            },
            ReloadError::RollbackFailed { primary, rollback } => {
                write!(f, "{primary}; rollback: {rollback}")
            },
            ReloadError::Multiple { first, total } => {
                write!(f, "reload rollback had {total} errors; first: {first}")
            },
            ReloadError::CorruptJournal { path, reason } => {
                write!(f, "corrupt reload journal at {path}: {reason}")
            },
        }
    }
}

impl std::error::Error for ReloadError {}

/// 一次热更的暂存单元（对齐原型 swap.rs:15 Stage）：temp 是已就绪的新内容
/// 暂存件，target 是最终路径。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stage {
    pub target: PathBuf,
    pub temp: PathBuf,
}

/// 一次原子替换的备份信息（对齐原型 swap.rs:22 Swap），供回滚使用。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Swap {
    pub target: PathBuf,
    pub backup: PathBuf,
    /// false = target 原本不存在（首次创建）：失败时无 backup 可恢复，
    /// 回滚语义退化为「移除已落位的 target + 清理 backup 名」。
    pub had_original: bool,
}

/// 事务账本状态：`Prepared`（未提交，恢复回滚） / `Committed`（恢复完成清理）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum JournalState {
    Prepared,
    Committed,
}

/// 账本中的单个文件项（绝对/相对路径按调用方传入原样持久化）。
#[derive(Debug, Clone, Serialize, Deserialize)]
struct JournalEntry {
    target: PathBuf,
    temp: PathBuf,
    backup: PathBuf,
    had_original: bool,
}

/// 预写事务账本（同目录原子写入）。
#[derive(Debug, Clone, Serialize, Deserialize)]
struct TxJournal {
    version: u32,
    state: JournalState,
    entries: Vec<JournalEntry>,
}

/// 恢复结果（[`recover`] 的分类面）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryOutcome {
    /// 无未完成事务（可能已清扫孤儿暂存件）。
    NothingToRecover,
    /// 发现 `Prepared` 事务并恢复到完整旧集合。
    RolledBackOldGeneration,
    /// 发现 `Committed` 事务并完成清理（保留完整新集合）。
    CompletedNewGeneration,
}

/// 崩溃注入点（仅内部测试钩子使用；生产路径传空钩子）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Prepared,
    Published(usize),
    CommitMarked,
    RollbackRestored(usize),
}

/// 一次热更的事务（对齐原型 swap.rs:29 Tx）：累积 swap，提供
/// rollback（逆序恢复）/ commit（删 backup 保留新文件）。
///
/// `journal` 为 `Some` 时（[`swap_all`] / [`swap_all_in`] 产出）具备跨崩溃恢复
/// 能力；手工 [`ReloadTx::push`] 构造的纯内存事务保持既有回滚/提交语义。
#[derive(Debug, Default)]
pub struct ReloadTx {
    swaps: Vec<Swap>,
    temps: Vec<PathBuf>,
    journal: Option<PathBuf>,
}

impl ReloadTx {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, swap: Swap) {
        self.swaps.push(swap);
    }

    pub fn len(&self) -> usize {
        self.swaps.len()
    }

    pub fn is_empty(&self) -> bool {
        self.swaps.is_empty()
    }

    /// 事务账本路径（`None` = 纯内存事务）。
    pub fn journal_path(&self) -> Option<&Path> {
        self.journal.as_deref()
    }

    /// 回滚：逆序恢复每个 swap（对齐原型 swap.rs:51）。
    ///
    /// 账本事务（[`swap_all`] 产出）在恢复完成后删除账本；恢复失败则账本保留
    /// （`Prepared`），重启 [`recover`] 可幂等重放。坑约束 8：回滚路径的每个
    /// 错误先 `error!` 留痕（含 stage target 路径）再归类聚合上报，禁静默丢。
    pub fn rollback(self, log: &LogFacade) -> Result<(), ReloadError> {
        let mut hook = |_step: Step| {};
        self.rollback_inner(log, &mut hook)
    }

    fn rollback_inner(
        self,
        log: &LogFacade,
        hook: &mut dyn FnMut(Step),
    ) -> Result<(), ReloadError> {
        if let Some(journal_path) = self.journal.as_ref() {
            let dir = parent_or_dot(journal_path).to_path_buf();
            let entries: Vec<JournalEntry> = self
                .swaps
                .iter()
                .enumerate()
                .map(|(idx, swap)| JournalEntry {
                    target: swap.target.clone(),
                    temp: self.temps.get(idx).cloned().unwrap_or_default(),
                    backup: swap.backup.clone(),
                    had_original: swap.had_original,
                })
                .collect();
            let journal =
                TxJournal { version: TX_JOURNAL_VERSION, state: JournalState::Prepared, entries };
            rollback_journal_hooked(&journal, log, hook)?;
            remove_journal_file(&dir)?;
            sync_dir_best_effort(&dir);
            return Ok(());
        }
        let mut errs: Vec<ReloadError> = Vec::new();
        for swap in self.swaps.into_iter().rev() {
            if let Err(e) = rollback_swap(&swap) {
                log.error(format!(
                    "reload rollback failed for target {}: {e}",
                    swap.target.display()
                ));
                errs.push(e);
            }
        }
        combine_errs(errs)
    }

    /// 提交：先原子写入 `Committed` 账本标记（此后崩溃重启保留新集合），再删
    /// 除所有 backup（NotFound 容忍）。对齐原型 swap.rs:62。
    pub fn commit(self) -> Result<(), ReloadError> {
        let mut hook = |_step: Step| {};
        self.commit_inner(&mut hook)
    }

    fn commit_inner(self, hook: &mut dyn FnMut(Step)) -> Result<(), ReloadError> {
        if let Some(journal_path) = self.journal.as_ref() {
            let dir = parent_or_dot(journal_path).to_path_buf();
            let entries: Vec<JournalEntry> = self
                .swaps
                .iter()
                .enumerate()
                .map(|(idx, swap)| JournalEntry {
                    target: swap.target.clone(),
                    temp: self.temps.get(idx).cloned().unwrap_or_default(),
                    backup: swap.backup.clone(),
                    had_original: swap.had_original,
                })
                .collect();
            let journal =
                TxJournal { version: TX_JOURNAL_VERSION, state: JournalState::Committed, entries };
            write_journal(&dir, &journal)?;
            hook(Step::CommitMarked);
            cleanup_committed(&journal.entries)?;
            remove_journal_file(&dir)?;
            sync_dir_best_effort(&dir);
            return Ok(());
        }
        let mut errs: Vec<ReloadError> = Vec::new();
        for swap in self.swaps {
            if let Err(e) = fs::remove_file(&swap.backup)
                && e.kind() != io::ErrorKind::NotFound
            {
                errs.push(ReloadError::RemoveFailed {
                    path: swap.backup.display().to_string(),
                    reason: e.to_string(),
                });
            }
        }
        combine_errs(errs)
    }
}

/// 合并多个错误为单个（首个 + 总数；空表 = Ok）。
fn combine_errs(errs: Vec<ReloadError>) -> Result<(), ReloadError> {
    let total = errs.len();
    let mut it = errs.into_iter();
    let Some(first) = it.next() else { return Ok(()) };
    if it.next().is_none() {
        Err(first)
    } else {
        Err(ReloadError::Multiple { first: Box::new(first), total })
    }
}

/// target 的父目录（空/无父路径归一为 `.`）。
fn parent_or_dot(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// 解析后目录尽力 fsync（Unix 目录项持久度增强；失败不改变返回值）。
#[cfg(unix)]
fn sync_dir_best_effort(dir: &Path) {
    if let Ok(handle) = fs::File::open(dir) {
        let _ = handle.sync_all();
    }
}

#[cfg(not(unix))]
fn sync_dir_best_effort(_dir: &Path) {}

/// 删除文件（NotFound 容忍）。
fn remove_if_exists(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// stage 校验：同一目录（⇒ 同文件系统）+ 路径含文件名成分。
fn validate_stage(stage: &Stage) -> Result<(), ReloadError> {
    if stage.target.file_name().is_none() {
        return Err(ReloadError::InvalidFilePath(stage.target.display().to_string()));
    }
    if stage.temp.file_name().is_none() {
        return Err(ReloadError::InvalidFilePath(stage.temp.display().to_string()));
    }
    if parent_or_dot(&stage.target) != parent_or_dot(&stage.temp) {
        return Err(ReloadError::InvalidFilePath(format!(
            "stage temp {} is not in target directory {} (same-filesystem contract)",
            stage.temp.display(),
            stage.target.display()
        )));
    }
    Ok(())
}

/// 校验暂存件存在且是普通文件，并 `sync_all` 落盘（发布前持久点）。
fn sync_staged_temp(stage: &Stage) -> Result<(), ReloadError> {
    let meta = fs::metadata(&stage.temp).map_err(|e| ReloadError::RenameFailed {
        from: stage.temp.display().to_string(),
        to: stage.target.display().to_string(),
        reason: e.to_string(),
    })?;
    if !meta.is_file() {
        return Err(ReloadError::RenameFailed {
            from: stage.temp.display().to_string(),
            to: stage.target.display().to_string(),
            reason: "staged temp is not a regular file".into(),
        });
    }
    fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&stage.temp)
        .and_then(|file| file.sync_all())
        .map_err(|e| ReloadError::WriteFailed {
            path: stage.temp.display().to_string(),
            reason: e.to_string(),
        })
}

/// 沿用既有 target 的权限位到暂存件（权限在 rename 发布的同一 inode 上，
/// 无「先发布再收紧」窗口）。Windows 仅保留只读等 std 可见权限面。
fn preserve_target_permissions(stage: &Stage) -> Result<(), ReloadError> {
    match fs::metadata(&stage.target) {
        Ok(meta) => fs::set_permissions(&stage.temp, meta.permissions()).map_err(|e| {
            ReloadError::RenameFailed {
                from: stage.temp.display().to_string(),
                to: stage.target.display().to_string(),
                reason: format!("preserve permissions: {e}"),
            }
        }),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(ReloadError::RenameFailed {
            from: stage.target.display().to_string(),
            to: stage.temp.display().to_string(),
            reason: e.to_string(),
        }),
    }
}

/// 把既有 target 保留为 backup（硬链接优先，失败回落复制；不移动 target ⇒
/// 无缺失窗口）。返回 `had_original`。
fn preserve_backup(target: &Path, backup: &Path) -> Result<bool, ReloadError> {
    match fs::metadata(target) {
        Ok(meta) => {
            if !meta.is_file() {
                return Err(ReloadError::RenameFailed {
                    from: target.display().to_string(),
                    to: backup.display().to_string(),
                    reason: "backup source is not a regular file".into(),
                });
            }
            if fs::hard_link(target, backup).is_err() {
                fs::copy(target, backup).map_err(|e| ReloadError::RenameFailed {
                    from: target.display().to_string(),
                    to: backup.display().to_string(),
                    reason: e.to_string(),
                })?;
                if let Ok(file) = fs::OpenOptions::new().read(true).write(true).open(backup) {
                    let _ = file.sync_all();
                }
            }
            Ok(true)
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(ReloadError::RenameFailed {
            from: target.display().to_string(),
            to: backup.display().to_string(),
            reason: e.to_string(),
        }),
    }
}

/// 在 target 同目录创建 `.xray-frame.{base}.{pid}{nanos}{counter}{suffix}` 暂存
/// 文件，返回 (file, path)。对齐原型 swap.rs:95 temp_file（16 次撞名重试）。
///
/// 公开：下载面（如 geodata 的 asset 下载）在 swap 之前需要自己先把内容落到
/// 暂存件——暂存件命名/建目录纪律的唯一实现在此，消费方不得另造一份。
pub fn temp_file(target: &Path, suffix: &str) -> Result<(fs::File, PathBuf), ReloadError> {
    let dir = parent_or_dot(target);
    fs::create_dir_all(dir).map_err(|e| ReloadError::MkdirFailed {
        path: dir.display().to_string(),
        reason: e.to_string(),
    })?;
    let base = target
        .file_name()
        .ok_or_else(|| ReloadError::InvalidFilePath(target.display().to_string()))?
        .to_string_lossy()
        .into_owned();
    let pid = std::process::id();
    for counter in 1..=16u64 {
        // 时钟走 udf Clock 合同面（暂存件命名唯一性锚；禁裸 SystemTime::now）
        let nanos = SystemClock
            .now_system()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::from(d.subsec_nanos()))
            .unwrap_or(0);
        let path = dir.join(format!("{ARTIFACT_PREFIX}{base}.{pid}{nanos}{counter}{suffix}"));
        match fs::OpenOptions::new().read(true).write(true).create_new(true).open(&path) {
            Ok(file) => return Ok((file, path)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(ReloadError::TempFileCreate {
                    dir: dir.display().to_string(),
                    reason: e.to_string(),
                });
            },
        }
    }
    Err(ReloadError::TempFileCreate {
        dir: dir.display().to_string(),
        reason: "16 name collisions".into(),
    })
}

/// 取一个 backup 路径名（同目录），不保留文件。对齐原型 swap.rs:154 backup_file。
pub fn backup_file(target: &Path) -> Result<PathBuf, ReloadError> {
    let (file, path) = temp_file(target, ".bak")?;
    drop(file);
    fs::remove_file(&path).map_err(|e| ReloadError::RemoveFailed {
        path: path.display().to_string(),
        reason: e.to_string(),
    })?;
    Ok(path)
}

/// 把单个 stage 的 temp 替换到 target，返回 [`Swap`]（对齐原型 swap.rs:174）。
///
/// 流程：校验暂存件并 `sync_all` → 保留旧文件备份（硬链接/复制，**不把
/// target rename 走**）→ 沿用旧权限 → 原子 rename(temp, target) 覆盖。
/// 失败只清本次备份，旧 target 原地不动。无进程崩溃账本（单文件原子替换本身
/// 保证 target 始终存在且完整；多文件事务走 [`swap_all`] 账本 + [`recover`]）。
pub fn swap_one(stage: &Stage, log: &LogFacade) -> Result<Swap, ReloadError> {
    let _ = log;
    validate_stage(stage)?;
    sync_staged_temp(stage)?;
    let backup = backup_file(&stage.target)?;
    let had_original = match preserve_backup(&stage.target, &backup) {
        Ok(value) => value,
        Err(e) => {
            let _ = remove_if_exists(&backup);
            return Err(e);
        },
    };
    if let Err(e) = preserve_target_permissions(stage) {
        let _ = remove_if_exists(&backup);
        return Err(e);
    }
    if let Err(e) = fs::rename(&stage.temp, &stage.target) {
        let _ = remove_if_exists(&backup);
        return Err(ReloadError::RenameFailed {
            from: stage.temp.display().to_string(),
            to: stage.target.display().to_string(),
            reason: e.to_string(),
        });
    }
    sync_dir_best_effort(parent_or_dot(&stage.target));
    Ok(Swap { target: stage.target.clone(), backup, had_original })
}

/// 顺序交换所有 stage；任一失败则回滚已成功者并返回该错误（对齐原型
/// swap.rs:221 swap_all）。事务目录 = 首个 target 的父目录。
pub fn swap_all(stages: &[Stage], log: &LogFacade) -> Result<ReloadTx, ReloadError> {
    let dir = match stages.first() {
        Some(stage) => {
            if stage.target.file_name().is_none() {
                return Err(ReloadError::InvalidFilePath(stage.target.display().to_string()));
            }
            parent_or_dot(&stage.target).to_path_buf()
        },
        None => PathBuf::from("."),
    };
    swap_all_in(&dir, stages, log)
}

/// 显式事务目录版本（账本落在 `dir`；[`recover`] 用同一 `dir` 启动恢复）。
pub fn swap_all_in(dir: &Path, stages: &[Stage], log: &LogFacade) -> Result<ReloadTx, ReloadError> {
    let mut hook = |_step: Step| {};
    swap_all_hooked(dir, stages, log, &mut hook)
}

fn swap_all_hooked(
    dir: &Path,
    stages: &[Stage],
    log: &LogFacade,
    hook: &mut dyn FnMut(Step),
) -> Result<ReloadTx, ReloadError> {
    if stages.is_empty() {
        return Ok(ReloadTx::new());
    }
    // 阶段一：校验全部暂存件（存在/普通文件/同目录）并落盘，任何失败零副作用。
    for stage in stages {
        if let Err(e) = validate_stage(stage).and_then(|()| sync_staged_temp(stage)) {
            clean(stages, log);
            return Err(e);
        }
    }
    // 启动恢复：上次未完成事务先收口（失败则拒新事务，不叠账）。本事务的
    // 暂存件已经存在，孤儿清扫必须保护它们。
    let protected: Vec<&std::ffi::OsStr> =
        stages.iter().map(|stage| stage.temp.as_os_str()).collect();
    if let Err(e) = recover_with_protected(dir, log, &protected) {
        clean(stages, log);
        return Err(e);
    }
    // 阶段二：保留旧文件集合（备份与 target 同存，无缺失窗口）。
    let mut entries: Vec<JournalEntry> = Vec::with_capacity(stages.len());
    for stage in stages {
        let backup = match backup_file(&stage.target) {
            Ok(path) => path,
            Err(e) => {
                cleanup_backups(&entries, log);
                clean(stages, log);
                return Err(e);
            },
        };
        let had_original = match preserve_backup(&stage.target, &backup) {
            Ok(value) => value,
            Err(e) => {
                let _ = remove_if_exists(&backup);
                cleanup_backups(&entries, log);
                clean(stages, log);
                return Err(e);
            },
        };
        entries.push(JournalEntry {
            target: stage.target.clone(),
            temp: stage.temp.clone(),
            backup,
            had_original,
        });
    }
    // 阶段三：原子写入 Prepared 账本（唯一提交判定点）。
    let journal = TxJournal {
        version: TX_JOURNAL_VERSION,
        state: JournalState::Prepared,
        entries: entries.clone(),
    };
    if let Err(e) = write_journal(dir, &journal) {
        cleanup_backups(&entries, log);
        clean(stages, log);
        return Err(e);
    }
    hook(Step::Prepared);
    // 阶段四：逐文件原子 rename 发布（替换而非挪走旧文件 ⇒ 无缺失窗口）。
    for (idx, entry) in entries.iter().enumerate() {
        let stage = Stage { target: entry.target.clone(), temp: entry.temp.clone() };
        if let Err(e) = preserve_target_permissions(&stage) {
            return Err(abort_publish(&journal, dir, stages, log, e));
        }
        if let Err(e) = fs::rename(&entry.temp, &entry.target) {
            let primary = ReloadError::RenameFailed {
                from: entry.temp.display().to_string(),
                to: entry.target.display().to_string(),
                reason: e.to_string(),
            };
            return Err(abort_publish(&journal, dir, stages, log, primary));
        }
        sync_dir_best_effort(parent_or_dot(&entry.target));
        hook(Step::Published(idx));
    }
    let swaps: Vec<Swap> = entries
        .iter()
        .map(|entry| Swap {
            target: entry.target.clone(),
            backup: entry.backup.clone(),
            had_original: entry.had_original,
        })
        .collect();
    let temps: Vec<PathBuf> = entries.iter().map(|entry| entry.temp.clone()).collect();
    Ok(ReloadTx { swaps, temps, journal: Some(dir.join(TX_JOURNAL_FILE)) })
}

/// 发布中途失败：回滚已发布/已备份项；成功则删账本，失败保留账本待恢复。
fn abort_publish(
    journal: &TxJournal,
    dir: &Path,
    stages: &[Stage],
    log: &LogFacade,
    primary: ReloadError,
) -> ReloadError {
    let mut noop = |_step: Step| {};
    let rollback = rollback_journal_hooked(journal, log, &mut noop);
    if rollback.is_ok() {
        let _ = remove_journal_file(dir);
    }
    clean(stages, log);
    match rollback {
        Ok(()) => primary,
        Err(rollback) => {
            ReloadError::RollbackFailed { primary: Box::new(primary), rollback: Box::new(rollback) }
        },
    }
}

/// 清理备份列表（失败仅 warn；原错误优先）。
fn cleanup_backups(entries: &[JournalEntry], log: &LogFacade) {
    for entry in entries {
        if let Err(e) = remove_if_exists(&entry.backup) {
            log.warn(format!("reload cleanup backup failed for {}: {e}", entry.backup.display()));
        }
    }
}

/// 原子写入事务账本（同目录 temp + sync_all + rename）。
fn write_journal(dir: &Path, journal: &TxJournal) -> Result<(), ReloadError> {
    let journal_path = dir.join(TX_JOURNAL_FILE);
    let bytes = serde_json::to_vec(journal).map_err(|e| ReloadError::WriteFailed {
        path: journal_path.display().to_string(),
        reason: e.to_string(),
    })?;
    let (mut file, tmp) = temp_file(&journal_path, ".tmp")?;
    let written = file.write_all(&bytes).and_then(|()| file.sync_all());
    drop(file);
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(ReloadError::WriteFailed {
            path: tmp.display().to_string(),
            reason: e.to_string(),
        });
    }
    if let Err(e) = fs::rename(&tmp, &journal_path) {
        let _ = fs::remove_file(&tmp);
        return Err(ReloadError::RenameFailed {
            from: tmp.display().to_string(),
            to: journal_path.display().to_string(),
            reason: e.to_string(),
        });
    }
    sync_dir_best_effort(dir);
    Ok(())
}

/// 读取并校验事务账本（缺失 = `Ok(None)`；损坏/版本不符 = fail-visible）。
fn read_journal(dir: &Path) -> Result<Option<TxJournal>, ReloadError> {
    let path = dir.join(TX_JOURNAL_FILE);
    match fs::read(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(ReloadError::CorruptJournal {
            path: path.display().to_string(),
            reason: e.to_string(),
        }),
        Ok(bytes) => {
            let journal: TxJournal =
                serde_json::from_slice(&bytes).map_err(|e| ReloadError::CorruptJournal {
                    path: path.display().to_string(),
                    reason: e.to_string(),
                })?;
            if journal.version != TX_JOURNAL_VERSION {
                return Err(ReloadError::CorruptJournal {
                    path: path.display().to_string(),
                    reason: format!("unsupported journal version {}", journal.version),
                });
            }
            Ok(Some(journal))
        },
    }
}

fn remove_journal_file(dir: &Path) -> Result<(), ReloadError> {
    let path = dir.join(TX_JOURNAL_FILE);
    remove_if_exists(&path).map_err(|e| ReloadError::RemoveFailed {
        path: path.display().to_string(),
        reason: e.to_string(),
    })
}

/// 回滚账本事务（逆序、幂等：backup 已被恢复走则跳过）。
fn rollback_journal_hooked(
    journal: &TxJournal,
    log: &LogFacade,
    hook: &mut dyn FnMut(Step),
) -> Result<(), ReloadError> {
    let mut errs: Vec<ReloadError> = Vec::new();
    for (idx, entry) in journal.entries.iter().enumerate().rev() {
        if entry.had_original {
            if entry.backup.exists()
                && let Err(e) = fs::rename(&entry.backup, &entry.target)
            {
                let e = ReloadError::RenameFailed {
                    from: entry.backup.display().to_string(),
                    to: entry.target.display().to_string(),
                    reason: e.to_string(),
                };
                log.error(format!(
                    "reload rollback failed for target {}: {e}",
                    entry.target.display()
                ));
                errs.push(e);
            }
        } else {
            if let Err(e) = remove_if_exists(&entry.target) {
                let e = ReloadError::RemoveFailed {
                    path: entry.target.display().to_string(),
                    reason: e.to_string(),
                };
                log.error(format!(
                    "reload rollback failed for target {}: {e}",
                    entry.target.display()
                ));
                errs.push(e);
            }
            if let Err(e) = remove_if_exists(&entry.backup) {
                let e = ReloadError::RemoveFailed {
                    path: entry.backup.display().to_string(),
                    reason: e.to_string(),
                };
                log.error(format!(
                    "reload rollback failed for target {}: {e}",
                    entry.target.display()
                ));
                errs.push(e);
            }
        }
        if let Err(e) = remove_if_exists(&entry.temp) {
            let e = ReloadError::RemoveFailed {
                path: entry.temp.display().to_string(),
                reason: e.to_string(),
            };
            log.error(format!("reload rollback failed for target {}: {e}", entry.target.display()));
            errs.push(e);
        }
        sync_dir_best_effort(parent_or_dot(&entry.target));
        hook(Step::RollbackRestored(idx));
    }
    combine_errs(errs)
}

/// 清理已提交事务的备份与暂存残留（target 保持新内容）。
fn cleanup_committed(entries: &[JournalEntry]) -> Result<(), ReloadError> {
    let mut errs: Vec<ReloadError> = Vec::new();
    for entry in entries {
        if let Err(e) = remove_if_exists(&entry.backup) {
            errs.push(ReloadError::RemoveFailed {
                path: entry.backup.display().to_string(),
                reason: e.to_string(),
            });
        }
        if let Err(e) = remove_if_exists(&entry.temp) {
            errs.push(ReloadError::RemoveFailed {
                path: entry.temp.display().to_string(),
                reason: e.to_string(),
            });
        }
    }
    combine_errs(errs)
}

/// 清扫目录内本件前缀的孤儿暂存/备份/账本替身文件（单写者目录契约）。
/// `protected` 列出调用方正在使用的暂存件（文件名或完整路径），不得误删。
fn sweep_orphans(
    dir: &Path,
    log: &LogFacade,
    protected: &[&std::ffi::OsStr],
) -> Result<usize, ReloadError> {
    let read = match fs::read_dir(dir) {
        Ok(read) => read,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(e) => {
            return Err(ReloadError::RemoveFailed {
                path: dir.display().to_string(),
                reason: e.to_string(),
            });
        },
    };
    let mut removed = 0usize;
    let mut errs: Vec<ReloadError> = Vec::new();
    for entry in read {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                log.warn(format!("reload recovery read_dir {} failed: {e}", dir.display()));
                continue;
            },
        };
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with(ARTIFACT_PREFIX) || name == TX_JOURNAL_FILE {
            continue;
        }
        let path = entry.path();
        if protected.iter().any(|protected_path| {
            path.as_path() == Path::new(protected_path) || path.file_name() == Some(*protected_path)
        }) {
            continue;
        }
        if path.is_file() {
            match fs::remove_file(&path) {
                Ok(()) => removed += 1,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {},
                Err(e) => errs.push(ReloadError::RemoveFailed {
                    path: path.display().to_string(),
                    reason: e.to_string(),
                }),
            }
        }
    }
    if removed > 0 {
        sync_dir_best_effort(dir);
    }
    combine_errs(errs)?;
    Ok(removed)
}

/// 启动恢复：处理事务目录 `dir` 中残留的账本/暂存/备份，确定性产出完整旧代
/// （`Prepared` → 回滚）或完整新代（`Committed` → 完成清理），并清扫孤儿产物。
///
/// 幂等，可在每次启动/热更前重复调用。账本损坏或回滚失败显式返回 `Err`（保留
/// 账本，禁静默删除）。
pub fn recover(dir: &Path, log: &LogFacade) -> Result<RecoveryOutcome, ReloadError> {
    recover_with_protected(dir, log, &[])
}

/// [`recover`] 本体：`protected` 为当前活跃暂存件（swap 前恢复时保护本事务）。
fn recover_with_protected(
    dir: &Path,
    log: &LogFacade,
    protected: &[&std::ffi::OsStr],
) -> Result<RecoveryOutcome, ReloadError> {
    let mut outcome = RecoveryOutcome::NothingToRecover;
    if let Some(journal) = read_journal(dir)? {
        match journal.state {
            JournalState::Prepared => {
                let mut noop = |_step: Step| {};
                rollback_journal_hooked(&journal, log, &mut noop)?;
                remove_journal_file(dir)?;
                sync_dir_best_effort(dir);
                outcome = RecoveryOutcome::RolledBackOldGeneration;
            },
            JournalState::Committed => {
                cleanup_committed(&journal.entries)?;
                remove_journal_file(dir)?;
                sync_dir_best_effort(dir);
                outcome = RecoveryOutcome::CompletedNewGeneration;
            },
        }
    }
    let _ = sweep_orphans(dir, log, protected)?;
    Ok(outcome)
}

/// 回滚单个 swap：恢复 backup（原子 rename 覆盖新内容；首次创建则移除 target
/// 并清 backup 名）。对齐原型 swap.rs:238 rollback_swap。
fn rollback_swap(swap: &Swap) -> Result<(), ReloadError> {
    let mut errs: Vec<ReloadError> = Vec::new();

    if swap.had_original {
        if let Err(e) = fs::rename(&swap.backup, &swap.target) {
            errs.push(ReloadError::RenameFailed {
                from: swap.backup.display().to_string(),
                to: swap.target.display().to_string(),
                reason: e.to_string(),
            });
        }
    } else {
        if let Err(e) = remove_if_exists(&swap.target) {
            errs.push(ReloadError::RemoveFailed {
                path: swap.target.display().to_string(),
                reason: e.to_string(),
            });
        }
        if let Err(e) = remove_if_exists(&swap.backup) {
            errs.push(ReloadError::RemoveFailed {
                path: swap.backup.display().to_string(),
                reason: e.to_string(),
            });
        }
    }

    combine_errs(errs)
}

/// 清理所有 stage 的 temp 残留（容忍 NotFound；其余失败 warn 留痕）。
/// 对齐原型 swap.rs:273 clean。
pub fn clean(stages: &[Stage], log: &LogFacade) {
    for stage in stages {
        if !stage.temp.as_os_str().is_empty()
            && let Err(e) = fs::remove_file(&stage.temp)
            && e.kind() != io::ErrorKind::NotFound
        {
            log.warn(format!("reload clean failed for temp {}: {e}", stage.temp.display()));
        }
    }
}

/// 一次配置变更载荷：目标路径 + 新内容字节。
#[derive(Debug, Clone)]
pub struct ConfigChange {
    pub target: PathBuf,
    pub content: Vec<u8>,
}

/// 配置变更订阅源抽象（不绑定具体实现：cron 调度/通道/轮询均可实现）。
///
/// None = 源关闭，订阅终止。返回 future 保证 Send，便于监听循环整体托管到
/// [`crate::context::PluginContext::spawn`]。
pub trait ConfigSource: Send {
    fn next_change(&mut self) -> impl Future<Output = Option<ConfigChange>> + Send;
}

/// 把变更内容写入 target 同目录 temp 暂存件，返回 [`Stage`]。
///
/// L3-7 注：此处写只落在 *temp 暂存件*（本次变更的 staging 副本），不属
/// 「配置写」——target 只经 [`swap_one`]/[`swap_all`] 的原子 rename 替换。
fn stage_change(change: &ConfigChange) -> Result<Stage, ReloadError> {
    let (mut file, temp) = temp_file(&change.target, ".tmp")?;
    file.write_all(&change.content).map_err(|e| ReloadError::WriteFailed {
        path: temp.display().to_string(),
        reason: e.to_string(),
    })?;
    Ok(Stage { target: change.target.clone(), temp })
}

/// 一次热更请求的显式范围（file-only vs runtime apply）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReloadScope {
    /// 仅替换配置文件；不触碰也不声称重载 live runtime。
    FileOnly,
    /// 替换配置文件并发布单次事务性运行时候选（非 whole-Instance 协调，#147）。
    Runtime,
}

/// 一次 reload 尝试的提交/失效令牌。
///
/// 发布与失效在同一把锁上串行：`publish_generation` 与 `invalidate` 二者恰有一个胜出。
/// timeout/close 调 `invalidate` 后，任何 detached 任务持有的 token clone 再尝试
/// `publish_generation` 都返回 [`ReloadError::CandidateInvalidated`]，slot 不被触碰。
#[derive(Debug, Clone)]
pub struct CommitToken {
    inner: Arc<CommitTokenInner>,
}

#[derive(Debug)]
struct CommitTokenInner {
    state: Mutex<TokenState>,
    target: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TokenState {
    Pending,
    Committed,
    Invalidated,
}

impl CommitToken {
    /// 新建一个 pending token；`target` 只用于错误定位。
    pub fn new(target: impl Into<String>) -> Self {
        Self {
            inner: Arc::new(CommitTokenInner {
                state: Mutex::new(TokenState::Pending),
                target: target.into(),
            }),
        }
    }

    pub fn target(&self) -> &str {
        &self.inner.target
    }

    fn lock_state(&self) -> MutexGuard<'_, TokenState> {
        self.inner.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// token 仍 pending（既未提交也未失效）。
    pub fn is_valid(&self) -> bool {
        *self.lock_state() == TokenState::Pending
    }

    /// 使候选失效；返回 true 表示已失效（或此前已失效），false 表示提交已先胜出。
    #[must_use]
    pub fn invalidate(&self) -> bool {
        let mut state = self.lock_state();
        match *state {
            TokenState::Pending => {
                *state = TokenState::Invalidated;
                true
            },
            TokenState::Invalidated => true,
            TokenState::Committed => false,
        }
    }

    /// 单次原子发布：token 仍 pending 时把 `next` 整体换入组件本地 [`HotSlot`]，返回旧代
    /// （post-commit retire 所有权）；token 已失效/已提交则返回
    /// [`ReloadError::CandidateInvalidated`] 且 slot 不变。
    pub fn publish_generation<T>(
        &self,
        slot: &HotSlot<T>,
        next: Arc<T>,
    ) -> Result<Arc<T>, ReloadError> {
        let mut state = self.lock_state();
        if *state != TokenState::Pending {
            return Err(ReloadError::CandidateInvalidated { target: self.inner.target.clone() });
        }
        // 先取旧 Arc 保住引用，避免在 token 锁内运行旧代 Drop。
        let previous = slot.current();
        slot.replace(next);
        *state = TokenState::Committed;
        Ok(previous)
    }

    /// 复合组件单次事务提交：token 仍 pending 时执行 `apply`，成功才把 token 置为
    /// `Committed`；`apply` 返回 `Err` 时 token 保持 pending（调用方随后
    /// [`Self::invalidate`]），且与 `invalidate` 在同一把锁上串行——失效/关闭不会与
    /// 发布交错。
    ///
    /// 用于一次发布需要切换多个内部槽（单 [`HotSlot`] 表达不了的组件）：`apply`
    /// 必须只在 `Ok` 路径做不可失败的原子切换；返回 `Err` 必须保持旧运行时有效。
    pub fn commit<T>(
        &self,
        apply: impl FnOnce() -> Result<T, ReloadError>,
    ) -> Result<T, ReloadError> {
        let mut state = self.lock_state();
        if *state != TokenState::Pending {
            return Err(ReloadError::CandidateInvalidated { target: self.inner.target.clone() });
        }
        let value = apply()?;
        *state = TokenState::Committed;
        Ok(value)
    }
}

/// 已发布后旧代的 retire 所有权：文件事务 commit 后单独执行。
pub struct RetiredApply {
    retire: Option<Box<dyn FnOnce() + Send>>,
}

impl RetiredApply {
    /// 无旧代需要清理（或旧代随 Arc 释放自然回收）。
    pub fn noop() -> Self {
        Self { retire: None }
    }

    pub fn new(retire: impl FnOnce() + Send + 'static) -> Self {
        Self { retire: Some(Box::new(retire)) }
    }

    /// 执行 post-commit retire；新代已权威，旧代清理不回滚新代。
    pub fn retire(mut self) {
        if let Some(retire) = self.retire.take() {
            retire();
        }
    }
}

impl Drop for RetiredApply {
    fn drop(&mut self) {
        if let Some(retire) = self.retire.take() {
            retire();
        }
    }
}

/// prepare 产出的未发布运行时候选。
///
/// 契约：
/// - `publish` 是唯一发布点；实现必须先在 prepare 完成全部可失败校验，publish 只做
///   单次原子切换（[`CommitToken::publish_generation`] 或等价 token 闸门）。
/// - `publish` 返回 `Err` 时旧运行时必须保持有效；框架随后调用 [`Self::abort`] 让 候选执行自己的
///   rollback/cleanup 所有权，并回滚文件事务。
/// - 失败/超时/close 时框架调用 `abort`（并 drop）；实现须让 `abort`/`Drop` 幂等清理，
///   不触碰已发布的 live 状态。
pub trait PreparedApply: Send {
    /// 唯一原子发布点。
    fn publish(&mut self) -> Result<RetiredApply, ReloadError>;
    /// 丢弃候选并执行候选持有的 rollback/cleanup；已发布后为 no-op。
    fn abort(&mut self);
}

/// 单组件 [`HotSlot`] 的标准候选实现（prepare 建 `next`，publish 原子换指针）。
pub struct PreparedGeneration<T> {
    slot: Arc<HotSlot<T>>,
    next: Option<Arc<T>>,
    token: CommitToken,
    cleanup: Option<Box<dyn FnOnce() + Send>>,
    retire: Option<Box<dyn FnOnce(Arc<T>) + Send>>,
    published: bool,
}

impl<T> PreparedGeneration<T> {
    /// 以“已校验的新代快照 + 发布令牌”构造候选；构造本身不触碰 slot。
    pub fn new(slot: Arc<HotSlot<T>>, next: Arc<T>, token: CommitToken) -> Self {
        Self { slot, next: Some(next), token, cleanup: None, retire: None, published: false }
    }

    /// 附加候选侧 rollback/cleanup 所有权：abort/未发布失败时执行，成功发布不执行。
    #[must_use]
    pub fn with_cleanup(mut self, cleanup: impl FnOnce() + Send + 'static) -> Self {
        self.cleanup = Some(Box::new(cleanup));
        self
    }

    /// 附加旧代 post-commit retire 回调；成功发布后随 [`RetiredApply`] 执行。
    #[must_use]
    pub fn with_retire(mut self, retire: impl FnOnce(Arc<T>) + Send + 'static) -> Self {
        self.retire = Some(Box::new(retire));
        self
    }
}

impl<T: Send + Sync + 'static> PreparedApply for PreparedGeneration<T> {
    fn publish(&mut self) -> Result<RetiredApply, ReloadError> {
        if self.published {
            return Err(ReloadError::PublishFailed {
                target: self.token.target().to_owned(),
                reason: "candidate already published".into(),
            });
        }
        let Some(next) = self.next.take() else {
            return Err(ReloadError::PublishFailed {
                target: self.token.target().to_owned(),
                reason: "candidate already aborted".into(),
            });
        };
        let previous = self.token.publish_generation(&self.slot, next)?;
        self.published = true;
        // 成功发布后候选侧 cleanup 所有权作废（不执行），旧代 retire 转交 RetiredApply。
        self.cleanup = None;
        let retire = self.retire.take();
        Ok(match retire {
            Some(retire) => RetiredApply::new(move || retire(previous)),
            None => RetiredApply::new(move || drop(previous)),
        })
    }

    fn abort(&mut self) {
        if self.published {
            return;
        }
        self.next = None;
        if let Some(cleanup) = self.cleanup.take() {
            cleanup();
        }
    }
}

impl<T> Drop for PreparedGeneration<T> {
    fn drop(&mut self) {
        if !self.published
            && let Some(cleanup) = self.cleanup.take()
        {
            cleanup();
        }
    }
}

/// 共享 close 句柄：立即失效在飞候选 token 并让 listener 在下一步前停止。
#[derive(Clone)]
pub struct ReloadCloseHandle {
    closed: Arc<AtomicBool>,
    active: Arc<Mutex<Option<CommitToken>>>,
}

impl ReloadCloseHandle {
    fn new() -> Self {
        Self { closed: Arc::new(AtomicBool::new(false)), active: Arc::new(Mutex::new(None)) }
    }

    /// 关闭 listener 并失效当前候选 token；迟到 detached publisher 被 token 拒绝。
    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        let token = self.lock_active().clone();
        if let Some(token) = token {
            let _ = token.invalidate();
        }
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    fn lock_active(&self) -> MutexGuard<'_, Option<CommitToken>> {
        self.active.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// 显式 **file-only** 热更监听器：只做文件事务（recover → stage → swap → commit），
/// 不触碰也不声称重载 live runtime。要求 runtime apply 的调用显式返回
/// [`ReloadError::UnsupportedPartialApply`]（见 [`Self::apply_change_for`]）。
pub struct FileReloadListener<S> {
    source: S,
    log: LogFacade,
}

impl<S> FileReloadListener<S>
where
    S: ConfigSource,
{
    pub fn new(source: S, log: LogFacade) -> Self {
        Self { source, log }
    }

    /// 订阅循环：源关闭（None）→ `Ok(())`；任一轮失败 → `Err`（fail-visible）。
    pub async fn run(mut self) -> Result<(), ReloadError> {
        while let Some(change) = self.source.next_change().await {
            self.apply_change(&change).await?;
        }
        Ok(())
    }

    /// file-only 单轮：恢复残留 → stage → swap → commit。
    pub async fn apply_change(&self, change: &ConfigChange) -> Result<(), ReloadError> {
        self.apply_change_for(change, ReloadScope::FileOnly).await
    }

    /// 显式范围入口；请求 [`ReloadScope::Runtime`] 时拒绝而非只换文件假装成功。
    pub async fn apply_change_for(
        &self,
        change: &ConfigChange,
        scope: ReloadScope,
    ) -> Result<(), ReloadError> {
        if scope == ReloadScope::Runtime {
            return Err(ReloadError::UnsupportedPartialApply {
                target: change.target.display().to_string(),
                reason: "file-only listener cannot coordinate live runtime apply; use ConfigReloadListener with a transactional prepare callback (whole-Instance coordinator is #147)".into(),
            });
        }
        let dir = parent_or_dot(&change.target).to_path_buf();
        if let Err(e) = recover(&dir, &self.log) {
            self.log.error(format!(
                "config reload recovery failed for target {}: {e}",
                change.target.display()
            ));
            return Err(e);
        }
        let stage = match stage_change(change) {
            Ok(s) => s,
            Err(e) => {
                self.log.error(format!(
                    "config reload stage failed for target {}: {e}",
                    change.target.display()
                ));
                return Err(e);
            },
        };
        let stages = [stage];
        let tx = match swap_all(&stages, &self.log) {
            Ok(tx) => tx,
            Err(e) => {
                clean(&stages, &self.log);
                self.log.error(format!(
                    "config reload swap failed for target {}: {e}",
                    change.target.display()
                ));
                return Err(e);
            },
        };
        tx.commit()
    }
}

/// 事务性配置热更监听器：stage → prepare（deadline 限时）→ 文件 swap →
/// 单次原子运行时候选 publish → 文件 commit → post-commit retire。
///
/// 不是 whole-Instance 协调器（#147）：仅协调一个 prepare 回调返回的运行时候选与
/// 本次文件事务。prepare 必须构建不可见候选且不得修改 live 状态；失败/超时/close
/// 失效 [`CommitToken`] 并 abort 候选。
pub struct ConfigReloadListener<S, A> {
    source: S,
    prepare: A,
    deadline: Duration,
    log: LogFacade,
    close: ReloadCloseHandle,
}

impl<S, A, Fut> ConfigReloadListener<S, A>
where
    S: ConfigSource,
    A: Fn(&[Stage], CommitToken) -> Fut,
    Fut: Future<Output = Result<Box<dyn PreparedApply>, ReloadError>>,
{
    /// 构造：订阅源 + prepare 回调 + prepare 时限 + 域日志门面。
    ///
    /// `prepare` 收到尚未发布的 staged 文件（`Stage.temp` 是新内容，`target` 仍是旧内容）
    /// 与本次 [`CommitToken`]；必须返回未发布的候选或错误，不得修改 live 状态。
    pub fn new(source: S, prepare: A, deadline: Duration, log: LogFacade) -> Self {
        Self { source, prepare, deadline, log, close: ReloadCloseHandle::new() }
    }

    /// 取得共享 close 句柄：`close()` 失效在飞候选 token 并阻止后续轮次。
    pub fn close_handle(&self) -> ReloadCloseHandle {
        self.close.clone()
    }

    /// 订阅循环：源关闭（None）或 close → `Ok(())`；任一轮失败 → `Err`（fail-visible）。
    pub async fn run(mut self) -> Result<(), ReloadError> {
        while !self.close.is_closed() {
            let Some(change) = self.source.next_change().await else {
                break;
            };
            if self.close.is_closed() {
                break;
            }
            self.apply_change(&change).await?;
        }
        Ok(())
    }

    /// 显式范围入口；[`ReloadScope::FileOnly`] 会跳过运行时发布（partial apply），拒绝。
    pub async fn apply_change_for(
        &self,
        change: &ConfigChange,
        scope: ReloadScope,
    ) -> Result<(), ReloadError> {
        match scope {
            ReloadScope::Runtime => self.apply_change(change).await,
            ReloadScope::FileOnly => Err(ReloadError::UnsupportedPartialApply {
                target: change.target.display().to_string(),
                reason: "transactional listener cannot silently skip runtime publication (partial apply); use FileReloadListener for explicit file-only reloads".into(),
            }),
        }
    }

    /// 单轮编排：recover → stage → prepare（deadline）→ swap → publish → commit → retire。
    pub async fn apply_change(&self, change: &ConfigChange) -> Result<(), ReloadError> {
        let target = change.target.display().to_string();
        if self.close.is_closed() {
            return Err(ReloadError::CandidateInvalidated { target });
        }
        let token = CommitToken::new(target.clone());
        *self.close.lock_active() = Some(token.clone());
        let outcome = self.apply_change_tracked(change, &token).await;
        let mut active = self.close.lock_active();
        if active.as_ref().is_some_and(|current| Arc::ptr_eq(&current.inner, &token.inner)) {
            *active = None;
        }
        outcome
    }

    async fn apply_change_tracked(
        &self,
        change: &ConfigChange,
        token: &CommitToken,
    ) -> Result<(), ReloadError> {
        let target = change.target.display().to_string();
        let dir = parent_or_dot(&change.target).to_path_buf();
        if let Err(e) = recover(&dir, &self.log) {
            self.log.error(format!("config reload recovery failed for target {target}: {e}"));
            return Err(e);
        }
        let stage = match stage_change(change) {
            Ok(s) => s,
            Err(e) => {
                self.log.error(format!("config reload stage failed for target {target}: {e}"));
                return Err(e);
            },
        };
        let stages = [stage];
        let mut prepared =
            match crate::deadline::timeout((self.prepare)(&stages, token.clone()), self.deadline)
                .await
            {
                Ok(Ok(prepared)) => prepared,
                Ok(Err(err)) => {
                    let _ = token.invalidate();
                    clean(&stages, &self.log);
                    self.log
                        .error(format!("config reload prepare failed for target {target}: {err}"));
                    return Err(err);
                },
                Err(_) => {
                    let _ = token.invalidate();
                    clean(&stages, &self.log);
                    let timeout_ms = u64::try_from(self.deadline.as_millis()).unwrap_or(u64::MAX);
                    let err = ReloadError::ApplyTimeout { target: target.clone(), timeout_ms };
                    self.log.error(format!(
                        "config reload failed for target {target}: {err}; candidate invalidated"
                    ));
                    return Err(err);
                },
            };
        if !token.is_valid() {
            prepared.abort();
            clean(&stages, &self.log);
            let err = ReloadError::CandidateInvalidated { target };
            self.log.error(format!(
                "config reload aborted for target {}: {err}",
                change.target.display()
            ));
            return Err(err);
        }
        let tx = match swap_all(&stages, &self.log) {
            Ok(tx) => tx,
            Err(err) => {
                let _ = token.invalidate();
                prepared.abort();
                clean(&stages, &self.log);
                self.log.error(format!("config reload swap failed for target {target}: {err}"));
                return Err(err);
            },
        };
        let retired = match prepared.publish() {
            Ok(retired) => retired,
            Err(err) => {
                let _ = token.invalidate();
                prepared.abort();
                return Err(self.fail_rolled_back(tx, &target, err));
            },
        };
        drop(prepared);
        match tx.commit() {
            Ok(()) => {
                retired.retire();
                Ok(())
            },
            Err(err) => {
                // 运行时已发布 ⇒ 新代权威；文件 target 已是新内容，仅账本/清理失败。
                self.log.error(format!(
                    "config reload commit failed for target {target} after runtime publication: {err}"
                ));
                retired.retire();
                Err(err)
            },
        }
    }

    /// publish 失败/超时的统一出口：error! 留痕 → 文件事务回滚 → 错误折叠上报。
    fn fail_rolled_back(&self, tx: ReloadTx, target: &str, err: ReloadError) -> ReloadError {
        self.log.error(format!("config reload failed for target {target}, rolling back: {err}"));
        match tx.rollback(&self.log) {
            Ok(()) => err,
            Err(rb) => {
                ReloadError::RollbackFailed { primary: Box::new(err), rollback: Box::new(rb) }
            },
        }
    }
}

#[cfg(test)]
mod token_tests {
    use super::*;

    #[test]
    fn reload_token_commit_failure_keeps_pending_and_serializes_invalidate() {
        let token = CommitToken::new("geodata-assets");
        let err = token
            .commit::<()>(|| {
                Err(ReloadError::PublishFailed {
                    target: "geodata-assets".into(),
                    reason: "boom".into(),
                })
            })
            .expect_err("apply Err must propagate");
        assert!(matches!(err, ReloadError::PublishFailed { .. }));
        assert!(token.is_valid(), "failed commit must leave token pending");
        assert!(token.invalidate());
        let err = token.commit(|| Ok::<u8, ReloadError>(7)).expect_err("invalidated");
        assert!(matches!(err, ReloadError::CandidateInvalidated { .. }));
    }

    #[test]
    fn reload_token_commit_success_is_single_shot() {
        let token = CommitToken::new("t");
        assert_eq!(token.commit(|| Ok::<u8, ReloadError>(7)).expect("commit ok"), 7);
        assert!(!token.invalidate(), "committed token cannot be invalidated");
        let err = token.commit(|| Ok::<u8, ReloadError>(8)).expect_err("second commit rejected");
        assert!(matches!(err, ReloadError::CandidateInvalidated { .. }));
    }
}

#[cfg(test)]
mod crash_tests {
    #![allow(clippy::disallowed_methods)]

    use std::{
        panic::AssertUnwindSafe,
        sync::atomic::{AtomicU64, Ordering},
    };

    use super::*;

    struct TempDir(PathBuf);

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> TempDir {
        let seq = DIR_SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir()
            .join(format!("xray-frame-reload-crash-{tag}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        TempDir(dir)
    }

    fn log() -> LogFacade {
        LogFacade::new("reload-test", Vec::new())
    }

    fn write_file(path: &Path, content: &str) {
        fs::write(path, content).expect("write fixture");
    }

    fn read_file(path: &Path) -> String {
        fs::read_to_string(path).expect("read file")
    }

    fn dir_names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .expect("read_dir")
            .map(|entry| entry.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    fn staged(target: &Path, content: &str) -> Stage {
        let (mut file, temp) = temp_file(target, ".tmp").expect("temp file");
        file.write_all(content.as_bytes()).expect("write temp");
        drop(file);
        Stage { target: target.to_path_buf(), temp }
    }

    fn run_swap_crash(dir: &Path, stages: &[Stage], crash: Step) -> Result<ReloadTx, ReloadError> {
        let log = log();
        let result = std::panic::catch_unwind(AssertUnwindSafe(|| {
            let mut hook = |step: Step| {
                if step == crash {
                    panic!("simulated process crash at {step:?}");
                }
            };
            swap_all_hooked(dir, stages, &log, &mut hook)
        }));
        match result {
            Ok(result) => result,
            Err(_) => Err(ReloadError::InvalidFilePath("crash-injected".into())),
        }
    }

    /// 边界 0：暂存件写完即崩溃（未建账本/未碰 target）→ 恢复清扫孤儿 temp，
    /// 旧集合完整。
    #[test]
    fn crash_after_temp_write_recovery_keeps_old_generation() {
        let guard = temp_dir("after-temp");
        let dir = &guard.0;
        let target = dir.join("a.cfg");
        write_file(&target, "old");
        let stage = staged(&target, "new");
        assert!(stage.temp.exists());
        let outcome = recover(dir, &log()).expect("recover");
        assert_eq!(outcome, RecoveryOutcome::NothingToRecover);
        assert_eq!(read_file(&target), "old");
        assert_eq!(dir_names(dir), vec!["a.cfg"], "孤儿 temp 已清扫");
    }

    /// 边界 1：账本已写（Prepared）/备份已保留但尚未 rename → 恢复回滚旧集合。
    #[test]
    fn crash_after_prepare_recovery_keeps_old_generation() {
        let guard = temp_dir("after-prepare");
        let dir = &guard.0;
        let a = dir.join("a.cfg");
        let b = dir.join("b.cfg");
        write_file(&a, "old-a");
        write_file(&b, "old-b");
        let stages = [staged(&a, "new-a"), staged(&b, "new-b")];
        let _ = run_swap_crash(dir, &stages, Step::Prepared);
        assert_eq!(read_file(&a), "old-a", "崩溃点未触碰 target");
        assert_eq!(read_file(&b), "old-b");
        assert!(dir.join(TX_JOURNAL_FILE).exists(), "账本已落盘");
        let outcome = recover(dir, &log()).expect("recover");
        assert_eq!(outcome, RecoveryOutcome::RolledBackOldGeneration);
        assert_eq!(read_file(&a), "old-a");
        assert_eq!(read_file(&b), "old-b");
        assert_eq!(dir_names(dir), vec!["a.cfg", "b.cfg"], "零残留");
        // 幂等：再次恢复无事务。
        assert_eq!(recover(dir, &log()).expect("idempotent"), RecoveryOutcome::NothingToRecover);
    }

    /// 边界 2/3：每个 target rename 之后崩溃（混合新/旧）→ 恢复完整旧集合。
    #[test]
    fn crash_after_each_rename_boundary_recovery_is_complete_old_generation() {
        for boundary in [0usize, 1] {
            let guard = temp_dir("after-rename");
            let dir = &guard.0;
            let a = dir.join("a.cfg");
            let b = dir.join("b.cfg");
            write_file(&a, "old-a");
            write_file(&b, "old-b");
            let stages = [staged(&a, "new-a"), staged(&b, "new-b")];
            let _ = run_swap_crash(dir, &stages, Step::Published(boundary));
            assert_eq!(read_file(&a), "new-a", "boundary {boundary}: a 已发布");
            if boundary == 0 {
                assert_eq!(read_file(&b), "old-b", "boundary 0: b 还是旧内容");
            } else {
                assert_eq!(read_file(&b), "new-b", "boundary 1: b 也已发布");
            }
            let outcome = recover(dir, &log()).expect("recover");
            assert_eq!(outcome, RecoveryOutcome::RolledBackOldGeneration);
            assert_eq!(read_file(&a), "old-a", "boundary {boundary}: a 回到旧集合");
            assert_eq!(read_file(&b), "old-b", "boundary {boundary}: b 回到旧集合");
            assert_eq!(dir_names(dir), vec!["a.cfg", "b.cfg"], "boundary {boundary}");
        }
    }

    /// 边界 4：全部发布完但 commit 之前崩溃（无 Committed 标记）→ 恢复回滚旧集合。
    #[test]
    fn crash_before_commit_recovers_old_generation() {
        let guard = temp_dir("before-commit");
        let dir = &guard.0;
        let a = dir.join("a.cfg");
        let b = dir.join("b.cfg");
        write_file(&a, "old-a");
        write_file(&b, "old-b");
        let stages = [staged(&a, "new-a"), staged(&b, "new-b")];
        let tx = swap_all(&stages, &log()).expect("swap ok");
        assert_eq!(tx.len(), 2);
        assert_eq!(read_file(&a), "new-a");
        assert_eq!(read_file(&b), "new-b");
        // 进程崩溃：内存事务丢失（不 commit / 不 rollback；ReloadTx 无 Drop 清理）。
        drop(tx);
        let outcome = recover(dir, &log()).expect("recover");
        assert_eq!(outcome, RecoveryOutcome::RolledBackOldGeneration);
        assert_eq!(read_file(&a), "old-a");
        assert_eq!(read_file(&b), "old-b");
        assert_eq!(dir_names(dir), vec!["a.cfg", "b.cfg"]);
    }

    /// 边界 5：Committed 标记已落盘、备份清理前崩溃 → 恢复完成清理保留新集合。
    #[test]
    fn crash_after_commit_marker_recovers_new_generation() {
        let guard = temp_dir("after-commit-marker");
        let dir = &guard.0;
        let a = dir.join("a.cfg");
        let b = dir.join("b.cfg");
        write_file(&a, "old-a");
        write_file(&b, "old-b");
        let stages = [staged(&a, "new-a"), staged(&b, "new-b")];
        let tx = swap_all(&stages, &log()).expect("swap ok");
        let crashed = std::panic::catch_unwind(AssertUnwindSafe(|| {
            let mut hook = |step: Step| {
                if step == Step::CommitMarked {
                    panic!("simulated process crash after commit marker");
                }
            };
            let _ = tx.commit_inner(&mut hook);
        }));
        assert!(crashed.is_err());
        assert_eq!(read_file(&a), "new-a");
        assert_eq!(read_file(&b), "new-b");
        assert!(dir.join(TX_JOURNAL_FILE).exists(), "Committed 账本在盘");
        let outcome = recover(dir, &log()).expect("recover");
        assert_eq!(outcome, RecoveryOutcome::CompletedNewGeneration);
        assert_eq!(read_file(&a), "new-a");
        assert_eq!(read_file(&b), "new-b");
        assert_eq!(dir_names(dir), vec!["a.cfg", "b.cfg"], "备份/账本已清理");
    }

    /// 边界 6：回滚中途崩溃（部分恢复）→ 恢复幂等重放至完整旧集合。
    #[test]
    fn crash_during_rollback_recovers_old_generation() {
        let guard = temp_dir("during-rollback");
        let dir = &guard.0;
        let a = dir.join("a.cfg");
        let b = dir.join("b.cfg");
        write_file(&a, "old-a");
        write_file(&b, "old-b");
        let stages = [staged(&a, "new-a"), staged(&b, "new-b")];
        let tx = swap_all(&stages, &log()).expect("swap ok");
        let crashed = std::panic::catch_unwind(AssertUnwindSafe(|| {
            let mut hook = |step: Step| {
                if step == Step::RollbackRestored(1) {
                    panic!("simulated process crash during rollback");
                }
            };
            let _ = tx.rollback_inner(&log(), &mut hook);
        }));
        assert!(crashed.is_err(), "回滚在第一个恢复点后被中断");
        assert!(dir.join(TX_JOURNAL_FILE).exists(), "Prepared 账本保留待恢复");
        let outcome = recover(dir, &log()).expect("recover");
        assert_eq!(outcome, RecoveryOutcome::RolledBackOldGeneration);
        assert_eq!(read_file(&a), "old-a");
        assert_eq!(read_file(&b), "old-b");
        assert_eq!(dir_names(dir), vec!["a.cfg", "b.cfg"]);
    }

    /// 新建 target（had_original=false）崩溃回滚：移除已发布新文件，不残留。
    #[test]
    fn crash_after_publish_of_new_file_rollback_removes_it() {
        let guard = temp_dir("new-file");
        let dir = &guard.0;
        let a = dir.join("a.cfg");
        let stages = [staged(&a, "new-a")];
        let _ = run_swap_crash(dir, &stages, Step::Published(0));
        assert_eq!(read_file(&a), "new-a");
        let outcome = recover(dir, &log()).expect("recover");
        assert_eq!(outcome, RecoveryOutcome::RolledBackOldGeneration);
        assert!(!a.exists(), "新文件回滚后不残留");
        assert!(dir_names(dir).is_empty());
    }

    /// 非 Unix 也能跑的权限/内容替换验证（目标已存在时内容完整替换）。
    #[test]
    fn replacement_over_existing_target_preserves_content_and_cleans_backup() {
        let guard = temp_dir("existing");
        let dir = &guard.0;
        let target = dir.join("cfg.json");
        write_file(&target, "old");
        let stage = staged(&target, "new");
        let tx = swap_all(&[stage], &log()).expect("swap ok");
        tx.commit().expect("commit ok");
        assert_eq!(read_file(&target), "new");
        assert_eq!(dir_names(dir), vec!["cfg.json"]);
    }

    /// Unix：替换保留既有权限位（如 0600 不因 temp 默认 umask 变宽）。
    #[cfg(unix)]
    #[test]
    fn replacement_preserves_existing_unix_permissions() {
        use std::os::unix::fs::PermissionsExt as _;
        let guard = temp_dir("perms");
        let dir = &guard.0;
        let target = dir.join("secret.cfg");
        write_file(&target, "old");
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).expect("chmod");
        let stage = staged(&target, "new");
        let tx = swap_all(&[stage], &log()).expect("swap ok");
        tx.commit().expect("commit ok");
        assert_eq!(read_file(&target), "new");
        let mode = fs::metadata(&target).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "权限在替换后保留");
        assert_eq!(dir_names(dir), vec!["secret.cfg"]);
    }
}
