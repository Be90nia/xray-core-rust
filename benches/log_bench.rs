//! Log 写路径基准（扫盲清单 2026-12-26 §2 面 2，建议票 P2）。
//!
//! 测量面（清单方案 a-d）：
//! (a) `LogInstance::handle(AccessMessage)` 全链到内存 sink——掩码 + 格式化 +
//!     udf 通道分发（不含文件 syscall）；
//! (b) `FileHandler::write_line` 直测——timestamped_line 分配 + `Mutex<File>` +
//!     裸 writeln（无 BufWriter，每行一 syscall，4d7t 对齐 Go 的有意选择；
//!     本 bench 只出数，BufWriter 化与否属后续票范围）；
//! (c) `xray_common::log::mask_text` 有/无 secret 表两态（空表 `Cow::Borrowed`
//!     零分配路径 vs 非空表扫描路径）；
//! (d) general warning 高频突发（每消息成本；通道吞吐）。
//!
//! 判据（清单面 2）：µs/行 + 每秒行数上限。`Mutex<File>` 串行化上限（多线程
//! churn）归 mb8nk 压力项，不在本微基准。
//!
//! 冒烟：`cargo bench -p xray-benchmarks --bench log_bench -- --test`

use std::{
    hint::black_box,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use criterion::{Criterion, criterion_group, criterion_main};
use xray_app_log::{
    AccessMessage, AccessStatus, FileHandler, GeneralMessage, HandlerCreator,
    HandlerCreatorOptions, HandlerCreatorRegistry, LogConfig, LogEntry, LogFormat, LogHandler,
    LogInstance, LogType, SeverityLevel, register_default_creators,
};
use xray_common::log::{Level, mask_text, set_secrets};

/// 吞行 sink：只计数，量的是掩码+格式化+分发链本身。
struct BenchSink(AtomicU64);

impl LogHandler for BenchSink {
    fn write_line(&self, _level: Level, _target: &str, _line: &str) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

/// creator：access/error 两个创建点都拿到 BenchSink。
struct BenchSinkCreator;

impl HandlerCreator for BenchSinkCreator {
    fn create(
        &self,
        _log_type: LogType,
        _options: &HandlerCreatorOptions,
    ) -> Result<Option<Arc<dyn LogHandler>>, xray_app_log::LogError> {
        Ok(Some(Arc::new(BenchSink(AtomicU64::new(0)))))
    }
}

/// LogInstance 全链到内存 sink（file 类型走 sink creator，零真实文件 IO）。
fn sink_instance() -> (LogInstance, HandlerCreatorRegistry) {
    let config = LogConfig {
        error_log_type: LogType::File,
        error_log_level: SeverityLevel::Warning,
        error_log_path: "bench-unused".to_string(),
        access_log_type: LogType::File,
        access_log_path: "bench-unused".to_string(),
        enable_dns_log: false,
        mask_address: String::new(),
        format: LogFormat::Console,
    };
    let registry = HandlerCreatorRegistry::new();
    register_default_creators(&registry).expect("register default creators");
    registry.replace(LogType::File, Arc::new(BenchSinkCreator));
    let instance = LogInstance::new(config).expect("log instance");
    instance.start(&registry).expect("log start");
    (instance, registry)
}

fn access_msg() -> AccessMessage {
    AccessMessage {
        from: "tcp:203.0.113.9:51000".to_string(),
        to: "tcp:93.184.216.34:443".to_string(),
        email: "user@example.com".to_string(),
        detour: "proxy-out".to_string(),
        status: Some(AccessStatus::Accepted),
        reason: String::new(),
    }
}

/// (a) 全链：掩码 + Go 口径格式化 + 通道 emit（行被 sink 丢弃）。
fn bench_handle_access(c: &mut Criterion) {
    let (instance, _registry) = sink_instance();
    let msg = access_msg();
    c.bench_function("log_handle_access_full_chain", |b| {
        b.iter(|| {
            let _: () = instance.handle(black_box(&LogEntry::Access(msg.clone())));
            black_box(())
        })
    });
}

/// (b) FileHandler::write_line：真实临时文件，timestamp 分配 + 锁 + 裸 writeln。
fn bench_file_handler_write_line(c: &mut Criterion) {
    let dir = tempfile::tempdir().expect("tempdir");
    let handler = FileHandler::new(dir.path().join("access.log").to_string_lossy().into_owned());
    let line = "from tcp:203.0.113.9:51000 accepted tcp:93.184.216.34:443 [proxy-out]";
    c.bench_function("log_file_handler_write_line", |b| {
        b.iter(|| handler.write_line(Level::Info, "xray.access", black_box(line)))
    });
}

/// (c) mask_text 两态。注意：secret 表是进程级状态，criterion 按注册序跑——
/// 空 表案必须列在 set_secrets 案之前（group 列表顺序即执行序）。
fn bench_mask_text(c: &mut Criterion) {
    let text = "from tcp:203.0.113.9:51000 accepted tcp:93.184.216.34:443 user@example.com";
    c.bench_function("log_mask_text_empty_table", |b| {
        b.iter(|| black_box(mask_text(black_box(text)).len()))
    });
    set_secrets(vec![
        "user@example.com".to_string(),
        "super-secret-uuid-token".to_string(),
        "another-credential-here".to_string(),
        "s3cr3t-password".to_string(),
    ]);
    c.bench_function("log_mask_text_with_secrets", |b| {
        b.iter(|| black_box(mask_text(black_box(text)).len()))
    });
}

/// (d) general warning 高频突发（每消息成本；severity 门 + 格式化 + 分发）。
fn bench_general_warning(c: &mut Criterion) {
    let (instance, _registry) = sink_instance();
    let msg = GeneralMessage {
        severity: SeverityLevel::Warning,
        content: "dial timeout after 4s: 203.0.113.9:443".to_string(),
    };
    c.bench_function("log_general_warning_burst", |b| {
        b.iter(|| {
            let _: () = instance.handle(black_box(&LogEntry::General(msg.clone())));
            black_box(())
        })
    });
}

criterion_group!(
    benches,
    bench_handle_access,
    bench_file_handler_write_line,
    bench_mask_text,
    bench_general_warning,
);
criterion_main!(benches);
