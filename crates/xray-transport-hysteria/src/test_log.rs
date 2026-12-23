//! 测试日志捕获（`cfg(test)`）：线程局部 `tracing` 订阅者，把门面发出的
//! `(级别, message)` 收进共享 Vec。
//!
//! 为什么手写而不引 `tracing-subscriber`：本 crate 无该 dev-dep（不动 Cargo.toml）。
//! 捕获确定性的依据：`LogFacade`/`HotLog` 逐事件走 `dispatch.enabled` + `dispatch.event`
//! （**不经** callsite interest 缓存），故 `set_default` 的线程局部捕获不会出现
//! 「interest 被并行用例缓存成 Never」的偶发空捕获。`#[tokio::test]` 默认
//! current_thread ⇒ `tokio::spawn` 的任务也在本线程轮询，捕获覆盖 spawn 体内的日志。

use std::sync::{Arc, Mutex};

/// 捕获到的日志行（`<LEVEL> <message>`）。
#[derive(Clone)]
pub(crate) struct CaptureLogs(pub(crate) Arc<Mutex<Vec<String>>>);

impl CaptureLogs {
    /// 已捕获行的快照。
    pub(crate) fn lines(&self) -> Vec<String> {
        self.0.lock().expect("log capture lock").clone()
    }
}

impl tracing::Subscriber for CaptureLogs {
    fn enabled(&self, _meta: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _attrs: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _a: &tracing::span::Id, _b: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        struct MsgVisitor(String);
        impl tracing::field::Visit for MsgVisitor {
            fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                if field.name() == "message" {
                    self.0.push_str(value);
                }
            }

            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                if field.name() == "message" {
                    self.0.push_str(&format!("{value:?}"));
                }
            }
        }
        let mut v = MsgVisitor(String::new());
        event.record(&mut v);
        let line = format!("{} {}", event.metadata().level(), v.0);
        self.0.lock().expect("log capture lock").push(line);
    }

    fn enter(&self, _span: &tracing::span::Id) {}

    fn exit(&self, _span: &tracing::span::Id) {}
}

/// 安装线程局部捕获；guard 存活期内本线程（及本线程驱动的任务）的日志被收走。
pub(crate) fn capture() -> (tracing::subscriber::DefaultGuard, CaptureLogs) {
    let logs = CaptureLogs(Arc::new(Mutex::new(Vec::new())));
    let guard = tracing::subscriber::set_default(logs.clone());
    (guard, logs)
}
