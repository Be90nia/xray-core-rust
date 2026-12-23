//! LogFeature —— 将 Log app 接入 Feature 系统。
//!
//! 对应 Go `app/log/log.go` 中 `Instance` 作为 `features.Feature` 的角色。
//! 在 `start()` 中注册默认 handler creators 并创建 LogInstance。

use std::sync::Arc;

use xray_features::{Feature, FeatureError, Result};

use crate::{
    command::DefaultLogService,
    config::LogConfig,
    instance::{self, HandlerCreatorRegistry, LogInstance, register_default_creators},
};

/// Log app Feature 实现。
///
/// 持有 LogInstance + HandlerCreatorRegistry，在 start() 中：
/// 1. 注册 None/Console/File handler creators
/// 2. 创建 LogInstance 并启动
pub struct LogFeature {
    instance: Arc<LogInstance>,
    registry: Arc<HandlerCreatorRegistry>,
}

impl LogFeature {
    /// 从配置创建 LogFeature。
    ///
    /// 内建 handler creators 在构造期一次注册并视为不可变配置：后续 start/close
    /// 循环只重建激活代，不重复注册（重复注册会让 start-close-start 失败）。
    pub fn new(config: LogConfig) -> Result<Self> {
        let registry = Arc::new(HandlerCreatorRegistry::new());
        register_default_creators(&registry)
            .map_err(|e| FeatureError::StartFailed { name: "log", message: e.to_string() })?;
        let instance = Arc::new(
            LogInstance::new(config)
                .map_err(|e| FeatureError::StartFailed { name: "log", message: e.to_string() })?,
        );
        Ok(Self { instance, registry })
    }

    /// 获取 LogInstance 引用。
    pub fn instance(&self) -> &Arc<LogInstance> {
        &self.instance
    }

    /// 获取 HandlerCreatorRegistry 引用。
    pub fn registry(&self) -> &Arc<HandlerCreatorRegistry> {
        &self.registry
    }

    /// 获取 DefaultLogService（用于 gRPC 注册）。
    pub fn log_service(&self) -> Arc<DefaultLogService> {
        Arc::new(DefaultLogService::new(self.instance.clone(), self.registry.clone()))
    }
}

impl Feature for LogFeature {
    fn feature_name(&self) -> &'static str {
        "log"
    }

    fn start(&self) -> Result<()> {
        self.instance
            .start(&self.registry)
            .map_err(|e| FeatureError::StartFailed { name: "log", message: e.to_string() })?;
        // bd sex3y：DNS 查询侧的日志生产者出口在此装配——DNS crate 只需调
        // `xray_app_log::record_dns(...)`，不必持有 LogInstance。
        instance::install_dns_producer(&self.instance);
        Ok(())
    }

    fn close(&self) -> Result<()> {
        // 只回收本实例仍持有的进程级出口；新一代 close 不会被旧代误清。
        instance::uninstall_dns_producer(&self.instance);
        self.instance.close();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{command::LogService, config::LogType, instance::HandlerCreatorOptions};

    #[test]
    fn log_feature_start_registers_creators_and_starts_instance() {
        let cfg = LogConfig::default();
        let feature = LogFeature::new(cfg).unwrap();
        assert!(feature.start().is_ok());
        assert!(feature.instance.is_active());
        // Verify creators work by creating handlers
        let opts = HandlerCreatorOptions::default();
        let console = feature.registry.create(LogType::Console, &opts).unwrap();
        assert!(console.is_some());
        let file = feature.registry.create(LogType::File, &opts);
        // File without path should error
        assert!(file.is_err());
    }

    #[test]
    fn log_feature_close_stops_instance() {
        let cfg = LogConfig::default();
        let feature = LogFeature::new(cfg).unwrap();
        feature.start().unwrap();
        assert!(feature.close().is_ok());
        assert!(!feature.instance.is_active());
    }

    #[test]
    fn log_feature_restart_after_close_succeeds_and_default_creators_survive() {
        let feature = LogFeature::new(LogConfig::default()).unwrap();
        // 内建 creator 在构造期已装好；冲突的重复注册仍须可见失败。
        assert!(matches!(
            feature
                .registry
                .register(LogType::Console, Arc::new(crate::instance::NoneHandlerCreator)),
            Err(crate::error::LogError::DuplicateHandlerCreator(LogType::Console))
        ));

        feature.start().unwrap();
        assert!(feature.instance.is_active());
        feature.close().unwrap();
        assert!(!feature.instance.is_active());

        feature
            .start()
            .expect("start-close-start must succeed (built-in creators registered once)");
        assert!(feature.instance.is_active());
        let opts = HandlerCreatorOptions::default();
        assert!(feature.registry.create(LogType::Console, &opts).unwrap().is_some());
        feature.close().unwrap();
    }

    /// GH #374：构造后、start 前显式 replace 内建 creator，start 使用替换者。
    #[test]
    fn log_feature_uses_replaced_creator_on_start() {
        use parking_lot::Mutex;

        use crate::{
            config::SeverityLevel,
            error::LogError,
            instance::{GeneralMessage, HandlerCreator, LogEntry, LogHandler},
        };

        struct Recording {
            lines: Arc<Mutex<Vec<String>>>,
        }
        impl LogHandler for Recording {
            fn write_line(&self, _level: log::Level, _target: &str, line: &str) {
                self.lines.lock().push(line.to_string());
            }
        }
        struct RecordingCreator {
            handler: Arc<Recording>,
        }
        impl HandlerCreator for RecordingCreator {
            fn create(
                &self,
                _log_type: LogType,
                _options: &HandlerCreatorOptions,
            ) -> std::result::Result<Option<Arc<dyn LogHandler>>, LogError> {
                Ok(Some(self.handler.clone()))
            }
        }

        let lines = Arc::new(Mutex::new(Vec::new()));
        let feature = LogFeature::new(LogConfig {
            error_log_type: LogType::Console,
            error_log_level: SeverityLevel::Warning,
            ..LogConfig::default()
        })
        .unwrap();
        feature.registry().replace(
            LogType::Console,
            Arc::new(RecordingCreator {
                handler: Arc::new(Recording { lines: Arc::clone(&lines) }),
            }),
        );
        feature.start().unwrap();
        feature.instance().handle(&LogEntry::General(GeneralMessage {
            severity: SeverityLevel::Warning,
            content: "custom".into(),
        }));
        assert_eq!(*lines.lock(), vec!["[Warning] custom".to_string()]);
        feature.close().unwrap();
    }

    #[test]
    fn log_feature_log_service_returns_service() {
        let cfg = LogConfig::default();
        let feature = LogFeature::new(cfg).unwrap();
        let svc = feature.log_service();
        // restart_logger works even before start (restart re-creates handlers)
        assert!(svc.restart_logger().is_ok());
    }

    fn _assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn log_feature_is_send_sync() {
        _assert_send_sync::<LogFeature>();
        _assert_send_sync::<Arc<LogFeature>>();
    }
}
