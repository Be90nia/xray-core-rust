//! PolicyFeature —— 将 Policy app 接入 Feature 系统。
//!
//! 对应 Go `app/policy/policy.go` 中 `Manager` 作为 `features.Feature`。
//! Go 版 `Start`/`Close` 为 no-op（Manager 在 `New` 时已构建完毕）。

use xray_features::{
    Feature, Result,
    policy::{Policy, PolicyManager, SystemStats},
};
use xray_proto::xray::app::policy::Config;

use crate::manager::Manager;

/// Policy app Feature 实现。包装 [`Manager`]，实现 `Feature` + `PolicyManager`。
pub struct PolicyFeature {
    manager: Manager,
}

impl PolicyFeature {
    /// 从 proto 配置创建 PolicyFeature。
    pub fn new(config: Config) -> Result<Self> {
        Ok(Self { manager: Manager::new(config) })
    }

    /// 获取内部 Manager 引用。
    pub fn manager(&self) -> &Manager {
        &self.manager
    }
}

impl Feature for PolicyFeature {
    fn feature_name(&self) -> &'static str {
        "policy"
    }
}

impl PolicyManager for PolicyFeature {
    fn policy_for_level(&self, level: u32) -> Policy {
        self.manager.policy_for_level(level)
    }

    fn for_system(&self) -> SystemStats {
        self.manager.for_system()
    }

    fn configured_buffer_size(&self, level: u32) -> Option<i32> {
        self.manager.configured_buffer_size(level)
    }
}
