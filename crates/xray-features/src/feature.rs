//! # Feature 抽象
//!
//! 对应 Go `features.Feature`（`common.HasType` + `common.Runnable`）。
//!
//! Xray 的所有可注册组件（dns.Client / routing.Router / policy.Manager /
//! stats.Manager / inbound.Manager / outbound.Manager 等）都实现此 trait，
//! 由 [`crate`] 中的 Instance 容器统一管理生命周期。
//!
//! ## 与 Go 差异
//!
//! Go 用 `Type() interface{}` 返回占位指针（如 `dns.ClientType()` 返回
//! `(*dns.Client)(nil)`）作为类型键，依赖 Go 反射做相等比较。Rust 直接用
//! [`TypeId`]（std::any::TypeId），每个具体类型自动获得全局唯一标识，无需手写
//! `XxxType()` 工厂函数。

use std::any::{Any, TypeId};

use thiserror::Error;

/// Feature 注册/生命周期错误。
#[derive(Debug, Error)]
pub enum FeatureError {
    /// 同一标识已注册过。工厂注册表用它报告重复 `type_url`（Go `RegisterConfig`
    /// 返回 `"<Type> is already registered"`，feature `init()` 经 `common.Must`
    /// 变成启动期 panic；这里返回错误由调用方决定）。`name` 是冲突键（工厂表为
    /// prost `type_url`）。
    #[error("feature already registered: {name}")]
    AlreadyRegistered { name: &'static str },

    /// 请求的 Feature 类型未注册。`name` 兼容静态类型名与 prost `type_url`。
    #[error("feature not found: {name}")]
    NotFound { name: String },
    /// Feature 注册表已满（`registry::MAX_FEATURE_ENTRIES`），拒绝注册。
    /// 满表 ≠ NotFound——专用变体避免「满了报找不到」的语义错位（bd u0pe2 ③）。
    #[error("feature registry full: max {max} entries")]
    RegistryFull { max: usize },
    /// Feature 启动失败。`source` 保留原始错误链。
    #[error("feature {name} failed to start: {message}")]
    StartFailed { name: &'static str, message: String },

    /// Feature 配置非法（工厂期配置硬错）。对应 Go config `Build()` 硬错
    /// （如 api.go:24 `API tag can't be empty.`）：`Instance::new_from_built`
    /// 对其**致命**（Instance 构造失败），区别于 [`FeatureError::StartFailed`]
    /// （stub 未实现，warn+跳过）。bd onx4。
    #[error("invalid config for feature {name}: {message}")]
    ConfigInvalid { name: &'static str, message: String },

    /// Feature 关闭失败。聚合所有 feature 的关闭错误时使用。
    #[error("feature {name} failed to close: {message}")]
    CloseFailed { name: &'static str, message: String },
}

/// Feature 操作 Result 别名。
pub type Result<T> = std::result::Result<T, FeatureError>;

/// Xray Feature 抽象。
///
/// 实现者只需关心业务逻辑，类型标识由 [`TypeId`] 自动派生。
/// 默认 `start`/`close` 为空实现，子 trait 可按需覆盖。
///
/// # 生命周期
///
/// 1. 通过 `Instance::add_feature` 注册到 Instance 容器。
/// 2. `Instance::bind_dependencies()` **恰好一次**，在全部 provider 就绪后、`start` 前， 调用所有
///    feature 的 `init_dependencies()`（失败即装配期中止）。
/// 3. `Instance::start()` 按注册顺序调用所有 feature 的 `start()`。
/// 4. `Instance::close()` 按注册逆序调用所有 feature 的 `close()`。
///
/// # 线程安全
///
/// `Send + Sync` 是硬约束：Xray 是多线程运行时，feature 必须可跨线程共享。
/// 内部状态请用 `parking_lot::RwLock` / `dashmap` / `Arc` 等并发原语保护。
pub trait Feature: Any + Send + Sync + 'static {
    /// Feature 的类型键，对应 Go `Feature.Type()`。默认 `TypeId::of::<Self>()`。
    ///
    /// **两条查询口径（gh #651，不可混用）**：
    /// - typed 查询（`Instance::get_feature::<T>` / `has_feature::<T>`）恒按**具体
    ///   类型**建键——条目要 downcast 回 `T`，归并键解构不出具体对象；
    /// - 覆盖本方法只声明**归并/类别键**（多个具体类型共用一个祖先 `TypeId`， 罕见），该键经
    ///   `Instance::feature_by_type(key)` 查询，一对多、不坍缩： 每个具体类型仍各自可 typed 查询。
    ///
    /// 覆盖不会让 typed 查询命中，也不会让同类别键的两个实现互相覆盖。
    fn feature_type(&self) -> TypeId {
        TypeId::of::<Self>()
    }

    /// 人类可读的类型名，仅用于错误信息与日志。默认取 `std::any::type_name::<Self>()`。
    fn feature_name(&self) -> &'static str {
        std::any::type_name::<Self>()
    }

    /// 启动 Feature。返回 `Err` 会导致 `Instance::start()` 中止并向上传播。
    ///
    /// 默认空实现适用于无后台任务的纯状态型 feature（如仅持有配置值的 feature）。
    fn start(&self) -> Result<()> {
        Ok(())
    }

    /// 关闭 Feature，释放资源（监听端口、后台任务、文件句柄等）。
    ///
    /// 默认空实现。实现者应保证此函数可重入（多次调用不 panic）。
    fn close(&self) -> Result<()> {
        Ok(())
    }

    /// 装配阶段依赖注入 hook：装配期由 `Instance::bind_dependencies` 对所有已注册
    /// feature **恰好调用一次**，在全部 provider 就绪后、任何 [`start`](Self::start)
    /// 之前。实例 running 后的晚期注册（`Instance::add_feature`）也会先以同一
    /// bag 快照调用本方法一次，失败即不登记（GH #725）。feature 可在此拉取
    /// outbound.Manager / dispatcher 等运行时依赖。
    ///
    /// 对应 Go `New(ctx, config)` 中 `RequireFeatures(...)` 反射 DI：Go 端通过
    /// 反射扫回调参数类型 + features 列表匹配；Rust 端走显式 [`DepBag`](crate::deps::DepBag)，
    /// 编译期类型安全，避免 Go 端 reflect panic。
    ///
    /// 调用方必须先完成全部 provider 构建再调用：拿到的 bag 就是最终快照，feature
    /// 不得自行猜测「空 bag = early 还是 final」。返回 `Err` = 必需依赖缺失，
    /// 装配期 fail-visible（该 feature 不会被 `start`）。
    ///
    /// 默认 no-op：feature 无外部依赖时无需覆盖。
    fn init_dependencies(&self, _deps: &crate::deps::DepBag) -> Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct NoopFeature;
    impl Feature for NoopFeature {}

    struct CounterFeature {
        name: &'static str,
    }
    impl Feature for CounterFeature {
        fn feature_name(&self) -> &'static str {
            self.name
        }

        fn start(&self) -> Result<()> {
            Ok(())
        }
    }

    #[test]
    fn default_feature_type_uses_typeid() {
        let a = NoopFeature;
        let b = CounterFeature { name: "c" };
        assert_eq!(a.feature_type(), TypeId::of::<NoopFeature>());
        assert_eq!(b.feature_type(), TypeId::of::<CounterFeature>());
        assert_ne!(a.feature_type(), b.feature_type());
    }

    #[test]
    fn default_start_close_are_noop() {
        let f = NoopFeature;
        assert!(f.start().is_ok());
        assert!(f.close().is_ok());
        // init_dependencies default is Ok(()) — instance binding is a no-op for this feature.
        f.init_dependencies(&crate::deps::DepBag::new()).expect("default init_dependencies is Ok");
    }

    #[test]
    fn default_feature_name_uses_type_name() {
        let f = NoopFeature;
        // type_name 返回完整路径，至少包含类型名。
        assert!(f.feature_name().contains("NoopFeature"));
    }

    #[test]
    fn custom_feature_name_override() {
        let f = CounterFeature { name: "my-counter" };
        assert_eq!(f.feature_name(), "my-counter");
    }

    #[test]
    fn reference_forwarding_works() {
        let f = CounterFeature { name: "wrapped" };
        let r: &dyn Feature = &f;
        assert_eq!(r.feature_name(), "wrapped");
        assert!(r.start().is_ok());
    }

    #[test]
    fn error_display_contains_type_info() {
        let err = FeatureError::NotFound { name: String::from("NoopFeature") };
        let msg = format!("{err}");
        assert!(msg.contains("not found"));
        assert!(msg.contains("NoopFeature"));
    }
}
