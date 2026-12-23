//! Feature 容器与 xray-frame 装配的生命周期所有权（#725 第 1 步，features 面）。
//!
//! 从 [`crate::instance::Instance`] 搬出的私有机理都住在这里：注册（typed/dyn
//! 两入口共用 [`InstanceAssemblyOwner::register`]）、晚期注册事务、依赖快照、
//! 装配启动、关闭编排、按类型取回。
//!
//! **装配 scope 为何留存**（#725 现状第 5 条）：`Instance::start` 经
//! [`crate::feature_framework`] 装配 xray-frame `Framework`；`Framework` 的
//! `ArmScope` 是插件 ctx 派生任务的唯一存活锚——Arc 归零即随 udf `FxScope`
//! 生命周期集（`JoinSet`）Drop 被 abort，任务起动即死、停机无可观测收据。
//! 故本 owner 保留 `framework.scope()` 的 `Arc<ArmScope>` 作存活锚。
//! **不保留 `Framework` 本体**：其 `shutdown` 是 async 且消费 self，与
//! `Instance::close` 的同步形态不合；停机编排权仍在 [`crate::shutdown_bridge`]。
//!
//! **关闭序**：先 `ArmScope::cancel()`（关准入闸 + 广播取消 + 级联子 conn
//! scope），再 `close_features`（feature 自身的停机闭包）。返回时 scope 仍有
//! 在飞任务 ⇒ general 通道 warn 作收据；同步 close 不阻塞等待排空（async
//! drain 属后续票）。

use std::{
    any::{Any, TypeId},
    collections::HashMap,
    sync::Arc,
};

use xray_features::{DepBag, Feature, FeatureError, Result};

pub(crate) struct InstanceAssemblyOwner {
    /// 按注册顺序的 feature 列表，用于 `start`/`close` 顺序调用。
    features: Vec<Arc<dyn Feature>>,
    /// `TypeId` → 类型擦除的 `Arc<T>`，用于 `get_feature::<T>()` 类型化获取。
    /// 同一 Arc 实例在 `features` 与本 map 各持一份引用。
    feature_typed: HashMap<TypeId, Arc<dyn Any + Send + Sync>>,
    /// [`Self::bind_dependencies`] 交出的 bag 快照：晚期注册要走与装配期同一
    /// 依赖视图（GH #725）。**最后写入者赢**——唯一 owner 的最后一次 bind
    /// 即最终快照。
    deps_snapshot: parking_lot::Mutex<Option<DepBag>>,
    /// 框架装配的 arm scope 存活锚（见模块文档）。`None` = 未启动、空实例
    /// （无框架装配）或关闭后（框架依赖的 feature 门关时恒 `None`）。
    assembly_scope: Option<Arc<xray_frame::ArmScope>>,
}

impl InstanceAssemblyOwner {
    pub(crate) fn new() -> Self {
        Self {
            features: Vec::new(),
            feature_typed: HashMap::new(),
            deps_snapshot: parking_lot::Mutex::new(None),
            assembly_scope: None,
        }
    }

    /// 登记一个 feature：`feature_typed` 只首次记录（与 Go `GetFeature` 返回
    /// 首份一致），`features` 总是追加（允许同类型多实例）。
    ///
    /// **键口径（gh #651）**：`feature_typed` 一律按**具体类型** `Any::type_id`
    /// 建键——typed 查询要把条目 downcast 回具体类型，归并键无法解构；`feature_type()`
    /// 的覆盖值只是别名/类别键，经 [`Self::feature_by_type`] 查询。typed / dyn
    /// 两条注册入口共用本原语，身份口径不再分叉。
    pub(crate) fn register(&mut self, feature: Arc<dyn Feature>) {
        let erased_ref: &(dyn Any + Send + Sync) = feature.as_ref();
        let concrete = erased_ref.type_id();
        self.feature_typed.entry(concrete).or_insert_with(|| {
            let erased: Arc<dyn Any + Send + Sync> = feature.clone();
            erased
        });
        // GH #373：LogFeature 是启动引导依赖——始终排在其它 Feature 之前启动
        // （start 顺序 = 注册序），不依赖调用方注册顺序/配置字段顺序。
        let is_log = concrete == TypeId::of::<xray_app_log::LogFeature>();
        let has_log = self.features.iter().any(|f| {
            (&**f as &(dyn Any + Send + Sync)).type_id() == TypeId::of::<xray_app_log::LogFeature>()
        });
        if is_log && !has_log {
            self.features.insert(0, feature);
        } else {
            self.features.push(feature);
        }
    }

    /// 实例已 running 时的注册事务（GH #725）：验证依赖快照 → 注入依赖 →
    /// 启动。任一步失败原样返回错误，调用方**不得**登记——不留「已登记但
    /// 未运行」的条目。
    pub(crate) fn late_register(&self, feature: &Arc<dyn Feature>) -> Result<()> {
        let bag = self.deps_snapshot.lock().clone().ok_or_else(|| FeatureError::StartFailed {
            name: feature.feature_name(),
            message: "dependency snapshot not bound before late registration".into(),
        })?;
        feature.init_dependencies(&bag)?;
        feature.start().map_err(|e| {
            tracing::error!(
                name = feature.feature_name(),
                error = %e,
                "failed to start feature on late registration; not registered"
            );
            e
        })
    }

    /// 装配阶段依赖注入：先存快照（供晚期注册复用），再按注册序逐 feature
    /// 注入。首个 `Err` 即返回（带 feature 名上下文）——缺必需依赖在装配期
    /// fail-visible。
    pub(crate) fn bind_dependencies(&self, deps: &DepBag) -> Result<()> {
        *self.deps_snapshot.lock() = Some(deps.clone());
        for feat in &self.features {
            feat.init_dependencies(deps).map_err(|e| FeatureError::StartFailed {
                name: feat.feature_name(),
                message: format!("dependency init failed: {e}"),
            })?;
        }
        Ok(())
    }

    /// 启动编排（feature `shutdown-coordinator`，默认开）：交 xray-frame
    /// `assembly::Framework`（register→build→bring_up），任一 feature 启动失败
    /// → 已启动者**逆序回滚**（stop → close）并返回错误。成功返回后留存装配
    /// scope 作存活锚（见模块文档）。
    ///
    /// 门关 = 旧注册序循环（失败不回滚，与 Go 一致）。
    pub(crate) fn bring_up(&mut self) -> Result<()> {
        #[cfg(feature = "shutdown-coordinator")]
        {
            self.assembly_scope = crate::feature_framework::bring_up_features(&self.features)?;
            Ok(())
        }
        #[cfg(not(feature = "shutdown-coordinator"))]
        {
            for feat in &self.features {
                feat.start()?;
            }
            Ok(())
        }
    }

    /// 关闭：先取消装配 scope（在飞任务收到取消信号），再按注册逆序编排
    /// feature 关闭。返回关闭序错误（与 [`Self::close_features`] 同语义）。
    ///
    /// 取消在前是 #725 的关闭序裁决：feature 的 `close` 只停 feature 自有资源，
    /// 任务面必须由 scope 广播取消，否则同步 close 返回时任务仍在跑且没有
    /// 收到停机信号。同步 close 不等排空（async drain 属后续票），残余在飞任务
    /// 走 warn 收据留痕，不静默。
    pub(crate) fn close(&mut self) -> Result<()> {
        if let Some(scope) = &self.assembly_scope {
            scope.cancel();
        }
        let result = self.close_features();
        if let Some(scope) = &self.assembly_scope {
            let in_flight = scope.in_flight();
            if in_flight > 0 {
                let counts = scope.counts();
                xray_common::log::warning(format!(
                    "instance close: assembly scope returned with {in_flight} task(s) still in \
                     flight (active={}, waiting={}, completed_unreaped={}); no drain on sync close",
                    counts.active, counts.waiting, counts.completed_unreaped
                ));
            }
        }
        result
    }

    #[cfg(feature = "shutdown-coordinator")]
    fn close_features(&self) -> Result<()> {
        crate::shutdown_bridge::close_features(&self.features)
    }

    #[cfg(not(feature = "shutdown-coordinator"))]
    fn close_features(&self) -> Result<()> {
        let mut errors: Vec<FeatureError> = Vec::new();
        // 逆序关闭：后注册的先关闭，模拟栈式生命周期。
        for feat in self.features.iter().rev() {
            if let Err(e) = feat.close() {
                tracing::warn!(
                    name = feat.feature_name(),
                    error = %e,
                    "feature close failed"
                );
                errors.push(e);
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            // 聚合错误：用第一个错误作主因，其余记入日志已记录。
            Err(errors.into_iter().next().expect("non-empty errors"))
        }
    }

    /// 按具体类型的 [`TypeId`] 判断是否已注册（登记键口径，与 `feature_type()`
    /// 的归并键无关：`get_feature` 能解构的条目这里必然命中）。
    pub(crate) fn has_feature<T>(&self) -> bool
    where
        T: Feature,
    {
        self.feature_typed.contains_key(&TypeId::of::<T>())
    }

    /// 按 [`TypeId`] 获取已注册 Feature 的强类型 `Arc<T>`。
    pub(crate) fn get_feature<T>(&self) -> Option<Arc<T>>
    where
        T: Feature,
    {
        let any = self.feature_typed.get(&TypeId::of::<T>())?;
        any.clone().downcast::<T>().ok()
    }

    /// 按 `Feature::feature_type()` 声明值（Go `Feature.Type()` 键）取首个注册者。
    ///
    /// 归并键是一对多（gh #651 / #725），故按注册序线性扫首份而不是另立一份
    /// map：typed 面仍按具体类型 O(1) 命中，别名面只在查询时遍历（feature 数量级
    /// 为十）。
    pub(crate) fn feature_by_type(&self, feature_type: TypeId) -> Option<Arc<dyn Feature>> {
        self.features.iter().find(|f| f.feature_type() == feature_type).cloned()
    }

    /// 获取所有已注册 feature 的不可变切片（按注册顺序）。
    pub(crate) fn features(&self) -> &[Arc<dyn Feature>] {
        &self.features
    }

    /// 已注册 feature 数量。
    pub(crate) fn feature_count(&self) -> usize {
        self.features.len()
    }

    /// 装配 scope 观察面（测试断言 close 后已关）。
    #[cfg(test)]
    pub(crate) fn assembly_scope(&self) -> Option<&Arc<xray_frame::ArmScope>> {
        self.assembly_scope.as_ref()
    }
}
