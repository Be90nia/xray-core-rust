//! L5 装配门第一半：插件静态注册表（模型 §2.2 L5「装配期硬校验」）。
//!
//! - 容量 fail-closed（坑约束 #9 装配侧）：`new(0)` 与超容量注册均拒。
//! - 重名**不覆盖**：重名判定 = `(插件名, 实例键)`（#746 配置身份）——无实例键注册
//!   仍按插件名唯一；带 [`ConfigTarget`] 实例键注册时，同插件名不同条目各自成例 （同 `ConfigTarget`
//!   重复仍拒）。fail-visible，与 `xray-features::registry::register_feature` 的重复拒绝同向（Go
//!   `common.RegisterConfig` 语义）。
//! - `start_order` 按 `deps()` 做 Kahn 拓扑排序：注册序 ≠ 启动序，同层并列
//!   按注册序稳定输出（确定性）；缺依赖 → `MissingDep`（plugin=声明方， dep=缺名），成环 →
//!   `CyclicDep{cycle}`，均在装配期（启动前）报错。 原型 `xray-core/src/instance.rs:58`
//!   的「注册序=启动序、close=逆序」被 deps 显式声明序取代（模型 §2.1 注册装配差异行）。
//!
//! PM 拍板（2026-10-23）：`start_order` 每次重算不缓存——注册表小而固定，
//! 缓存属过早优化；`BoundedRegistry` 另造判定（KV 容器无依赖解析，非同构，
//! 仅借用其容量纪律：skeleton-infra/src/memgov.rs:58）。

use std::{collections::HashMap, sync::Arc};

use crate::{config::ConfigTarget, error::PluginError, plugin::Plugin};

/// 注册槽：插件实例 + 可选精确配置条目身份（实例键）。
struct PluginSlot {
    plugin: Arc<dyn Plugin>,
    /// 精确配置条目身份（#746）：「实例键」。`None` = 未绑定条目的单例注册。
    target: Option<ConfigTarget>,
}

/// 注册表条目视图（内部消费：state_loop / 装配根按实例键定位实例）。
pub(crate) struct PluginInstance {
    /// 实例键标签（同名唯一时 = 插件名，保持单实例路径既有身份；同名多实例时
    /// = 插件名 + `ConfigTarget` 派生标签）。
    pub(crate) key: String,
    /// 精确配置条目身份（单例注册 = `None`）。
    pub(crate) target: Option<ConfigTarget>,
    pub(crate) plugin: Arc<dyn Plugin>,
}

/// 插件静态注册表：容量上界 + `(插件名, 实例键)` 重名拒 + deps 拓扑排序 + 按名查表。
///
/// 生命周期钩子的调用归 P0-4 编排器，本件只产**次序**（stop 逆序即
/// `start_order` 逆序，坑约束 #6 的次序来源，P0-4/P0-8 消费）。
pub struct PluginRegistry {
    slots: Vec<PluginSlot>,                   // 注册序
    index: HashMap<&'static str, Vec<usize>>, // name → 注册序位集合
    max: usize,                               // 容量上界（fail-closed）
}

impl PluginRegistry {
    /// 容量构造。`max == 0` → `Err(Full)`（比 udf `BoundedRegistry::new` 的
    /// assert 温和，装配期错误统一走 `PluginError`）。
    pub fn new(max: usize) -> Result<Self, PluginError> {
        if max == 0 {
            return Err(PluginError::Full { cap: 0 });
        }
        Ok(Self { slots: Vec::new(), index: HashMap::new(), max })
    }

    /// 注册一个无实例键的插件（单例语义：同名即重）。重名 → `Err(Duplicate)`；
    /// 满 → `Err(Full)`。
    pub fn register(&mut self, plugin: Arc<dyn Plugin>) -> Result<(), PluginError> {
        self.register_slot(plugin, None)
    }

    /// 按精确配置条目身份注册插件实例（#746）：同插件名不同 `ConfigTarget` 各自
    /// 成例；同 `ConfigTarget` 重复 → `Err(Duplicate)`；与未键同名注册混用 → `Err(Duplicate)`。
    pub fn register_with_target(
        &mut self,
        plugin: Arc<dyn Plugin>,
        target: ConfigTarget,
    ) -> Result<(), PluginError> {
        self.register_slot(plugin, Some(target))
    }

    fn register_slot(
        &mut self,
        plugin: Arc<dyn Plugin>,
        target: Option<ConfigTarget>,
    ) -> Result<(), PluginError> {
        let name = plugin.name();
        let duplicate = self.index.get(name).is_some_and(|indices| {
            indices.iter().any(|&i| match (&self.slots[i].target, &target) {
                // 同插件名 + 同实例键 = 重复；任一侧无实例键 = 单例语义冲突。
                (Some(existing), Some(incoming)) => existing == incoming,
                _ => true,
            })
        });
        if duplicate {
            return Err(PluginError::Duplicate { name: name.to_string() });
        }
        if self.slots.len() >= self.max {
            return Err(PluginError::Full { cap: self.max });
        }
        let idx = self.slots.len();
        self.slots.push(PluginSlot { plugin, target });
        self.index.entry(name).or_default().push(idx);
        Ok(())
    }

    /// 实例键标签：同名唯一时 = 插件名（单实例路径身份零变化）；同名多实例时 =
    /// 插件名 + `ConfigTarget` 派生标签（稳定，源自配置内容）。
    fn instance_key(&self, index: usize) -> String {
        let name = self.slots[index].plugin.name();
        let count = self.index.get(name).map_or(1, Vec::len);
        if count <= 1 {
            return name.to_string();
        }
        match &self.slots[index].target {
            Some(target) => format!("{name}@{}", target.instance_key()),
            None => format!("{name}#{index}"),
        }
    }

    /// 全部实例（注册序）。
    pub(crate) fn instances(&self) -> Vec<PluginInstance> {
        (0..self.slots.len())
            .map(|i| PluginInstance {
                key: self.instance_key(i),
                target: self.slots[i].target.clone(),
                plugin: Arc::clone(&self.slots[i].plugin),
            })
            .collect()
    }

    /// Kahn 拓扑排序：`deps()` 声明序 → 启动序；同层并列按注册序稳定输出。
    ///
    /// 缺依赖 → `Err(MissingDep)`；成环 → `Err(CyclicDep{ cycle })`，
    /// `cycle` = Kahn 残留集（参与环的全部插件名 + 环下游无法排程者，按
    /// 注册序——自洽链，非最短环）。
    pub fn start_order(&self) -> Result<Vec<Arc<dyn Plugin>>, PluginError> {
        Ok(self.start_order_instances()?.into_iter().map(|instance| instance.plugin).collect())
    }

    /// 启动序实例视图（含实例键与配置目标；state_loop / 装配根消费）。
    pub(crate) fn start_order_instances(&self) -> Result<Vec<PluginInstance>, PluginError> {
        // 依赖存在性先于排序全量校验：首个缺失按（注册序 × deps 声明序）报。
        for slot in &self.slots {
            for dep in slot.plugin.deps() {
                if !self.index.contains_key(dep.name) {
                    return Err(PluginError::MissingDep {
                        plugin: slot.plugin.name().to_string(),
                        dep: dep.name.to_string(),
                    });
                }
            }
        }

        // 每轮扫「依赖已全部排程」的**最小注册序位** → 同层稳定按注册序。
        // 依赖按插件名解析：同名多个实例时等待该名全部实例排程后依赖方就绪。
        // 轮数上界 = n：每轮必推进一个节点，n 轮内必收敛；显式上界使「成环分支
        // 被去掉」的变异体以断言失败退出，而不是在 `find` 恒 None 下空转挂死。
        let n = self.slots.len();
        let mut scheduled = vec![false; n];
        let mut order = Vec::with_capacity(n);
        for _ in 0..n {
            let Some((i, _)) = self.slots.iter().enumerate().find(|(i, slot)| {
                !scheduled[*i]
                    && slot.plugin.deps().iter().all(|dep| {
                        self.index
                            .get(dep.name)
                            .is_some_and(|indices| indices.iter().all(|&j| scheduled[j]))
                    })
            }) else {
                // 无可排程节点：残留集即环链（含环全体 + 环下游）。
                let cycle = self
                    .slots
                    .iter()
                    .zip(&scheduled)
                    .filter(|&(_, &done)| !done)
                    .map(|(slot, _)| slot.plugin.name().to_string())
                    .collect();
                return Err(PluginError::CyclicDep { cycle });
            };
            scheduled[i] = true;
            order.push(PluginInstance {
                key: self.instance_key(i),
                target: self.slots[i].target.clone(),
                plugin: Arc::clone(&self.slots[i].plugin),
            });
        }
        // 上界耗尽仍有节点未排程 = 出现了无进展轮（只可能来自绕过上方成环分支
        // 的代码腐化）。用 assert 而非 debug_assert：release 下也宁可炸，不静默返半序。
        assert_eq!(order.len(), n, "start_order: 上界内未排完全部节点（无进展轮绕过了成环分支）");
        Ok(order)
    }

    /// 按名查表（同名单实例路径唯一；多实例取首个注册序位）。
    pub fn get(&self, name: &str) -> Option<Arc<dyn Plugin>> {
        let &i = self.index.get(name)?.first()?;
        Some(Arc::clone(&self.slots[i].plugin))
    }

    pub fn len(&self) -> usize {
        self.slots.len()
    }

    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// 注册序遍历（**非**启动序；启动序走 [`start_order`](Self::start_order)）。
    pub fn iter(&self) -> impl Iterator<Item = &Arc<dyn Plugin>> {
        self.slots.iter().map(|slot| &slot.plugin)
    }
}
