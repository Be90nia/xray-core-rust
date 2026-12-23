//! Router contracts for routing decisions.
//!
//! Corresponds to Go's `features/routing` package.
//!
//! GH #663：Go `features/routing.Router` 是**完整契约**——`PickRoute` 返回
//! `Route`（出站组 tags + 最终出站 + 命中规则 tag）并支持动态规则管理
//! （`AddRule`/`RemoveRule`/`ListRule`）。本 crate 原有的简化 `Router`
//! （`(dest, session) -> tag`）已改名为 [`RouteSelector`]（低层选择器语义）；
//! [`Router`] 为 Go-parity 契约。

use async_trait::async_trait;
use xray_common::{net::destination::Destination, serial::TypedMessage, session::Session};

use crate::Feature;

/// Feature type identifier for Router.
pub const FEATURE_ROUTER: &str = "router";

/// 路由结果。对应 Go `features/routing.Route`（`router.go:27-35` +
/// `GetOutboundGroupTags`/`GetOutboundTag`/`GetRuleTag` 三 getter）。
///
/// - `outbound_group_tags`：命中 balancer（detour 组）时的出站组，配置序。
/// - `outbound_tag`：最终出站 tag。
/// - `rule_tag`：命中规则的 ruleTag（无显式 tag 时为空串）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Route {
    /// 出站组 tags（detour group；Go `GetOutboundGroupTags`）。
    pub outbound_group_tags: Vec<String>,
    /// 最终出站 tag（Go `GetOutboundTag`）。
    pub outbound_tag: String,
    /// 命中规则 tag（Go `GetRuleTag`）。
    pub rule_tag: String,
}

/// 低层路由选择器（原 `Router` trait，GH #663 更名以让位 Go-parity 契约）。
///
/// 简化签名 `(destination, session) -> tag`：无出站组/规则溯源信息，无动态
/// 规则管理。dispatcher 内部走的是各 crate 自己的 rich-Context trait
/// （见 `xray_app_dispatcher::default::RoutingContext`）；本 trait 仅供需要
/// 简化面调用方使用。
#[async_trait]
pub trait RouteSelector: Send + Sync {
    /// Pick an outbound handler tag for the given destination and session.
    async fn pick_route(
        &self,
        destination: &Destination,
        session: &Session,
    ) -> Result<String, RoutingError>;

    /// Check if a destination should be routed through this router.
    fn has_rule_for(&self, destination: &Destination) -> bool;

    /// Get all outbound tags managed by this router.
    fn outbound_tags(&self) -> Vec<String>;
}

/// Go-parity Router 契约（GH #663）。
///
/// 对应 Go `features/routing/router.go`：
/// - `PickRoute(ctx) (Route, error)` → [`Self::pick_route`]（返回 [`Route`]）。
/// - `AddRule(config *serial.TypedMessage, shouldAppend bool)` → [`Self::add_rule`]（`config` =
///   序列化的 `xray.app.router.Config`）。
/// - `RemoveRule(tag string)` → [`Self::remove_rule`]。
/// - `ListRule() []Route` → [`Self::list_rule`]。
///
/// 动态规则管理语义与 Go 一致：`should_append = true` 追加（ruleTag 与已有 +
/// 本批重复即错），`false` 整体替换；任一规则/平衡器构建失败即 Err，原路由态
/// 不动。
#[async_trait]
pub trait Router: Send + Sync {
    /// 选路，返回携带出站组/规则溯源的 [`Route`]。无命中规则 =
    /// `Err(RoutingError::NoRoute)`（Go `common.ErrNoClue` 等价）。
    async fn pick_route(
        &self,
        destination: &Destination,
        session: &Session,
    ) -> Result<Route, RoutingError>;

    /// 动态追加/替换规则（Go `AddRule`）。`config.type_url` 必须是
    /// `xray.app.router.Config` 的序列化形态。
    fn add_rule(&self, config: &TypedMessage, should_append: bool) -> Result<(), RoutingError>;

    /// 按 ruleTag 移除规则（Go `RemoveRule`）。
    fn remove_rule(&self, tag: &str) -> Result<(), RoutingError>;

    /// 列出全部规则（Go `ListRule`）：出站 tag = 规则目标（balancer 规则为空串）、
    /// ruleTag；出站组为空（Go ListRule 不填组）。
    fn list_rule(&self) -> Vec<Route>;
}

/// Routing error.
#[derive(Debug, Clone)]
pub enum RoutingError {
    /// No route found to the destination.
    NoRoute(String),
    /// Routing rule did not match.
    RuleMismatch,
}

impl std::fmt::Display for RoutingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RoutingError::NoRoute(dest) => write!(f, "no route to destination: {}", dest),
            RoutingError::RuleMismatch => write!(f, "routing rule mismatch"),
        }
    }
}

impl std::error::Error for RoutingError {}

/// 默认 Router Feature 实现（essentialFeatures fallback）。
///
/// 当配置中没有指定 routing app 时，Instance 使用此空实现占位。
pub struct DefaultRouterFeature;

impl Feature for DefaultRouterFeature {
    fn feature_name(&self) -> &'static str {
        "default_router"
    }
}

#[cfg(test)]
mod tests {
    use xray_common::net::{address::Address, network::Network, port::Port};

    use super::*;

    #[test]
    fn test_feature_router_constant() {
        assert_eq!(FEATURE_ROUTER, "router");
    }

    #[test]
    fn test_routing_error_display() {
        assert_eq!(
            format!("{}", RoutingError::NoRoute("1.2.3.4".to_string())),
            "no route to destination: 1.2.3.4"
        );
        assert_eq!(format!("{}", RoutingError::RuleMismatch), "routing rule mismatch");
    }

    #[test]
    fn test_routing_error_is_std_error() {
        let err = RoutingError::RuleMismatch;
        let _: &dyn std::error::Error = &err;
    }

    /// 低层选择器对象安全 mock（原 Router trait 语义）。
    struct MockSelector {
        tags: Vec<String>,
    }

    #[async_trait]
    impl RouteSelector for MockSelector {
        async fn pick_route(
            &self,
            _destination: &Destination,
            _session: &Session,
        ) -> Result<String, RoutingError> {
            self.tags.first().cloned().ok_or_else(|| RoutingError::NoRoute("no tags".to_string()))
        }

        fn has_rule_for(&self, _destination: &Destination) -> bool {
            true
        }

        fn outbound_tags(&self) -> Vec<String> {
            self.tags.clone()
        }
    }

    /// Go-parity 契约对象安全 mock（GH #663 测试面）。
    struct MockGoRouter {
        tags: Vec<String>,
        group: Vec<String>,
        rules: std::sync::Mutex<Vec<Route>>,
    }

    #[async_trait]
    impl Router for MockGoRouter {
        async fn pick_route(
            &self,
            _destination: &Destination,
            _session: &Session,
        ) -> Result<Route, RoutingError> {
            let Some(tag) = self.tags.first().cloned() else {
                return Err(RoutingError::NoRoute("no tags".to_string()));
            };
            Ok(Route {
                outbound_group_tags: self.group.clone(),
                outbound_tag: tag,
                rule_tag: "rule-0".to_string(),
            })
        }

        fn add_rule(&self, config: &TypedMessage, should_append: bool) -> Result<(), RoutingError> {
            if config.type_url() != "xray.app.router.Config" {
                return Err(RoutingError::NoRoute(format!(
                    "AddRule: config type error: {}",
                    config.type_url()
                )));
            }
            let mut rules = self.rules.lock().unwrap();
            if !should_append {
                rules.clear();
            }
            let rule_tag = format!("rule-{}", rules.len());
            rules.push(Route {
                outbound_group_tags: vec![],
                outbound_tag: "out".to_string(),
                rule_tag,
            });
            Ok(())
        }

        fn remove_rule(&self, tag: &str) -> Result<(), RoutingError> {
            let mut rules = self.rules.lock().unwrap();
            let before = rules.len();
            rules.retain(|r| r.rule_tag != tag);
            if rules.len() == before {
                return Err(RoutingError::NoRoute(format!("rule {tag} not found")));
            }
            Ok(())
        }

        fn list_rule(&self) -> Vec<Route> {
            self.rules.lock().unwrap().clone()
        }
    }

    #[tokio::test]
    async fn test_mock_router_pick_route() {
        let router = MockSelector { tags: vec!["direct".to_string()] };
        let dest = Destination::new(
            Address::Domain("example.com".to_string()),
            Port::new(443),
            Network::TCP,
        );
        let session = Session::new();
        let result = router.pick_route(&dest, &session).await;
        assert_eq!(result.unwrap(), "direct");
    }

    #[tokio::test]
    async fn test_mock_router_no_route() {
        let router = MockSelector { tags: vec![] };
        let dest = Destination::new(
            Address::Domain("example.com".to_string()),
            Port::new(443),
            Network::TCP,
        );
        let session = Session::new();
        let result = router.pick_route(&dest, &session).await;
        assert!(result.is_err());
    }

    #[test]
    fn test_mock_router_has_rule() {
        let router = MockSelector { tags: vec!["proxy".to_string()] };
        let dest = Destination::new(
            Address::Domain("example.com".to_string()),
            Port::new(443),
            Network::TCP,
        );
        assert!(router.has_rule_for(&dest));
    }

    #[test]
    fn test_mock_router_outbound_tags() {
        let router = MockSelector { tags: vec!["direct".to_string(), "proxy".to_string()] };
        assert_eq!(router.outbound_tags(), vec!["direct", "proxy"]);
    }

    // ---- GH #663：Go-parity Router 契约 ----

    fn tcp_dest() -> Destination {
        Destination::new(Address::Domain("example.com".to_string()), Port::new(443), Network::TCP)
    }

    /// detour 组顺序 + 命中规则 tag 经 Route 原样携带（GH #663 验收项）。
    #[tokio::test]
    async fn test_go_router_route_carries_group_and_rule_tag() {
        let router = MockGoRouter {
            tags: vec!["proxy-us".to_string()],
            group: vec!["proxy-".to_string(), "backup-".to_string()],
            rules: std::sync::Mutex::new(vec![]),
        };
        let r = router.pick_route(&tcp_dest(), &Session::new()).await.unwrap();
        assert_eq!(r.outbound_tag, "proxy-us");
        assert_eq!(r.outbound_group_tags, vec!["proxy-", "backup-"], "组序 = 配置序");
        assert_eq!(r.rule_tag, "rule-0");
    }

    /// 无命中 = NoRoute（Go `common.ErrNoClue` 等价——default/no-clue 面）。
    #[tokio::test]
    async fn test_go_router_no_clue_route() {
        let router =
            MockGoRouter { tags: vec![], group: vec![], rules: std::sync::Mutex::new(vec![]) };
        let r = router.pick_route(&tcp_dest(), &Session::new()).await;
        assert!(matches!(r, Err(RoutingError::NoRoute(_))));
        // default Route（全空）合法存在：直连规则命中时即此形态。
        let default_route = Route::default();
        assert!(default_route.outbound_tag.is_empty() && default_route.rule_tag.is_empty());
    }

    /// add/remove/list 行为（GH #663 验收项）：append 追加、非 append 替换、
    /// remove 缺失即错、type_url 校验。
    #[test]
    fn test_go_router_dynamic_rule_management() {
        let router = MockGoRouter {
            tags: vec!["proxy".to_string()],
            group: vec![],
            rules: std::sync::Mutex::new(vec![Route {
                outbound_group_tags: vec![],
                outbound_tag: "old".to_string(),
                rule_tag: "old-rule".to_string(),
            }]),
        };
        let cfg = TypedMessage::new("xray.app.router.Config", vec![]);
        // append：保留旧规则。
        router.add_rule(&cfg, true).unwrap();
        let listed = router.list_rule();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].rule_tag, "old-rule");
        assert_eq!(listed[1].rule_tag, "rule-1");
        // remove 已存在规则。
        router.remove_rule("old-rule").unwrap();
        assert_eq!(router.list_rule().len(), 1);
        // remove 缺失规则 = Err。
        assert!(router.remove_rule("old-rule").is_err());
        // 非 append：整体替换（清空后重编号 ⇒ rule-0）。
        router.add_rule(&cfg, false).unwrap();
        let listed = router.list_rule();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].rule_tag, "rule-0");
        // 错误 type_url 拒绝（Go `AddRule: config type error`）。
        let bad = TypedMessage::new("xray.app.router.Wrong", vec![]);
        assert!(router.add_rule(&bad, true).is_err());
    }
}
