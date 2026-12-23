//! bd zp1cd / GH #674 公开 API 探针：域名规则前导 `!` 按 Go 语法字面保留，
//! IP 规则 `!` 反转仍生效（Go `common/geodata/rule_parser.go:135-158`）。

#![allow(clippy::unwrap_used, reason = "集成测试夹具不在 #[test] 函数体内")]

use std::path::Path;

use xray_geodata::{
    geosite::DomainType as PbDomainType,
    matcher::domain::{
        DomainMatcher, DomainRule as MatcherRule, MphDomainMatcher, from_proto_type,
    },
    pb::domain_rule::Value as DRV,
    rule_parser::{parse_domain_rule, parse_ip_rules},
};

fn matcher_for(raw: &str, default: PbDomainType) -> MphDomainMatcher {
    let parsed = parse_domain_rule(raw, default, Path::new("/nonexistent")).unwrap();
    let Some(DRV::Custom(d)) = parsed.value else {
        panic!("{raw}: expected Custom DomainRule");
    };
    let ty = from_proto_type(d.r#type).unwrap();
    MphDomainMatcher::build(&[MatcherRule::new(ty, d.value, 0)]).unwrap()
}

#[test]
fn leading_bang_domain_rules_are_literal_not_negation() {
    let m = matcher_for("!foo.com", PbDomainType::Full);
    assert!(m.match_any("!foo.com"), "字面域名 !foo.com 必须命中");
    assert!(!m.match_any("foo.com"), "旧实现把 !foo.com 剥成正向 foo.com");

    let m = matcher_for("domain:!foo.com", PbDomainType::Substr);
    assert!(m.match_any("!foo.com"));
    assert!(!m.match_any("foo.com"));

    let m = matcher_for("!domain:example.com", PbDomainType::Substr);
    assert!(m.match_any("!domain:example.com"));
    assert!(!m.match_any("example.com"), "!domain: 不得被改写成正向 domain: 规则");

    let m = matcher_for("!!full:example.com", PbDomainType::Full);
    assert!(m.match_any("!!full:example.com"));
    assert!(!m.match_any("example.com"));

    // 域名匹配输入按路由域名的既约小写形态；规则值原样保留 `!geosite:CN`。
    let m = matcher_for("!geosite:CN", PbDomainType::Substr);
    assert!(m.match_any("!geosite:cn"));
    assert!(!m.match_any("cn"));
}

#[test]
fn positive_domain_prefix_and_ip_reverse_still_work() {
    let m = matcher_for("domain:example.com", PbDomainType::Substr);
    assert!(m.match_any("www.example.com"));

    let rules = parse_ip_rules(&["!10.0.0.0/8".to_string()], Path::new("/nonexistent")).unwrap();
    match rules[0].value.as_ref().unwrap() {
        xray_geodata::pb::ip_rule::Value::Custom(c) => {
            assert!(c.reverse_match);
            assert_eq!(c.cidr.as_ref().unwrap().prefix, 8);
        },
        other => panic!("expected Custom, got {other:?}"),
    }
}
