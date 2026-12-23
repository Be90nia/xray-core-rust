//! 权重管理（WeightManager）。
//!
//! 翻译自 `app/router/weight.go`。
//!
//! 为 `LeastLoadStrategy` 提供每个出站 tag 的权重调节：
//! - proto `StrategyWeight { regexp: bool, match: string, value: float }`
//! - `regexp==true`：`match` 作为正则模式，取 `find(tag)` 的第一个命中串
//! - `regexp==false`：`match` 作为字面子串（Go `strings.Index` 语义，非严格相等）
//! - 命中项 `value > 0` 用它；否则按命中串里的首个数字自动定权（如 tag `x8` → 8），
//!   命中串无数字则用默认权重
//! - 命中即缓存
//! - 未命中返回默认权重

use std::sync::OnceLock;

use parking_lot::Mutex;
use regex::Regex;
use xray_proto::xray::app::router::StrategyWeight;

/// 权重管理器：按 tag 查权重，支持字面/正则匹配。
///
/// 对应 Go `router.WeightManager`。线程安全（内部 `Mutex<HashMap>`）。
#[derive(Debug)]
pub struct WeightManager {
    /// 配置项。
    settings: Vec<WeightSetting>,
    /// 命中缓存（tag -> weight）。
    cache: Mutex<std::collections::HashMap<String, f64>>,
    /// 默认权重。
    default_weight: f64,
}

/// 单条权重配置（从 proto `StrategyWeight` 解析）。
#[derive(Debug)]
enum WeightSetting {
    /// 字面子串匹配（`regexp==false`）。
    Literal { pattern: String, value: f64 },
    /// 正则匹配（`regexp==true`）。
    Regex { regex: Regex, value: f64 },
}

impl WeightSetting {
    fn value(&self) -> f64 {
        match self {
            Self::Literal { value, .. } | Self::Regex { value, .. } => *value,
        }
    }

    /// 对应 Go `getMatch`：未命中回空串，命中回「参与自动定权的字符串」。
    ///
    /// 字面项回模式本身（`strings.Index >= 0` 时 Go 也回 `find`），正则项回命中子串
    /// （Go `FindString`）。空串即未命中——零宽正则匹配与空模式在 Go 里同样被当作未命中。
    fn get_match<'a>(&'a self, tag: &'a str) -> &'a str {
        match self {
            Self::Literal { pattern, .. } => {
                if tag.contains(pattern.as_str()) {
                    pattern
                } else {
                    ""
                }
            },
            Self::Regex { regex, .. } => regex.find(tag).map_or("", |m| m.as_str()),
        }
    }
}

impl WeightManager {
    /// 从 proto `StrategyWeight` 列表构造。
    ///
    /// `default_weight`：未匹配任何规则时的返回值。
    pub fn new(weights: &[StrategyWeight], default_weight: f64) -> Result<Self, regex::Error> {
        let mut settings = Vec::with_capacity(weights.len());
        for w in weights {
            let value = f64::from(w.value);
            if w.regexp {
                let regex = Regex::new(&w.r#match)?;
                settings.push(WeightSetting::Regex { regex, value });
            } else {
                settings.push(WeightSetting::Literal { pattern: w.r#match.clone(), value });
            }
        }
        Ok(Self { settings, cache: Mutex::new(std::collections::HashMap::new()), default_weight })
    }

    /// 取 tag 的权重。命中规则返回其权重（非正值按命中串自动定权），否则返回默认值。
    ///
    /// 对应 Go `(*WeightManager).Get`。
    pub fn get(&self, tag: &str) -> f64 {
        if let Some(v) = self.cache.lock().get(tag) {
            return *v;
        }
        let v = self.find_value(tag);
        self.cache.lock().insert(tag.to_string(), v);
        v
    }

    /// 对一组 tag 应用权重，返回 (tag, weight) 列表。
    ///
    /// 对应 Go `(*WeightManager).Apply`。
    pub fn apply<'a>(&self, tags: &'a [String]) -> Vec<(&'a str, f64)> {
        tags.iter().map(|t| (t.as_str(), self.get(t))).collect()
    }

    /// 对应 Go `findValue`：首个命中项决定权重，顺序即优先级。
    fn find_value(&self, tag: &str) -> f64 {
        for setting in &self.settings {
            let matched = setting.get_match(tag);
            if matched.is_empty() {
                continue;
            }
            let value = setting.value();
            if value > 0.0 {
                return value;
            }
            // Go：非正 value 视为“未指定”，改从命中串取数字自动定权；
            // 无数字或溢出（Go ParseFloat 报错）回默认权重
            return number_finder(matched).filter(|w| w.is_finite()).unwrap_or(self.default_weight);
        }
        self.default_weight
    }
}

/// 从字符串中提取第一个数字（对应 Go `numberFinder`，供自动定权使用）。
pub fn number_finder(s: &str) -> Option<f64> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"(\d+(\.\d+)?)").expect("number regex compiles"));
    re.captures(s).and_then(|c| c.get(1)).and_then(|m| m.as_str().parse::<f64>().ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sw(regexp: bool, r#match: &str, value: f32) -> StrategyWeight {
        StrategyWeight { regexp, r#match: r#match.into(), value }
    }

    #[test]
    fn test_default_weight_when_no_settings() {
        let wm = WeightManager::new(&[], 1.0).unwrap();
        assert_eq!(wm.get("anytag"), 1.0);
    }

    #[test]
    fn test_literal_match_returns_value() {
        let wm = WeightManager::new(&[sw(false, "us-east", 100.0)], 1.0).unwrap();
        assert_eq!(wm.get("us-east"), 100.0);
        // Go `strings.Index`：子串命中即算匹配
        assert_eq!(wm.get("prefix-us-east-suffix"), 100.0);
        assert_eq!(wm.get("us-west"), 1.0);
    }

    #[test]
    fn test_regex_match() {
        let wm = WeightManager::new(&[sw(true, "us\\d+", 50.0)], 1.0).unwrap();
        assert_eq!(wm.get("us1"), 50.0);
        assert_eq!(wm.get("us99"), 50.0);
        // substring：is_match 任意位置
        assert_eq!(wm.get("prefix-us1-suffix"), 50.0);
        assert_eq!(wm.get("hk1"), 1.0);
    }

    #[test]
    fn test_caches_results() {
        let wm = WeightManager::new(&[sw(false, "tag1", 100.0)], 1.0).unwrap();
        let _ = wm.get("tag1");
        let cache = wm.cache.lock();
        assert!(cache.contains_key("tag1"));
    }

    #[test]
    fn test_apply_to_list() {
        let wm = WeightManager::new(&[sw(false, "us1", 100.0)], 1.0).unwrap();
        let tags = vec!["us1".to_string(), "hk1".to_string()];
        let applied = wm.apply(&tags);
        assert_eq!(applied.len(), 2);
        assert_eq!(applied[0], ("us1", 100.0));
        assert_eq!(applied[1], ("hk1", 1.0));
    }

    #[test]
    fn test_non_positive_value_falls_back_to_auto_weight() {
        // Go findValue：w.Value <= 0 视为未指定，改取命中串里的首个数字
        let wm = WeightManager::new(&[sw(false, "x8", 0.0)], 1.0).unwrap();
        assert_eq!(wm.get("node name, x8"), 8.0);
        // 命中串无数字 → 默认权重
        let wm = WeightManager::new(&[sw(false, "hk", -5.0)], 1.0).unwrap();
        assert_eq!(wm.get("hk-1"), 1.0);
        // 数字溢出 f64 → Go ParseFloat 报错，同样回默认权重
        let wm = WeightManager::new(&[sw(false, "x", 0.0)], 1.0).unwrap();
        assert_eq!(wm.get(&format!("x{}", "9".repeat(400))), 1.0);
    }

    #[test]
    fn test_auto_weight_scans_matched_substring_not_tag() {
        // Go numberFinder 作用于 getMatch 的返回值（正则命中串），不是整条 tag
        let wm = WeightManager::new(&[sw(true, r"x\d+", 0.0)], 1.0).unwrap();
        assert_eq!(wm.get("node-x12-v3"), 12.0);
        assert_eq!(wm.get("node-x-v9"), 1.0);
    }

    #[test]
    fn test_literal_first_match_wins_in_settings_order() {
        let wm =
            WeightManager::new(&[sw(false, "proxy-a", 2.0), sw(false, "proxy", 3.0)], 1.0).unwrap();
        assert_eq!(wm.get("prefix-proxy-a-suffix"), 2.0);
        // 选项顺序即优先级：更宽的模式在前就先命中
        let wm =
            WeightManager::new(&[sw(false, "proxy", 3.0), sw(false, "proxy-a", 2.0)], 1.0).unwrap();
        assert_eq!(wm.get("prefix-proxy-a-suffix"), 3.0);
    }

    /// 同 delay 下 leastload 排序差异：Go `costs.Apply` = `value * sqrt(weight)`，cost 小者优先。
    ///
    /// 对 tag `us1-proxy-a` 与 `hk2`（delay 都是 100）：修复前字面严格相等不命中 → 权重 1.0，
    /// 两个 cost 都是 100（打平，名次由 tag 字典序定）；修复后子串命中，权重按配置升降 →
    /// `value=0.5` 时 cost 70.7 胜出，`value=4` 时 cost 200 劣后。
    #[test]
    fn test_substring_weight_changes_leastload_ranking() {
        let delay = 100.0_f64;
        let favour = WeightManager::new(&[sw(false, "proxy-a", 0.5)], 1.0).unwrap();
        let demote = WeightManager::new(&[sw(false, "proxy-a", 4.0)], 1.0).unwrap();
        let cost = |wm: &WeightManager, tag: &str| delay * wm.get(tag).sqrt();
        assert!(cost(&favour, "us1-proxy-a") < cost(&favour, "hk2"));
        assert!(cost(&demote, "us1-proxy-a") > cost(&demote, "hk2"));
    }

    /// Go `app/router/weight_test.go` 表驱动用例（tags/expected 逐字对齐）。
    #[test]
    fn test_go_weight_test_table() {
        let wm = WeightManager::new(
            &[
                sw(false, "x5", 100.0),
                sw(false, "x8", 0.0),
                sw(true, r"\bx0+(\.\d+)?\b", 1.0),
                sw(true, r"\bx\d+(\.\d+)?\b", 0.0),
            ],
            1.0,
        )
        .unwrap();
        let cases = [
            ("node name, x5, and more", 100.0),
            ("node name, x8", 8.0),
            ("node name, x15", 15.0),
            ("node name, x0100, and more", 100.0),
            ("node name, x10.1", 10.1),
            ("node name, x00.1, and more", 1.0),
        ];
        let actual: Vec<f64> = cases.iter().map(|(tag, _)| wm.get(tag)).collect();
        let expected: Vec<f64> = cases.iter().map(|(_, w)| *w).collect();
        assert_eq!(actual, expected);
    }

    #[test]
    fn test_number_finder_basic() {
        assert_eq!(number_finder("abc123def"), Some(123.0));
        assert_eq!(number_finder("abc"), None);
        assert_eq!(number_finder("3.17"), Some(3.17));
    }
}
