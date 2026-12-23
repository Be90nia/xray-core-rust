//! `/debug/vars`（Go expvar 等价）与 `/debug/pprof`（诚实快照等价）端点实现。
//!
//! 对应 Go DefaultServeMux 上 `expvar` 与 `net/http/pprof` 自动注册的 debug 端点：
//! - [`expvars_json`]: JSON 计数器，完整对应 Go `MetricsHandler.handleDebugVars`
//!   （app/metrics/metrics.go:128-146）：Go expvar 默认 var 骨架（`cmdline`/`memstats`） 加 `stats`
//!   与 `observatory` 两个 key，顶层 key 按字母序（Go map marshal 语义）。 Rust 无
//!   `runtime.MemStats`，仅输出 OS 可得的近似等价字段（Linux `/proc`）， 无等价物的字段一律不给。
//! - [`ServiceUptime`]: uptime 锚点句柄——锚定 metrics 服务构造（GH #382）， 非首次抓取（旧 LazyLock
//!   态在首抓才锚定，服务活数小时后首抓报 uptime≈0）。
//! - [`pprof_goroutine_snapshot`]: 当前进程可得的运行时快照。Rust 无 goroutine， 非 Go pprof
//!   格式，body 首行显式注明。
//! - [`pprof_index`]: index 页，列出可用端点。

use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant, UNIX_EPOCH},
};

use skeleton::clock::Clock;

use crate::metrics::{ObservationSnapshot, StatsSnapshot, TrafficCount};

/// 服务运行时长句柄：单调启动锚点 + 时钟取时口（GH #382）。
///
/// 锚点在 **metrics 服务（`MetricsFeature`/`TokioHttpServer`）构造时** 经
/// [`ServiceUptime::new`] 捕获，与首次抓取时刻无关——旧 `LazyLock<Instant>`
/// 态在首个 `/debug/vars` 请求才锚定，服务活数小时后首抓报 uptime≈0 且
/// start_time_unix≈抓取时刻（GH #382 bug，RED 探针 2026-12-17 实证）。
///
/// 时钟 = udf skeleton::clock 契约（713x6/L3-5 时钟唯一源；`Arc<dyn Clock>`
/// 注入，同 xray-app-proxyman/dns P1-12 款）。两面分离不混用：
/// - 单调面 [`ServiceUptime::uptime`]：`clock.now_instant() − started_at`；
/// - 墙钟面：展示层经 `clock.now_system()` 单独取时，`start_unix = now_system − uptime`
///   是纯展示换算，不参与单调测量。
///
/// 语义 scope：锚点 = **metrics 服务构造**，不是进程启动（std 无进程启动时间
/// API）——`/debug/vars` 字段名带 `metrics_service_` 前缀点名 scope：
/// 重启 MetricsFeature（重新构造）即复位锚点；仅重启 metrics HTTP server
/// （同一 `TokioHttpServer` 实例再 listen）不复位（锚点随实例存活）。
#[derive(Clone)]
pub struct ServiceUptime {
    clock: Arc<dyn Clock>,
    started_at: Instant,
}

impl ServiceUptime {
    /// 以给定时钟的当前单调时刻为服务启动锚点（构造时捕获，非首抓）。
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self { started_at: clock.now_instant(), clock }
    }

    /// 服务启动单调锚点（构造时刻捕获）。
    pub fn started_at(&self) -> Instant {
        self.started_at
    }

    /// 服务运行时长（单调面）：自锚点起算，与首次抓取时刻无关。
    pub fn uptime(&self) -> Duration {
        self.clock.now_instant().duration_since(self.started_at)
    }
}

/// OS 线程数与常驻内存字节数，仅 Linux（`/proc/self/status`）可读；
/// 其他平台返回 `(None, None)`——对应字段省略，诚实优于编造。
#[cfg(target_os = "linux")]
fn os_threads_and_rss() -> (Option<u64>, Option<u64>) {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return (None, None);
    };
    let mut threads = None;
    let mut rss = None;
    for line in status.lines() {
        if let Some(v) = line.strip_prefix("Threads:") {
            threads = v.trim().parse().ok();
        } else if let Some(v) = line.strip_prefix("VmRSS:") {
            // 形如 "  1234 kB"
            rss = v
                .trim()
                .strip_suffix("kB")
                .and_then(|n| n.trim().parse::<u64>().ok())
                .map(|kib| kib * 1024);
        }
    }
    (threads, rss)
}

#[cfg(not(target_os = "linux"))]
fn os_threads_and_rss() -> (Option<u64>, Option<u64>) {
    (None, None)
}

/// JSON 字符串转义：`"`、`\` 与 <0x20 控制字符。
fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn json_string_array<I: IntoIterator<Item = String>>(items: I) -> String {
    let parts: Vec<String> =
        items.into_iter().map(|a| format!("\"{}\"", json_escape(&a))).collect();
    format!("[{}]", parts.join(","))
}

/// `/debug/vars` 响应体：Go `MetricsHandler.handleDebugVars` 完整形态
/// （app/metrics/metrics.go:128-146）。
///
/// 顶层 key 按 Go expvar handler 的字母序输出（Go `json.Marshal(map)` 语义）：
/// `cmdline`/`memstats` 是 Go expvar 默认注册的 var 名，`observatory`/`stats`
/// 是 handleDebugVars 追加的两个 key（metrics.go:143-144），
/// `metrics_service_start_time_unix`/`metrics_service_uptime_seconds` 是 Rust 侧补充——
/// 字段名点名 scope：锚点 = metrics 服务构造（GH #382，见 [`ServiceUptime`]）。
/// `memstats.Sys` 为进程 RSS 近似（非 Go 堆语义），`memstats.Goroutines`
/// 为 OS 线程数近似（tokio 任务数 stable API 不可得）；两者仅 Linux 可得。
pub fn expvars_json(
    stats: &StatsSnapshot,
    obs: Option<&ObservationSnapshot>,
    uptime: &ServiceUptime,
) -> String {
    let (threads, rss) = os_threads_and_rss();
    let mut memstats = String::new();
    if let Some(rss) = rss {
        memstats.push_str(&format!("\"Sys\":{rss},"));
    }
    if let Some(threads) = threads {
        memstats.push_str(&format!("\"Goroutines\":{threads},"));
    }
    // 单调面：uptime 只由 clock.now_instant() − 构造锚点得出（GH #382）。
    let uptime_secs = uptime.uptime().as_secs();
    // 墙钟展示面（与单调测量分离，713x6 两面不混用）：start = now_system − uptime。
    let start_unix = uptime
        .clock
        .now_system()
        .duration_since(UNIX_EPOCH)
        .map(|n| n.as_secs())
        .unwrap_or(0)
        .saturating_sub(uptime_secs);
    format!(
        "{{\"cmdline\":{},\"memstats\":{{{}}},\"metrics_service_start_time_unix\":{start_unix},\"metrics_service_uptime_seconds\":{uptime_secs},\"observatory\":{},\"stats\":{}}}",
        // GH #384：argv 是任意字节序列（Unix 除 NUL）——`env::args()` 对非
        // UTF-8 参数会 panic（每次抓取必炸）。`args_os` + `to_string_lossy`
        // 把非法序列替换成 U+FFFD，对齐 Go `encoding/json` 的 marshal 行为
        // （Go os.Args 保原字节、JSON 化时替换非合法 UTF-8）。Windows 侧
        // OsString 本就来自宽字符 API，lossy 转换 = 标准窄化语义。
        json_args_lossy(std::env::args_os()),
        memstats.trim_end_matches(','),
        observatory_json(obs),
        stats_json(stats),
    )
}

/// GH #384：argv → JSON 字符串数组；非 UTF-8 序列替换为 U+FFFD（Go
/// `encoding/json` 同语义），合法参数逐字节保留，绝不 panic。
fn json_args_lossy<I: IntoIterator<Item = std::ffi::OsString>>(args: I) -> String {
    json_string_array(args.into_iter().map(|arg| arg.to_string_lossy().into_owned()))
}

/// `stats` key：Go `MetricsHandler.stats()` 形态
/// （app/metrics/metrics.go:159-183）。
///
/// `inbound`/`outbound`/`user` 三个 key **始终存在**（无数据时为空对象，
/// metrics.go:160-164）；每项 `{tag: {downlink: n, uplink: m}}`，direction
/// 取计数器名第 4 段（metrics.go:169），tag 取第 2 段。快照内不存在的
/// direction（解析面已过滤，见 [`crate::metrics::parse_counter_name`]）不输出。
/// GH #387：自定义命名空间追加在三类之后（键按字母序，值同为数值）。
pub fn stats_json(stats: &StatsSnapshot) -> String {
    let mut custom: Vec<(String, String)> = Vec::with_capacity(stats.other.len());
    for (type_name, tags) in &stats.other {
        let mut parts: Vec<String> = Vec::with_capacity(tags.len());
        for (tag, directions) in tags {
            let mut dirs: Vec<(&String, &i64)> = directions.iter().collect();
            dirs.sort_by(|a, b| a.0.cmp(b.0));
            let body: Vec<String> =
                dirs.iter().map(|(d, v)| format!("\"{}\":{}", json_escape(d), v)).collect();
            parts.push(format!("\"{}\":{{{}}}", json_escape(tag), body.join(",")));
        }
        parts.sort();
        custom.push((json_escape(type_name), format!("{{{}}}", parts.join(","))));
    }
    custom.sort_by(|a, b| a.0.cmp(&b.0));
    let custom_json: Vec<String> = custom.iter().map(|(k, v)| format!("\"{k}\":{v}")).collect();
    format!(
        "{{\"inbound\":{},\"outbound\":{},\"user\":{}{}}}",
        traffic_map_json(&stats.inbound),
        traffic_map_json(&stats.outbound),
        traffic_map_json(&stats.user),
        custom_json.iter().map(|s| format!(",{s}")).collect::<Vec<_>>().join(""),
    )
}

/// 单类计数 map → `{"tag":{"downlink":n,"uplink":m},...}`，tag 按字母序
/// （Go map marshal 语义）。
fn traffic_map_json(counts: &HashMap<String, TrafficCount>) -> String {
    let mut tags: Vec<(&String, &TrafficCount)> = counts.iter().collect();
    tags.sort_by(|a, b| a.0.cmp(b.0));
    let parts: Vec<String> = tags
        .iter()
        .map(|(tag, c)| {
            format!(
                "\"{}\":{{\"downlink\":{},\"uplink\":{}}}",
                json_escape(tag),
                c.downlink,
                c.uplink
            )
        })
        .collect();
    format!("{{{}}}", parts.join(","))
}

/// `observatory` key：Go `MetricsHandler.observatoryStatus()` 的 marshalJSON 形态
/// （app/metrics/metrics.go:148-153/206-219）。
///
/// 无 observatory 时输出 `null`（Go feature == nil → marshalJSON(nil)，metrics.go:207-209）；
/// 有数据时 `{outbound_tag: <typed status>}`：`alive` 为 JSON boolean，
/// `delay`/时间戳为 JSON number，`health_ping` 存在时为嵌套数值对象。
pub fn observatory_json(obs: Option<&ObservationSnapshot>) -> String {
    let Some(obs) = obs else {
        return "null".to_string();
    };
    let mut tags: Vec<&crate::metrics::ObservationEntry> = obs.entries.iter().collect();
    tags.sort_by(|a, b| a.outbound_tag.cmp(&b.outbound_tag));
    let parts: Vec<String> = tags
        .iter()
        .map(|e| {
            let mut fields = vec![
                format!("\"alive\":{}", e.alive),
                format!("\"delay\":{}", e.delay),
                format!("\"last_error_reason\":\"{}\"", json_escape(&e.last_error_reason)),
                format!("\"last_seen_time\":{}", e.last_seen_time),
                format!("\"last_try_time\":{}", e.last_try_time),
            ];
            if let Some(hp) = &e.health_ping {
                fields.push(format!(
                    "\"health_ping\":{{\"all\":{},\"fail\":{},\"deviation\":{},\"average\":{},\"max\":{},\"min\":{}}}",
                    hp.all, hp.fail, hp.deviation, hp.average, hp.max, hp.min
                ));
            }
            format!("\"{}\":{{{}}}", json_escape(&e.outbound_tag), fields.join(","))
        })
        .collect();
    format!("{{{}}}", parts.join(","))
}

/// `/debug/pprof/` 响应体：index 页，列出可用端点（Go pprof index 等价）。
pub fn pprof_index() -> String {
    concat!(
        "<html><head><title>/debug/pprof/ (rust-native)</title></head><body>\n",
        "<pre>/debug/pprof/ — rust-native snapshot, not Go pprof format\n\n",
        "<a href=\"/debug/pprof/goroutine?debug=1\">goroutine</a>\n",
        "allocs, block, heap, mutex, profile, threadcreate, trace: unavailable on Rust\n",
        "</pre></body></html>\n"
    )
    .to_string()
}

/// `/debug/pprof/goroutine?debug=1` 响应体。
///
/// 诚实的 rust-native 快照：当前可得的运行时量（uptime/OS 线程/RSS/CPU 并行度）
/// 加当前 worker 线程栈。tokio 任务列表在 stable tokio 上不可得（runtime metrics
/// 需要 tokio_unstable），不伪造；非 Go pprof 格式，首行注明。
/// uptime 锚点 = metrics 服务构造（GH #382，见 [`ServiceUptime`]）。
pub fn pprof_goroutine_snapshot(uptime: &ServiceUptime) -> String {
    let (threads, rss) = os_threads_and_rss();
    let mut out = String::from("rust-native snapshot, not Go pprof format\n");
    out.push_str(&format!("metrics_service_uptime_seconds: {}\n", uptime.uptime().as_secs()));
    if let Some(t) = threads {
        out.push_str(&format!("os_threads: {t}\n"));
    }
    if let Some(r) = rss {
        out.push_str(&format!("rss_bytes: {r}\n"));
    }
    let cpus = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
    out.push_str(&format!("cpu_parallelism: {cpus}\n"));
    out.push_str(
        "tokio task list: unavailable on stable tokio (runtime metrics require tokio_unstable)\n",
    );
    out.push_str("goroutine count equivalent: /debug/vars memstats.Goroutines (OS threads)\n");
    out.push_str("current worker backtrace (this request only):\n");
    out.push_str(&format!("{:?}", std::backtrace::Backtrace::force_capture()));
    out
}

#[cfg(test)]
mod tests {
    use skeleton::clock::{MockClock, SystemClock};

    use super::*;
    use crate::metrics::{ObservationEntry, aggregate_counters};

    /// 真实钟锚点句柄（key 形态类测试；确定性值断言用 [`mock_uptime`]）。
    fn system_uptime() -> ServiceUptime {
        ServiceUptime::new(Arc::new(SystemClock))
    }
    /// GH #384：非 UTF-8 argv 不 panic、非法序列变 U+FFFD、合法参数原样。
    #[test]
    fn cmdline_non_utf8_args_become_replacement_chars() {
        let valid: std::ffi::OsString = "--config".into();
        // 非 UTF-8 注入只在 Unix 有构造器（Windows OsString 来自宽字符 API，
        // 无法注入非法 UTF-16）——分支必须用 #[cfg] 属性而非 cfg!() 布尔
        // （bd fy8i0：cfg!() 的另一支在所有平台照样参与编译）。
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt as _;
            let json =
                json_args_lossy(vec![valid, std::ffi::OsString::from_vec(vec![0xff, 0xfe, b'a'])]);
            assert!(json.contains("\"--config\""), "合法参数必须原样：{json}");
            assert!(json.contains('\u{FFFD}'), "非 UTF-8 序列必须替换为 U+FFFD：{json}");
            let parsed: serde_json::Value = serde_json::from_str(&json).expect("合法 JSON");
            assert!(parsed.is_array());
        }
        #[cfg(not(unix))]
        {
            let json = json_args_lossy(vec![valid, std::ffi::OsString::from("café")]);
            assert!(json.contains("\"--config\""), "合法参数必须原样：{json}");
            let parsed: serde_json::Value = serde_json::from_str(&json).expect("合法 JSON");
            assert!(parsed.is_array());
        }
    }

    /// GH #382 测试锚点：mock 时钟 + 构造时刻捕获（零 sleep 推进用 `advance`）。
    fn mock_uptime() -> (std::sync::Arc<MockClock>, ServiceUptime) {
        let clock = Arc::new(MockClock::new());
        let up = ServiceUptime::new(clock.clone());
        (clock, up)
    }

    /// 验收①：注册计数器后导出 JSON，key 名与 Go handleDebugVars 一致。
    ///
    /// Go 证据（app/metrics/metrics.go）：
    /// - :128-146 handleDebugVars = expvar 默认 var（cmdline/memstats）+ "stats" + "observatory"
    /// - :143-144 `vars["stats"]` / `vars["observatory"]` 追加
    /// - :160-164 stats() 始终含 inbound/outbound/user 三 key（空数据也是空对象）
    /// - :169-181 type=parts[0] tag=parts[1] direction=parts[3]，值 = counter.Value()
    #[test]
    fn expvars_key_shape_matches_go_handle_debug_vars() {
        let snapshot = aggregate_counters([
            ("inbound>>>tag_a>>>traffic>>>uplink", 11),
            ("inbound>>>tag_a>>>traffic>>>downlink", 22),
            ("outbound>>>tag_b>>>traffic>>>uplink", 33),
            ("outbound>>>tag_b>>>traffic>>>downlink", 44),
            ("user>>>u@x.com>>>traffic>>>uplink", 55),
        ]);
        let parsed: serde_json::Value =
            serde_json::from_str(&expvars_json(&snapshot, None, &system_uptime()))
                .expect("valid json");

        let top_keys: Vec<&str> =
            parsed.as_object().expect("top-level object").keys().map(String::as_str).collect();
        // Go json.Marshal(map) 按字母序输出 key；uptime 两字段为 Rust 侧补充，
        // GH #382 起改名带 metrics_service_ 前缀点名服务构造 scope
        assert_eq!(
            top_keys,
            [
                "cmdline",
                "memstats",
                "metrics_service_start_time_unix",
                "metrics_service_uptime_seconds",
                "observatory",
                "stats"
            ]
        );

        // observatory：无 feature → null（metrics.go:207-209 nil → marshalJSON(nil)）
        assert!(parsed["observatory"].is_null(), "observatory must be null: {parsed}");

        // stats 恰好三类 key（metrics.go:160-164）
        let stats = &parsed["stats"];
        let stat_keys: Vec<&str> =
            stats.as_object().expect("stats object").keys().map(String::as_str).collect();
        assert_eq!(stat_keys, ["inbound", "outbound", "user"]);

        // 计数值落位：type/tag/direction 三层嵌套（metrics.go:169-181）
        assert_eq!(stats["inbound"]["tag_a"]["uplink"], 11);
        assert_eq!(stats["inbound"]["tag_a"]["downlink"], 22);
        assert_eq!(stats["outbound"]["tag_b"]["uplink"], 33);
        assert_eq!(stats["outbound"]["tag_b"]["downlink"], 44);
        assert_eq!(stats["user"]["u@x.com"]["uplink"], 55);
        assert_eq!(stats["user"]["u@x.com"]["downlink"], 0);
    }

    /// 空 stats 仍输出 inbound/outbound/user 三空对象（Go metrics.go:160-164
    /// 预置三空 map，marshal 后为 `{}`）。
    #[test]
    fn empty_stats_still_emits_three_sections() {
        let parsed: serde_json::Value =
            serde_json::from_str(&expvars_json(&StatsSnapshot::default(), None, &system_uptime()))
                .expect("valid json");
        assert_eq!(parsed["stats"]["inbound"], serde_json::json!({}));
        assert_eq!(parsed["stats"]["outbound"], serde_json::json!({}));
        assert_eq!(parsed["stats"]["user"], serde_json::json!({}));
    }

    /// GH #382 回归（fake clock 零 sleep）：锚点在服务构造捕获——构造后推进
    /// 1h 才首抓，uptime 必须报 3600（旧 LazyLock 态首抓才锚定 ⇒ ≈0）；再推进
    /// 继续单调累加，且墙钟起点恒定（延迟抓取不移动锚点）。
    #[test]
    fn uptime_anchors_at_service_construction_not_first_scrape() {
        let (clock, up) = mock_uptime();
        clock.advance(Duration::from_secs(3600));

        // 首抓（延迟 1h）：uptime = 1h，start_unix = mock 挂钟面（UNIX_EPOCH+3600）− 3600 = 0
        let first: serde_json::Value =
            serde_json::from_str(&expvars_json(&StatsSnapshot::default(), None, &up))
                .expect("valid json");
        assert_eq!(
            first["metrics_service_uptime_seconds"], 3600,
            "延迟首抓必须报构造起算的 1h（旧 LazyLock 态报 ≈0）"
        );
        assert_eq!(first["metrics_service_start_time_unix"], 0, "墙钟起点 = 构造时刻");

        // 再推进 60s 后抓取：uptime 继续累加；start_unix 恒定（锚点未被首抓移动）
        clock.advance(Duration::from_secs(60));
        let second: serde_json::Value =
            serde_json::from_str(&expvars_json(&StatsSnapshot::default(), None, &up))
                .expect("valid json");
        assert_eq!(second["metrics_service_uptime_seconds"], 3660);
        assert_eq!(
            second["metrics_service_start_time_unix"], 0,
            "延迟抓取不得移动墙钟起点（mock 两面同步推进 ⇒ 起点恒定）"
        );
    }

    /// 短名计数器（<4 段）跳过——Go `len(nameSplit) < 4` 跳过（metrics.go:166-168）。
    #[test]
    fn short_counter_names_are_skipped() {
        let snapshot = aggregate_counters([
            ("user>>>u@x.com>>>ip", 7),
            ("badname", 8),
            ("inbound>>>ok_tag>>>traffic>>>uplink", 9),
        ]);
        let parsed: serde_json::Value =
            serde_json::from_str(&stats_json(&snapshot)).expect("valid json");
        assert!(parsed["user"].as_object().expect("user object").is_empty());
        assert_eq!(parsed["inbound"]["ok_tag"]["uplink"], 9);
    }

    /// observatory 有数据时按 outbound_tag 索引（Go metrics.go:211-217
    /// `resp[x.OutboundTag] = x`）。
    #[test]
    fn observatory_present_keyed_by_outbound_tag() {
        let obs = ObservationSnapshot {
            entries: vec![ObservationEntry {
                outbound_tag: "proxy_a".to_string(),
                alive: true,
                delay: 42,
                last_error_reason: String::new(),
                last_seen_time: 100,
                last_try_time: 101,
                health_ping: Some(crate::metrics::ObservationHealthPing {
                    all: 3,
                    fail: 1,
                    deviation: 5,
                    average: 10,
                    max: 20,
                    min: 2,
                }),
            }],
        };
        let parsed: serde_json::Value = serde_json::from_str(&expvars_json(
            &StatsSnapshot::default(),
            Some(&obs),
            &system_uptime(),
        ))
        .expect("valid json");
        let status = &parsed["observatory"]["proxy_a"];
        assert_eq!(status["alive"], true);
        assert_eq!(status["delay"], 42);
        assert_eq!(status["last_seen_time"], 100);
        assert_eq!(status["last_try_time"], 101);
        assert_eq!(status["health_ping"]["all"], 3);
        assert_eq!(status["health_ping"]["fail"], 1);
        assert_eq!(status["health_ping"]["average"], 10);
    }
}
