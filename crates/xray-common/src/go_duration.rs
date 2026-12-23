//! Go `time.ParseDuration` 的字节级等价移植（整数算术，无 f64）。
//!
//! 基准：XTLS/Xray-core v26.11.9 所在 Go 工具链的 `time.ParseDuration`
//! （go/src/time/format.go）。GH #512：此前各调用点自带的方言解析器
//! （f64 累加 / trim 空白 / 宽松符号）与 Go 分歧——`" 1s"` Go 拒绝、
//! Rust 接受；`"0.3s"` Rust 得 299999999ns；溢出无检查。全仓 duration
//! 字符串解析统一收敛到本模块一个实现（observatory Plain/Burst、tuic
//! heartbeat、router strategy 均经此）。

/// 解析 Go duration 字符串为纳秒；非法输入返回 `None`。
///
/// 语法：`[-+]?([0-9]*(\.[0-9]*)?unit)+`，unit ∈ `ns|us|µs|μs|ms|s|m|h`
/// （µ = U+00B5、μ = U+03BC，Go unitMap 两种微符号都收）。特例：
/// 符号剥离后恰为 `"0"` 合法返回 0（`"-0"`/`"+0"` 同）；其余无单位
/// 数字（`"1"`）非法；任何空白非法；小数段向零截断（Go
/// `int64(float64(f) * unit / scale)` 同值）；任一环节溢出 i64::MAX
/// 纳秒返回 `None`（Go 返回 error）。
#[must_use]
pub fn parse_duration_ns(orig: &str) -> Option<i64> {
    let mut s = orig.as_bytes();
    let mut neg = false;
    if let Some((&c, rest)) = s.split_first() {
        if c == b'-' || c == b'+' {
            neg = c == b'-';
            s = rest;
        }
    }
    // Go：符号剥离后恰为 "0" 直接合法返回（format.go `if s == "0"`）。
    if s == b"0" {
        return Some(0);
    }
    if s.is_empty() {
        return None;
    }
    let mut total: i64 = 0;
    while !s.is_empty() {
        // 整数段 [0-9]*（Go leadingInt：超 i64::MAX 即错）。
        let mut v: u64 = 0;
        let mut int_digits = 0usize;
        let mut i = 0;
        while i < s.len() && s[i].is_ascii_digit() {
            v = v.checked_mul(10)?.checked_add(u64::from(s[i] - b'0'))?;
            if v > i64::MAX as u64 {
                return None;
            }
            int_digits += 1;
            i += 1;
        }
        s = &s[i..];
        let pre = int_digits > 0;

        // 小数段 (\.[0-9]*)?（Go leadingFraction：超界后停更 f/scale，
        // 但继续消费剩余数字位）。
        let mut frac: u64 = 0;
        let mut scale: u128 = 1;
        let mut post = false;
        if s.first() == Some(&b'.') {
            s = &s[1..];
            let mut j = 0;
            let mut overflow = false;
            while j < s.len() && s[j].is_ascii_digit() {
                if !overflow {
                    match frac.checked_mul(10).and_then(|x| x.checked_add(u64::from(s[j] - b'0'))) {
                        Some(y) if y <= i64::MAX as u64 => {
                            frac = y;
                            // 受停更逻辑约束 scale ≤ 1e19，u128 不可能触顶。
                            scale *= 10;
                        },
                        _ => overflow = true,
                    }
                }
                post = true;
                j += 1;
            }
            s = &s[j..];
        }
        if !pre && !post {
            return None; // ".s" / "-.s"：无任何数字
        }

        // 单位段：直到下一数字/'.' 的字节串（Go 同款扫描）。
        let mut k = 0;
        while k < s.len() && s[k] != b'.' && !s[k].is_ascii_digit() {
            k += 1;
        }
        if k == 0 {
            return None; // 缺单位（"1"）
        }
        let unit = std::str::from_utf8(&s[..k]).ok()?;
        s = &s[k..];
        let unit_ns: u64 = match unit {
            "ns" => 1,
            "us" | "µs" | "μs" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60_000_000_000,
            "h" => 3_600_000_000_000,
            _ => return None,
        };
        // Go：v > MaxInt64/unit → 溢出错（乘法安全）。
        if v > i64::MAX as u64 / unit_ns {
            return None;
        }
        let mut piece = (v * unit_ns) as i64;
        if frac > 0 {
            // Go 用 float64 截断；整数有理截断同值（f < scale 恒成立 ⇒
            // frac < unit ≤ 3.6e12，恒在 i64 内）。
            let f_ns = ((u128::from(frac) * u128::from(unit_ns)) / scale) as u64;
            piece = piece.checked_add(i64::try_from(f_ns).ok()?)?;
        }
        // Go：累计超 MaxInt64（变负）→ 溢出错。
        total = total.checked_add(piece)?;
    }
    Some(if neg { -total } else { total })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 与 Go `time.ParseDuration` 逐向量对拍（GH #512 回归清单）。
    #[test]
    fn go_valid_vectors() {
        assert_eq!(parse_duration_ns("1m30s"), Some(90_000_000_000));
        assert_eq!(parse_duration_ns("500us"), Some(500_000));
        assert_eq!(parse_duration_ns("500µs"), Some(500_000), "U+00B5");
        assert_eq!(parse_duration_ns("500μs"), Some(500_000), "U+03BC");
        assert_eq!(parse_duration_ns("1ns"), Some(1));
        assert_eq!(parse_duration_ns("1.5ms"), Some(1_500_000));
        assert_eq!(parse_duration_ns("0"), Some(0));
        assert_eq!(parse_duration_ns("0s"), Some(0));
        assert_eq!(parse_duration_ns("-1s"), Some(-1_000_000_000));
        assert_eq!(parse_duration_ns("+1s"), Some(1_000_000_000));
        assert_eq!(parse_duration_ns("-0"), Some(0));
        assert_eq!(parse_duration_ns("2h45m"), Some(9_900_000_000_000));
        assert_eq!(parse_duration_ns("1.5h"), Some(5_400_000_000_000));
        // 小数段截断：0.3s 精确 3e8（旧 f64 实现得 299999999）。
        assert_eq!(parse_duration_ns("0.3s"), Some(300_000_000));
        assert_eq!(parse_duration_ns("300ms"), Some(300_000_000));
        assert_eq!(parse_duration_ns("1m"), Some(60_000_000_000));
    }

    /// 周边与溢出边界（Go 同判 overflow error）。
    #[test]
    fn go_overflow_and_edge_vectors() {
        assert_eq!(parse_duration_ns("9223372036854775807ns"), Some(i64::MAX));
        assert_eq!(parse_duration_ns("9223372036854775808ns"), None);
        // 数学上可表示（= i64::MAX ns）但 Go 因整数段先乘后溢出而报错。
        assert_eq!(parse_duration_ns("9223372036854775.807s"), None);
        assert_eq!(parse_duration_ns("2562047h47m16.854775807s"), Some(i64::MAX));
        assert_eq!(parse_duration_ns("1000000h"), Some(3_600_000_000_000_000_000));
        // 小数段超界：Go 停更 f/scale、继续消费数字（截断语义）。
        // 19 个 9：18 位后超 i64 界停更；ns 精度下精确有理截断 =
        // 1999999999ns（0.999999999999999999s × 1e9 不满 1ns 的尾数自然
        // 消失）。Go 的 f64 小数段在此类 >17 位病态输入上会把 f 舍入成
        // 1e18 而得 2e9——GH #512 禁 f64，取确定性整数语义（正常配置值
        // 两者恒一致）。
        assert_eq!(
            parse_duration_ns("1.9999999999999999999s"),
            Some(1_999_999_999),
            "19 位小数后溢出停更，ns 精度截断"
        );
        // 常规 12 位小数：整数与 Go f64 语义一致。
        assert_eq!(parse_duration_ns("1.123456789123s"), Some(1_123_456_789));
    }

    /// 非法输入全集：空白 / 缺单位 / 未知单位 / 空串 / 裸点 / 双符号。
    #[test]
    fn go_invalid_vectors() {
        assert_eq!(parse_duration_ns(""), None);
        assert_eq!(parse_duration_ns(" 1s"), None, "前导空白 Go 拒绝");
        assert_eq!(parse_duration_ns("1s "), None, "尾随空白 Go 拒绝");
        assert_eq!(parse_duration_ns("1 s"), None);
        assert_eq!(parse_duration_ns("1"), None, "缺单位");
        assert_eq!(parse_duration_ns("1x"), None);
        assert_eq!(parse_duration_ns("1.5"), None);
        assert_eq!(parse_duration_ns("1m30"), None);
        assert_eq!(parse_duration_ns("s"), None);
        // Go pre/post 规则：有任一段数字即合法——".5s"（裸小数）与 "1.s"
        // （空小数）都收，唯 ".s"/"-.s"（两段皆空）拒绝。
        assert_eq!(parse_duration_ns(".5s"), Some(500_000_000));
        assert_eq!(parse_duration_ns("1.s"), Some(1_000_000_000));
        assert_eq!(parse_duration_ns(".s"), None);
        assert_eq!(parse_duration_ns("--1s"), None);
        assert_eq!(parse_duration_ns("1m-30s"), None);
        assert_eq!(parse_duration_ns("00"), None, "仅裸 \"0\" 是特例");
        assert_eq!(parse_duration_ns("-"), None);
    }
}
