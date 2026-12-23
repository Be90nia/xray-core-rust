//! VLESS ENC 字符串解析（对齐 Go `infra/conf/vless.go parseVLESSEncryption`，
//! 5d3b40fc 防 panic 重写）。
//!
//! 出站（client）：`mlkem768x25519plus.<mode>.<rtt>.<parts...>`，mode ∈
//! {native, xorpub, random}，rtt ∈ {1rtt, 0rtt}（0rtt→Seconds=1），首个长 part
//! 起每段必须 base64url 解码 32B（X25519 公钥）或 1184B（ML-KEM-768 封装公钥）；
//! 前置短 part（<20 字符）计 padding。
//!
//! 入站（server）：`mlkem768x25519plus.<mode>.<from>[-<to>]s.<parts...>`，首个
//! 长 part 起每段解码 32B 或 64B；前置短 part 计 padding。
//!
//! 错误文案逐字对齐 Go（`VLESS <scope>: ...`）；`"none"` → `Ok(None)`；空串与畸形
//! 串 → `Err`，不再返回 `None` 让调用方二度猜测错误原因。
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

/// ENC 出站参数（解析后等价于 Go conf.Build 之后的 `account` 字段集合）。
///
/// - `keys`：`base64url-decoded` 公钥（X25519 pub 32B 或 ML-KEM-768 ek 1184B）
/// - `xor_mode`：native=0 / xorpub=1 / random=2
/// - `seconds`：0rtt=1 / 1rtt=0
/// - `padding`：见 Go `account.Padding`（短 part 累加，原始字符串段）
///
/// 注：`account.Encryption` 剥离前缀后保留 keys 段（vless.go:364）；解析时
/// 不保留剥离后的字符串，`keys` 已是解码字节数组。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientEncParams {
    pub keys: Vec<Vec<u8>>,
    pub xor_mode: u32,
    pub seconds: u32,
    pub padding: String,
}

/// Go `parseVLESSEncryption` 的共用解析结果（client/server 字段并集）。
struct ParsedEnc {
    keys: Vec<Vec<u8>>,
    xor_mode: u32,
    seconds: u32,
    seconds_from: u32,
    seconds_to: u32,
    padding: String,
}

/// Go `infra/conf/vless.go parseVLESSEncryption(raw, isOutbound)`：
/// `Ok(None)` = `"none"`（明文）；`Ok(Some)` = ENC 参数；`Err` = Go 同文错误。
fn parse_vless_encryption(raw: &str, is_outbound: bool) -> Result<Option<ParsedEnc>, String> {
    let (field, scope) =
        if is_outbound { ("encryption", "users") } else { ("decryption", "settings") };
    if raw.is_empty() {
        return Err(format!(r#"VLESS {scope}: please add/set "{field}":"none""#));
    }
    if raw == "none" {
        return Ok(None);
    }
    let s: Vec<&str> = raw.split('.').collect();
    if s.len() < 4 || s[0] != "mlkem768x25519plus" {
        return Err(format!(r#"VLESS {scope}: unsupported "{field}": {raw}"#));
    }
    let xor_mode = match s[1] {
        "native" => 0,
        "xorpub" => 1,
        "random" => 2,
        other => {
            return Err(format!(r#"VLESS {scope}: unsupported "{field}" mode: {other}"#));
        },
    };
    let mut seconds = 0u32;
    let mut seconds_from = 0u32;
    let mut seconds_to = 0u32;
    if is_outbound {
        match s[2] {
            "1rtt" => {},
            "0rtt" => seconds = 1,
            other => {
                return Err(format!(r#"VLESS {scope}: unsupported "{field}" rtt: {other}"#));
            },
        }
    } else {
        let seg = s[2];
        let mut parts = seg.strip_suffix('s').unwrap_or(seg).splitn(2, '-');
        let from_raw = parts.next().unwrap_or("");
        let from: u32 = from_raw
            .parse()
            .map_err(|_| format!(r#"VLESS {scope}: invalid "{field}" seconds: {seg}"#))?;
        seconds_from = from;
        if let Some(to_raw) = parts.next() {
            let to: u32 = to_raw
                .parse()
                .map_err(|_| format!(r#"VLESS {scope}: invalid "{field}" seconds: {seg}"#))?;
            seconds_to = to;
        }
    }
    let alt_key_len = if is_outbound { 1184 } else { 64 };
    let invalid_key = || format!(r#"VLESS {scope}: invalid "{field}" key segment"#);
    let mut padding_len = 0usize;
    let mut keys = Vec::new();
    let mut found_key = false;
    for (i, part) in s[3..].iter().enumerate() {
        if part.len() < 20 {
            padding_len += part.len() + 1;
            continue;
        }
        // 首个长段起，所有剩余段（含后续短段）都必须是合法 key（Go 行为；
        // 旧实现把后续短段继续计入 padding，会切进 key 或越界 panic）。
        for key_part in &s[3 + i..] {
            let bytes = URL_SAFE_NO_PAD.decode(key_part.as_bytes()).map_err(|_| invalid_key())?;
            if bytes.len() != 32 && bytes.len() != alt_key_len {
                return Err(invalid_key());
            }
            keys.push(bytes);
        }
        found_key = true;
        break;
    }
    if !found_key {
        return Err(format!(r#"VLESS {scope}: missing "{field}" key segment"#));
    }
    let padding = if padding_len > 0 {
        // prefix 全 ASCII（mode 校验通过恒 6 字节），prefix_len/end 必为字符边界；
        // 用 get 代替切片，畸形非 ASCII padding 也不 panic。
        let prefix_len = 27 + s[2].len();
        let end = prefix_len + padding_len - 1;
        raw.get(prefix_len..end).ok_or_else(invalid_key)?.to_string()
    } else {
        String::new()
    };
    Ok(Some(ParsedEnc { keys, xor_mode, seconds, seconds_from, seconds_to, padding }))
}

/// 校验 + 解析客户端 encryption 字符串。
///
/// `Ok(None)` = `"none"`（明文）；`Ok(Some)` = 合法 `mlkem768x25519plus.*`；
/// `Err` = Go 同文错误（空串要求显式 `"none"`、未知 mode/rtt、畸形/缺失 key 段）。
pub fn parse_client_encryption(raw: &str) -> Result<Option<ClientEncParams>, String> {
    Ok(parse_vless_encryption(raw, true)?.map(|p| ClientEncParams {
        keys: p.keys,
        xor_mode: p.xor_mode,
        seconds: p.seconds,
        padding: p.padding,
    }))
}

/// ENC 入站参数（解析后等价于 Go conf.Build 之后的 `inbound.Config` 字段集合）。
///
/// - `keys`：`base64url-decoded` 私钥（X25519 seed 32B 或 ML-KEM-768 seed 64B）
/// - `seconds_from`/`seconds_to`：ticket 有效期范围（Go `SecondsFrom/SecondsTo`）
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerDecParams {
    pub keys: Vec<Vec<u8>>,
    pub xor_mode: u32,
    pub seconds_from: u32,
    pub seconds_to: u32,
    pub padding: String,
}

/// 校验 + 解析服务端 decryption 字符串。
///
/// `Ok(None)` = `"none"`；`Ok(Some)` = 合法 ENC；`Err` = Go 同文错误（空串要求
/// 显式 `"none"`、未知 mode、非法 seconds、畸形/缺失 key 段）。
pub fn parse_server_decryption(raw: &str) -> Result<Option<ServerDecParams>, String> {
    Ok(parse_vless_encryption(raw, false)?.map(|p| ServerDecParams {
        keys: p.keys,
        xor_mode: p.xor_mode,
        seconds_from: p.seconds_from,
        seconds_to: p.seconds_to,
        padding: p.padding,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_empty_and_none() {
        assert_eq!(
            parse_client_encryption(""),
            Err(r#"VLESS users: please add/set "encryption":"none""#.into())
        );
        assert_eq!(parse_client_encryption("none").unwrap(), None);
        assert_eq!(
            parse_server_decryption(""),
            Err(r#"VLESS settings: please add/set "decryption":"none""#.into())
        );
        assert_eq!(parse_server_decryption("none").unwrap(), None);
    }

    #[test]
    fn rejects_non_mlkem_prefix() {
        let err = parse_client_encryption("plain.foo.bar.baz").unwrap_err();
        assert_eq!(err, r#"VLESS users: unsupported "encryption": plain.foo.bar.baz"#);
    }

    #[test]
    fn rejects_unknown_mode() {
        let err = parse_client_encryption("mlkem768x25519plus.foo.0rtt.abc").unwrap_err();
        assert_eq!(err, r#"VLESS users: unsupported "encryption" mode: foo"#);
    }

    #[test]
    fn rejects_unknown_rtt() {
        let err = parse_client_encryption("mlkem768x25519plus.native.5rtt.abc").unwrap_err();
        assert_eq!(err, r#"VLESS users: unsupported "encryption" rtt: 5rtt"#);
    }

    #[test]
    fn rejects_invalid_and_missing_key_segments_like_go() {
        // 全是短段（旧 Go 在 rest[padding:] 越界 panic）→ 显式 missing。
        let err = parse_client_encryption("mlkem768x25519plus.native.0rtt.abc").unwrap_err();
        assert_eq!(err, r#"VLESS users: missing "encryption" key segment"#);
        let err = parse_server_decryption("mlkem768x25519plus.native.60s.abc").unwrap_err();
        assert_eq!(err, r#"VLESS settings: missing "decryption" key segment"#);
        // 长子段后跟非法 base64 段 → invalid（不再计 padding）。
        let long = "GS1D3kYFox-0dmcTK1u-2LaiSB-iM_Kve8N4bT--DhE";
        let raw = format!("mlkem768x25519plus.native.0rtt.{long}.!!bad!!");
        let err = parse_client_encryption(&raw).unwrap_err();
        assert_eq!(err, r#"VLESS users: invalid "encryption" key segment"#);
        // 非 ASCII padding 段不 panic（字符边界安全）。
        let raw = "mlkem768x25519plus.native.0rtt.é";
        assert_eq!(
            parse_client_encryption(raw).unwrap_err(),
            r#"VLESS users: missing "encryption" key segment"#
        );
        // 非 ASCII padding + 合法 key：padding 取字节片段不 panic。
        let raw = format!("mlkem768x25519plus.native.0rtt.é.{long}");
        let p = parse_client_encryption(&raw).expect("char-boundary safe").expect("ENC");
        assert_eq!(p.padding, "é");
    }

    #[test]
    fn server_seconds_errors_match_go() {
        let long = "GS1D3kYFox-0dmcTK1u-2LaiSB-iM_Kve8N4bT--DhE";
        let err =
            parse_server_decryption(&format!("mlkem768x25519plus.native.zzz.{long}")).unwrap_err();
        assert_eq!(err, r#"VLESS settings: invalid "decryption" seconds: zzz"#);
        let err = parse_server_decryption(&format!("mlkem768x25519plus.native.60s.{long}"))
            .expect("valid 32B key");
        assert_eq!(err.unwrap().seconds_from, 60);
    }

    #[test]
    fn parses_x25519_pub() {
        // 32B X25519 pub = 43 chars base64url no-pad
        let b64x: String = (0..32)
            .map(|i| {
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".as_bytes()
                    [i as usize % 64] as char
            })
            .collect();
        assert_eq!(b64x.len(), 32); // < 20 字符触发 padding 分支 → 不行
        // 重新生成 ≥20 字符
        let b64x: String = "PZ-YRaLJBZ84xZ5zB0nIBK7wkVVWMUOjapustH_MPHg".into(); // 43 chars
        let raw = format!("mlkem768x25519plus.native.0rtt.{b64x}");
        let p = parse_client_encryption(&raw).expect("parse").expect("ENC");
        assert_eq!(p.xor_mode, 0);
        assert_eq!(p.seconds, 1);
        assert_eq!(p.keys.len(), 1);
        assert_eq!(p.keys[0].len(), 32);
    }

    #[test]
    fn parses_mlkem768_pub() {
        // 1184B ML-KEM ek = 1579 chars base64url no-pad（395 组 x4 - 1 padding）
        let b64ml: String = "A".repeat(1579);
        let raw = format!("mlkem768x25519plus.native.0rtt.{b64ml}");
        let p = parse_client_encryption(&raw).expect("parse").expect("ENC");
        assert_eq!(p.keys.len(), 1);
        assert_eq!(p.keys[0].len(), 1184);
    }

    #[test]
    fn rejects_bad_key_length() {
        // 64 chars base64url no-pad decodes to 48B — not 32 nor 1184
        let bad: String = "B".repeat(64);
        let raw = format!("mlkem768x25519plus.native.0rtt.{bad}");
        assert_eq!(
            parse_client_encryption(&raw).unwrap_err(),
            r#"VLESS users: invalid "encryption" key segment"#
        );
    }

    #[test]
    fn parses_real_vps_link() {
        // 实际 VPS 节点 #10 mlkem 链接
        let raw = "mlkem768x25519plus.native.0rtt.nOBcbXEFa0hjb-hGAfGBK5g96NmCpWA4nrtKRESyvsu8Gtl0LYLAEphydgeiNzlxOoYmt3tHBKkl68W3fEwlYfh8ZQtDvGl7K6IV1MVDQBtLieGbVkiVXYvFcpLEYFlO3LIxsOwHwGAy4umunqOGQOmDfbBOtAltcLWHInkLzqR7uEfGcXIDV2RvC1YD20oPuNmKZRO_s0vI9wbBzmxmCcwpk5ZiO2eNBekwu3xC42lZ8St05IlVcFFDfbkJk5SM8qqy1QpFMvhHBSW_78NQzMxOdkcjwMfKTqnHqacZ2cGmWZer2iGSBCU0UZSG6RyQA_YaCMmXr-OzDEdZ6sBQshsjmMOD91geV5JQdzQmHyULQhqkdhtLQYiOpalba9a0yWOFmFsAPgw3rujFN7CLbiF1LgEXqEWOtEUYu7uDzgKw_OyTk9LDsZsSZgZh6MoaQeY_wIa7jotBB8pEz7O-nQpwSnI-5HxVxfuqFzYTOwULZ2dfjVQ_MSc-cHJA0uY_hPYkrXx6IQNa3qB88mLOw_hP7CJgP4gZYTuWOxtAVarEeRJkwIV9e0hPpquzJIuFvMu0CUqeewsAabptsqBfp4soxWEcOUNZBGNJdbBAEZsfqfvOnrYgDOKSrstswxOeYlckdVix5BUHMQmuz4tJp-IKZ-e59xGyHAYp-KYxSknErbUgnjIJ1wFVb-Ms7AKjQ3gh_-KyBlhOAZWRXIljBiyefrS8beQAl1SbtAeum7jFT4tHspA-GQJFfOu1hgR0SpgYaUWKiqFAHoKBm2fAOdqGXHnOD9C5laosYUWsHMi3bmKAacE2qnI1oJWy90K962Wp5KDN9bIxDgtoPYyFb7MVzERIxYU65SR1r6nKnKQexsB6mHlM74zB9Bi__9FK8tRFYEmXNIsQIaq0YPVSHyyL3Gtq0Ei5E8AFELRip9FLnwZ1qoYzS1OxWsqbPOiXkei_ORDLgzteFUVEjVsuGUNy_HQ7mXBueCvBO3qn-rcaXRyti5xFsoAjcFsb2gRO7AuOmOmQsDmrcPkosoUoZnZUjtt2UyJNKmxVW2m6WybJIlMbyagttwQpQAVCgng41GmVEAxN5zV6MwgXHxan45SfHxoaa0yh9RO5KZGzYTEdOxFTP6Iscgk9xKtoe5kmIHqLuYuLo3hBnXUf2dMksHxyqfYzVpJzC5XA2YfK01HOP7SG91J54hyLKhZoGEwdbCuUKikMfjQYgIKLo_Yq0fFqOIG-IxofaxCO8Nk_kOPDc_OlkLk7mzQtdhZsyBCkygWksBpPODgU_SBh_TI4Llcg5elHHZLGBGnN70scrUZyVnxEyEYwK0OWPRcwv8RG-WwLV_dlDmIMMEKLwkFb2dhFs9M76BIjjmNH6MYFfGY8WJlgn1hs4GPFLMRX6JtACclPqTV24Eh38ReQltfGhEVFc-l7I_SjdjeFTmp0dnSz_7YihuVmb7SorURMiiAW9Kw-JUCT_ec8jYRaJxBfzZMbtRsIZQsFdhRQr0aBQJxb2cHMMuaM1rJDuQcAwYxb6_3DDmRYrqr6tArgwR1lEc00NcLMLbhaxnXgnYpTunA";
        let p = parse_client_encryption(raw).expect("parse real link").expect("ENC");
        // VPS 公钥应是 ML-KEM-768 (1184B)
        assert!(
            p.keys.iter().any(|k| k.len() == 1184),
            "expected 1184B ML-KEM ek, got lens {:?}",
            p.keys.iter().map(|k| k.len()).collect::<Vec<_>>()
        );
        assert_eq!(p.xor_mode, 0); // native
        assert_eq!(p.seconds, 1); // 0rtt
    }
}
