//! # XMC custom payload 通道名校验（对应 Go `xmc/channels.go`）
//!
//! 数据面与启动 padding 各用一个 Minecraft resource location（`namespace:path`）。
//! 两端必须配置同一对；空字段保持默认（`xmc:data` / `xmc:pad`）。`minecraft`
//! 命名空间保留给 vanilla，复用会与游戏 payload 冲突。

use std::io;

use super::Config;

/// 承载隧道字节流的默认通道。
pub const DEFAULT_DATA_CHANNEL: &str = "xmc:data";
/// 承载启动 padding 的默认通道。
pub const DEFAULT_PADDING_CHANNEL: &str = "xmc:pad";
/// 通道 id 字节上限（每个 custom payload 头都带通道名）。
pub const MAX_CHANNEL_ID_LENGTH: usize = 128;

/// 校验一个 custom payload id 是否为合法 Minecraft resource location。
pub fn validate_channel_id(id: &str) -> Result<(), String> {
    if id.is_empty() {
        return Err("empty channel id".into());
    }
    if id.len() > MAX_CHANNEL_ID_LENGTH {
        return Err(format!("channel id {id:?} is longer than {MAX_CHANNEL_ID_LENGTH} bytes"));
    }
    let Some((namespace, path)) = id.split_once(':') else {
        return Err(format!("channel id {id:?} is not namespace:path"));
    };
    if path.contains(':') {
        return Err(format!("channel id {id:?} is not namespace:path"));
    }
    if namespace.is_empty()
        || namespace == ".."
        || !namespace.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-'))
    {
        return Err(format!(
            "channel id {id:?} has an invalid namespace: only a-z, 0-9, '_', '.' and '-' are allowed, and it cannot be \"..\""
        ));
    }
    if namespace == "minecraft" {
        return Err(format!(
            "channel id {id:?} uses the vanilla \"minecraft\" namespace; vanilla custom payload ids belong to the game"
        ));
    }
    if path.is_empty()
        || !path.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' | b'.' | b'/'))
    {
        return Err(format!(
            "channel id {id:?} has an invalid path: only a-z, 0-9, '_', '-', '.' and '/' are allowed"
        ));
    }
    Ok(())
}

/// 填入空字段默认值并校验通道对（对应 Go `Config.ChannelIDs`）。
pub fn resolve_channel_ids(
    data_channel: &str,
    padding_channel: &str,
) -> Result<(String, String), String> {
    let data =
        if data_channel.is_empty() { DEFAULT_DATA_CHANNEL } else { data_channel }.to_string();
    let padding =
        if padding_channel.is_empty() { DEFAULT_PADDING_CHANNEL } else { padding_channel }
            .to_string();
    validate_channel_id(&data).map_err(|e| format!("data channel: {e}"))?;
    validate_channel_id(&padding).map_err(|e| format!("padding channel: {e}"))?;
    if data == padding {
        return Err(format!("data and padding channels must differ: {data:?}"));
    }
    Ok((data, padding))
}

impl Config {
    /// 解析配置的数据面/padding 通道对（对应 Go `Config.ChannelIDs`）。
    ///
    /// # Errors
    /// 通道非法或两者相同时返回 `InvalidData`。
    pub fn channel_ids(&self) -> io::Result<(String, String)> {
        resolve_channel_ids(&self.data_channel, &self.padding_channel)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_configured_channels() {
        assert_eq!(
            resolve_channel_ids("", "").unwrap(),
            (DEFAULT_DATA_CHANNEL.to_string(), DEFAULT_PADDING_CHANNEL.to_string())
        );
        assert_eq!(
            resolve_channel_ids("myxmc:stream", "myxmc:noise").unwrap(),
            ("myxmc:stream".to_string(), "myxmc:noise".to_string())
        );
    }

    #[test]
    fn rejects_equal_channels() {
        let config = Config {
            data_channel: "myxmc:same".into(),
            padding_channel: "myxmc:same".into(),
            ..Config::default()
        };
        let err = config.channel_ids().unwrap_err();
        assert!(err.to_string().contains("must differ"), "{err}");
    }

    #[test]
    fn validate_channel_id_cases() {
        let valid = ["xmc:data", "a:b", "my-xmc:v1/main.data", &format!("{}:b", "a".repeat(126))];
        for id in valid {
            assert!(validate_channel_id(id).is_ok(), "{id:?} should be valid");
        }
        let invalid = [
            String::new(),
            "xmcdata".into(),
            "xmc:data:extra".into(),
            ":data".into(),
            "xmc:".into(),
            "Xmc:data".into(),
            "xmc:Data".into(),
            "..:data".into(),
            "xmc:data space".into(),
            "xmc:data!".into(),
            "minecraft:data".into(),
            "minecraft:brand".into(),
            format!("{}:b", "a".repeat(127)),
        ];
        for id in invalid {
            assert!(validate_channel_id(&id).is_err(), "{id:?} should be rejected");
        }
    }
}
