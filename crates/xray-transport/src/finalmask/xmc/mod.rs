//! # XMC Minecraft 协议伪装（对应 Go `transport/internet/finalmask/xmc/`）
//!
//! 把代理流量伪装成 Minecraft Java Edition 1.17+ 的 Login + configuration 握手
//! ——客户端发起 MC Login Start，服务端发 Encryption Request，双方用 RSA +
//! AES-128-CFB8 协商出对称密钥；Login Success / Login Acknowledged 交换后数据面
//! 以 configuration custom payload（`xmc:data`）包承载。共享密码通过 RSA 加密
//! 的 verify token 验证。
//!
//! 本模块只支持 TCP（与 Go 一致——`xmc/config.go` 只有 `TCP()` 方法）。
//!
//! ## 子模块
//!
//! - [`protocol`]：MC 协议原语（VarInt / String / Bytes / UnsignedShort / Long / UUID + packet IO）
//! - [`cfb8`]：AES-128-CFB8 流加密（1 字节 feedback）
//! - [`derivation`]：从 password 确定性派生 RSA-1024 私钥
//! - [`conn`]：客户端/服务端握手流程 + TCP bridge
//! - [`compression`]：Set Compression 协商后的 compression framing（对应 Go `compression.go`）
//! - [`padding`]：握手后的方向性 padding 调度（对应 Go `padding.go`）
//! - [`padding_preset`]：MC 26.1.2 startup + play_join padding 模板
//! - [`protocol_table`]：Minecraft 协议版本表（767 1.21.1 … 777 26.3）
//! - [`channels`]：数据/填充 custom payload 通道校验
//! - `probe`：未配置版本时的 status 探测与缓存
//! - `handshake_secret`：共享密钥 RFC 3218 反制与 challenge 恒时比较
//! - `tick_stream`：20 Hz tick 数据整形（每 tick 数据帧 + padding 帧）

pub mod cfb8;
pub mod channels;
pub(crate) mod compression;
pub mod conn;
pub mod derivation;
pub(crate) mod handshake_secret;
pub(crate) mod kick;
pub mod padding;
pub mod padding_preset;
pub(crate) mod probe;
pub mod protocol;
pub mod protocol_table;
pub(crate) mod tick_stream;
pub mod yggdrasil;

use std::io;

use super::{AsyncIo, ConnAddrs, Tcpmask, UDP_SIZE};

/// 最长预共享密码（verify token 4B 与 password 同进一块 RSA-1024 PKCS#1 v1.5）。
pub const MAX_LEGACY_PASSWORD_LENGTH: usize = 128 - 11 - 4;

/// 登录档案（对应 Go `loginProfile` / config.proto `Profile`）。
///
/// `uuid` 从 Mojang API 按 username 解析；textures 属性从 session server
/// （`?unsigned=false`）拷贝——Login Success 包按 Go wire 原样回传。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub username: String,
    pub uuid: [u8; 16],
    pub textures_value: String,
    pub textures_signature: String,
}

/// Yggdrasil 登录后的 UUID 白名单条目（对应 Go `xmc.YggdrasilAllow`）。
///
/// `uuid` 是唯一匹配字段；`name` 只进日志。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YggdrasilAllow {
    pub uuid: [u8; 16],
    pub name: String,
}

/// 第三方 Yggdrasil 登录配置（对应 Go `xmc.Yggdrasil` / config.proto field 13）。
///
/// `api` 是 Yggdrasil API 根（如 `https://skin.example.com/api/yggdrasil`）：
/// 客户端登录并 join session，服务端经 `hasJoined` 校验玩家；API 的
/// `signaturePublickey` 用于校验已签名 textures 属性。
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Yggdrasil {
    pub api: String,
    /// 账号（通常是邮箱，取决于 API 实现）。
    pub username: String,
    pub password: String,
    /// 可选角色名；账号拥有多个角色时必填。
    pub player: String,
    /// 服务端可选的 UUID 白名单；空 = 开放给所有通过 Yggdrasil 校验的玩家。
    pub allow: Vec<YggdrasilAllow>,
}

// Debug 脱敏：Yggdrasil 登录口令不得落入日志/panic 输出。
impl std::fmt::Debug for Yggdrasil {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Yggdrasil")
            .field("api", &self.api)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("player", &self.player)
            .field("allow", &self.allow)
            .finish()
    }
}

/// 配置化的启动 padding 回合（对应 Go `xmc.Padding`）。
///
/// `direction`: 1=client-to-server，2=server-to-client；`delay_min`/`delay_max`
/// 是进入该回合前的毫秒停顿区间（发送侧采样，对端等 `delay_min`；Go a32023be）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Padding {
    pub length_min: i64,
    pub length_max: i64,
    pub direction: i32,
    pub delay_min: i64,
    pub delay_max: i64,
}

/// XMC 配置（对应 Go `xmc/Config` protobuf）。
#[derive(Clone, Default)]
pub struct Config {
    /// 登录档案（客户端随机选一个；服务端白名单校验）。
    pub profiles: Vec<Profile>,
    /// 共享密码（写入 verifyToken 后段，服务端校验）。
    pub password: String,
    /// RSA 私钥（PKCS#1 DER）。服务端握手必需；客户端可省略。
    pub rsa_private_key: Vec<u8>,
    /// RSA 公钥（PKIX DER）。客户端 + 服务端均需（客户端校验服务端公钥匹配）。
    pub rsa_public_key: Vec<u8>,
    /// 伪装连接的主机名（写入 Handshake packet 的 serverAddress 字段）。
    pub hostname: String,
    /// 配置化启动 padding 回合（对应 Go `Config.Paddings`）。非空时完全替换内置
    /// preset（含 play_join 尾）。
    pub paddings: Vec<Padding>,
    /// 禁用启动 padding（对应 Go `Config.NoPadding`）。
    pub no_padding: bool,
    /// 可选 Yggdrasil 登录（对应 Go `Config.Yggdrasil`）；Yggdrasil 模式下
    /// `password` 不再用于派生密钥或认证传输。
    pub yggdrasil: Option<Yggdrasil>,
    /// 数据面 custom payload 通道（对应 Go `Config.DataChannel`）；空 = `xmc:data`。
    pub data_channel: String,
    /// 启动 padding custom payload 通道（对应 Go `Config.PaddingChannel`）；空 = `xmc:pad`。
    pub padding_channel: String,
    /// Minecraft 版本协议号（对应 Go `Config.ProtocolVersion`）。客户端：握手广告
    /// 该版本，0 = 对端 status 探测/回退最新；服务端：status 上报并只接受该版本登录，
    /// 其余按 vanilla Login Disconnect 拒绝，0 = 最新行。已知值需在版本表内。
    pub protocol_version: u32,
}

fn io_err(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

impl Config {
    /// 校验配置化 padding（对应 Go `ValidatePadding`）。
    pub fn validate_padding(&self) -> io::Result<()> {
        if self.no_padding {
            if !self.paddings.is_empty() {
                return Err(io_err("padding is disabled and configured at the same time"));
            }
            return Ok(());
        }
        padding::padding_schedule_from_config(&self.paddings).map(|_| ())
    }

    /// 为单连接选择 padding schedule（对应 Go `Config.paddingSchedule`）：
    /// `no_padding` 禁用；非空配置整体替换 preset；空配置使用内置 preset。
    pub(crate) fn padding_schedule(
        &self,
        is_client: bool,
    ) -> io::Result<Vec<padding::PaddingTurn>> {
        if self.no_padding {
            if !self.paddings.is_empty() {
                return Err(io_err("padding is disabled and configured at the same time"));
            }
            return Ok(Vec::new());
        }
        if !self.paddings.is_empty() {
            return padding::padding_schedule_from_config(&self.paddings);
        }
        if is_client {
            padding_preset::new_client_padding_schedule_2612()
        } else {
            padding_preset::new_server_padding_schedule_2612()
        }
    }
}

// Debug 脱敏（bd 99kd）：password 是共享认证凭据、rsa_private_key 是服务端私钥，
// 禁止经 derive(Debug) 落入 tracing/panic 输出。rsa_public_key 为公开材料，保留。
impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("profiles", &self.profiles)
            .field("password", &"[REDACTED]")
            .field("rsa_private_key", &"[REDACTED]")
            .field("rsa_public_key", &self.rsa_public_key)
            .field("hostname", &self.hostname)
            .field("paddings", &self.paddings)
            .field("no_padding", &self.no_padding)
            .field("yggdrasil", &self.yggdrasil)
            .field("data_channel", &self.data_channel)
            .field("padding_channel", &self.padding_channel)
            .field("protocol_version", &self.protocol_version)
            .finish()
    }
}

impl Tcpmask for Config {
    fn wrap_conn_client(&self, raw: Box<dyn AsyncIo>) -> io::Result<Box<dyn AsyncIo>> {
        self.wrap_conn_client_with_addrs(raw, ConnAddrs::default())
    }

    fn wrap_conn_client_with_addrs(
        &self,
        raw: Box<dyn AsyncIo>,
        addrs: ConnAddrs,
    ) -> io::Result<Box<dyn AsyncIo>> {
        let padding_schedule = self.padding_schedule(true)?;
        let (data_channel, padding_channel) = self.channel_ids().map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("minecraft finalmask: {e}"))
        })?;
        protocol_table::validate_protocol_version(self.protocol_version).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("minecraft finalmask: {e}"))
        })?;
        if let Some(yggdrasil) = &self.yggdrasil {
            yggdrasil::yggdrasil_auth_for(
                &yggdrasil.api,
                &yggdrasil.username,
                &yggdrasil.password,
                &yggdrasil.player,
            )
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        } else if self.profiles.is_empty() {
            return Err(io_err("empty profiles"));
        }
        let (client, server) = tokio::io::duplex(UDP_SIZE * 2);
        let config = self.clone();
        #[allow(
            clippy::disallowed_methods,
            reason = "②豁免（bd kwevg · §3.5.6）：数据面逐包泵（坑约束⑫零改动红线）——xmc client bridge；寿命随所属连接（raw 端 EOF 即双向桥自终），停机不拆在途泵，不迁托管口"
        )]
        tokio::spawn(conn::tcp_bridge(
            raw,
            server,
            true,
            config,
            padding_schedule,
            data_channel,
            padding_channel,
            addrs.remote,
        ));
        Ok(Box::new(client))
    }

    fn wrap_conn_server(&self, raw: Box<dyn AsyncIo>) -> io::Result<Box<dyn AsyncIo>> {
        let padding_schedule = self.padding_schedule(false)?;
        let (data_channel, padding_channel) = self.channel_ids().map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("minecraft finalmask: {e}"))
        })?;
        protocol_table::validate_protocol_version(self.protocol_version).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("minecraft finalmask: {e}"))
        })?;
        if let Some(yggdrasil) = &self.yggdrasil {
            yggdrasil::yggdrasil_verifier_for(&yggdrasil.api)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        } else if self.profiles.is_empty() {
            return Err(io_err("empty profiles"));
        }
        let (client, server) = tokio::io::duplex(UDP_SIZE * 2);
        let config = self.clone();
        #[allow(
            clippy::disallowed_methods,
            reason = "②豁免（bd kwevg · §3.5.6）：数据面逐包泵（坑约束⑫零改动红线）——xmc server bridge；寿命随所属连接（raw 端 EOF 即双向桥自终），停机不拆在途泵，不迁托管口"
        )]
        tokio::spawn(conn::tcp_bridge(
            raw,
            server,
            false,
            config,
            padding_schedule,
            data_channel,
            padding_channel,
            None,
        ));
        Ok(Box::new(client))
    }
}

#[cfg(test)]
mod tests {
    use rsa::{pkcs1::EncodeRsaPrivateKey, pkcs8::EncodePublicKey};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    fn test_config(password: &str, private_der: Vec<u8>, public_der: Vec<u8>) -> Config {
        Config {
            profiles: vec![Profile {
                username: "test_user".into(),
                uuid: [0x42; 16],
                textures_value: "textures-value".into(),
                textures_signature: "textures-signature".into(),
            }],
            password: password.into(),
            rsa_private_key: private_der,
            rsa_public_key: public_der,
            hostname: "localhost".into(),
            paddings: Vec::new(),
            no_padding: false,
            yggdrasil: None,
            data_channel: String::new(),
            padding_channel: String::new(),
            protocol_version: 0,
        }
    }

    /// 单向：client → server（握手 + CFB8 加密）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn client_to_server_roundtrip() {
        let password = "super-secure-shared-key-12345";
        let private_key = derivation::derive_rsa_key(password).expect("derive rsa key");
        let private_der = private_key.to_pkcs1_der().expect("to_pkcs1_der").as_bytes().to_vec();
        let public_key = <rsa::RsaPublicKey as From<&rsa::RsaPrivateKey>>::from(&private_key);
        let public_der =
            public_key.to_public_key_der().expect("to_public_key_der").as_bytes().to_vec();

        let config = test_config(password, private_der, public_der);

        let (client_raw, server_raw) = tokio::io::duplex(UDP_SIZE * 4);
        let wrapped_client: Box<dyn AsyncIo> =
            config.wrap_conn_client(Box::new(client_raw)).unwrap();
        let wrapped_server: Box<dyn AsyncIo> =
            config.wrap_conn_server(Box::new(server_raw)).unwrap();

        use tokio::io::split;
        let (_cr, mut cw) = split(wrapped_client);
        let (mut sr, _sw) = split(wrapped_server);

        let msg = b"hello from client via xmc handshake";
        let write_fut = async {
            cw.write_all(msg).await.unwrap();
            cw.shutdown().await.ok();
        };
        // read_exact（而非 read_to_end）：bridge 读侧任务在 raw 不断开时保持存活，
        // caller 半关闭不产生 EOF——按已知 echo 长度读。
        let read_fut = async {
            let mut got = vec![0u8; msg.len()];
            sr.read_exact(&mut got).await.unwrap();
            assert_eq!(got, msg);
        };
        tokio::join!(write_fut, read_fut);
    }

    /// 单向：server → client（握手 + CFB8 加密）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn server_to_client_roundtrip() {
        let password = "super-secure-shared-key-12345";
        let private_key = derivation::derive_rsa_key(password).expect("derive rsa key");
        let private_der = private_key.to_pkcs1_der().expect("to_pkcs1_der").as_bytes().to_vec();
        let public_key = <rsa::RsaPublicKey as From<&rsa::RsaPrivateKey>>::from(&private_key);
        let public_der =
            public_key.to_public_key_der().expect("to_public_key_der").as_bytes().to_vec();

        let config = test_config(password, private_der, public_der);
        let (client_raw, server_raw) = tokio::io::duplex(UDP_SIZE * 4);
        let wrapped_client: Box<dyn AsyncIo> =
            config.wrap_conn_client(Box::new(client_raw)).unwrap();
        let wrapped_server: Box<dyn AsyncIo> =
            config.wrap_conn_server(Box::new(server_raw)).unwrap();

        use tokio::io::split;
        let (mut cr, _cw) = split(wrapped_client);
        let (_sr, mut sw) = split(wrapped_server);

        let msg = b"hello from server via xmc handshake";
        let write_fut = async {
            sw.write_all(msg).await.unwrap();
            sw.shutdown().await.ok();
        };
        // 同上：按已知 echo 长度读，不依赖 EOF。
        let read_fut = async {
            let mut got = vec![0u8; msg.len()];
            cr.read_exact(&mut got).await.unwrap();
            assert_eq!(got, msg);
        };
        tokio::join!(write_fut, read_fut);
    }

    /// 密码不匹配应导致握手失败（双方 bridge 提前退出，pipe EOF）。
    #[tokio::test]
    async fn password_mismatch_breaks_pipe() {
        let pw_server = "server-secret-123";
        let pw_client = "client-secret-456";

        let private_key = derivation::derive_rsa_key(pw_server).expect("derive rsa key");
        let private_der = private_key.to_pkcs1_der().unwrap().as_bytes().to_vec();
        let public_key = <rsa::RsaPublicKey as From<&rsa::RsaPrivateKey>>::from(&private_key);
        let public_der = public_key.to_public_key_der().unwrap().as_bytes().to_vec();

        let server_cfg = test_config(pw_server, private_der.clone(), public_der.clone());
        let client_cfg = test_config(pw_client, vec![], public_der);
        let (client_raw, server_raw) = tokio::io::duplex(UDP_SIZE * 4);
        let wrapped_client: Box<dyn AsyncIo> =
            client_cfg.wrap_conn_client(Box::new(client_raw)).unwrap();
        let wrapped_server: Box<dyn AsyncIo> =
            server_cfg.wrap_conn_server(Box::new(server_raw)).unwrap();

        let (mut cr, _cw) = tokio::io::split(wrapped_client);
        let (_sr, mut sw) = tokio::io::split(wrapped_server);

        sw.write_all(b"data that should not arrive").await.ok();
        sw.shutdown().await.ok();

        let mut got = Vec::new();
        let _ = cr.read_to_end(&mut got).await;
        // 握手失败后 client bridge 可能收到 server 写的 disconnect packet（明文），
        // 被 client bridge 错误解密成垃圾。重要的是：sw 写的明文不会原样到达 client。
        assert_ne!(
            got,
            b"data that should not arrive".to_vec(),
            "plaintext should not pass through on handshake failure"
        );
    }

    /// bd 99kd：Config Debug 不得泄露 password / rsa_private_key；
    /// rsa_public_key（公开材料）保留可读。
    #[test]
    fn debug_redacts_password_and_private_key() {
        let cfg = test_config("hunter2-secret", vec![0xAB; 32], vec![0x11; 8]);
        let s = format!("{cfg:?}");
        assert!(!s.contains("hunter2-secret"), "password leaked: {s}");
        assert!(!s.contains("171"), "private key bytes leaked: {s}");
        assert!(s.contains("[REDACTED]"), "secrets must be redacted: {s}");
        assert!(s.contains("localhost"), "non-secret fields must stay readable: {s}");
        assert!(s.contains("test_user"), "profiles must stay readable: {s}");
    }

    #[test]
    fn debug_redacts_yggdrasil_password() {
        let cfg = Config {
            yggdrasil: Some(Yggdrasil {
                api: "https://skin.example.com/api/yggdrasil".into(),
                username: "user@example.com".into(),
                password: "ygg-secret-login".into(),
                player: "TestUser".into(),
                allow: Vec::new(),
            }),
            ..test_config("legacy-secret", vec![], vec![])
        };
        let rendered = format!("{cfg:?}");
        assert!(!rendered.contains("ygg-secret-login"), "yggdrasil password leaked: {rendered}");
        assert!(!rendered.contains("legacy-secret"), "legacy password leaked: {rendered}");
        assert!(rendered.contains("skin.example.com"), "api must stay readable: {rendered}");
        assert!(rendered.contains("user@example.com"), "username must stay readable: {rendered}");
    }

    #[test]
    fn padding_schedule_selection_matches_config() {
        let base = test_config("secret", vec![], vec![]);
        // 空配置：客户端/服务端都选内置 2612 preset（6 startup + 32 play_join + 1）。
        assert_eq!(base.padding_schedule(true).unwrap().len(), 39);
        assert_eq!(base.padding_schedule(false).unwrap().len(), 39);
        assert!(base.validate_padding().is_ok());

        let disabled = Config { no_padding: true, ..base.clone() };
        assert!(disabled.validate_padding().is_ok());
        assert!(disabled.padding_schedule(true).unwrap().is_empty());
        assert!(disabled.padding_schedule(false).unwrap().is_empty());

        let custom = Config {
            paddings: vec![
                Padding {
                    length_min: 44,
                    length_max: 44,
                    direction: 1,
                    delay_min: 0,
                    delay_max: 0,
                },
                Padding {
                    length_min: 20,
                    length_max: 64,
                    direction: 2,
                    delay_min: 1,
                    delay_max: 5,
                },
            ],
            ..base.clone()
        };
        assert!(custom.validate_padding().is_ok());
        let schedule = custom.padding_schedule(true).unwrap();
        assert_eq!(schedule.len(), 2);
        assert_eq!(schedule[0].direction, padding::PaddingDirection::ClientToServer);
        assert_eq!(schedule[0].min_length, 44);
        assert_eq!(schedule[1].direction, padding::PaddingDirection::ServerToClient);
        assert_eq!(schedule[1].max_length, 64);
        assert_eq!(schedule[1].delay.min, std::time::Duration::from_millis(1));
        assert_eq!(schedule[1].delay.max, std::time::Duration::from_millis(5));

        let conflict = Config {
            no_padding: true,
            paddings: vec![Padding {
                length_min: 3,
                length_max: 3,
                direction: 1,
                delay_min: 0,
                delay_max: 0,
            }],
            ..base
        };
        assert!(conflict.validate_padding().is_err());
        assert!(conflict.padding_schedule(true).is_err());
    }

    #[tokio::test]
    async fn wrap_conn_rejects_invalid_padding_config() {
        let bad = Config {
            paddings: vec![Padding {
                length_min: 3,
                length_max: 3,
                direction: 9,
                delay_min: 0,
                delay_max: 0,
            }],
            ..Config::default()
        };
        let (_keep, raw) = tokio::io::duplex(64);
        assert!(bad.wrap_conn_client(Box::new(raw)).is_err());
        let (_keep, raw) = tokio::io::duplex(64);
        assert!(bad.wrap_conn_server(Box::new(raw)).is_err());
    }

    #[tokio::test]
    async fn wrap_conn_rejects_invalid_channels_and_protocol() {
        let bad_channel = Config { data_channel: "minecraft:data".into(), ..Config::default() };
        let (_keep, raw) = tokio::io::duplex(64);
        assert!(bad_channel.wrap_conn_client(Box::new(raw)).is_err());
        let (_keep, raw) = tokio::io::duplex(64);
        assert!(bad_channel.wrap_conn_server(Box::new(raw)).is_err());

        let bad_version = Config { protocol_version: 778, ..Config::default() };
        let (_keep, raw) = tokio::io::duplex(64);
        let err = match bad_version.wrap_conn_client(Box::new(raw)) {
            Ok(_) => panic!("invalid protocol version must fail at wrap"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("unsupported protocol version 778"), "{err}");
        let (_keep, raw) = tokio::io::duplex(64);
        let err = match bad_version.wrap_conn_server(Box::new(raw)) {
            Ok(_) => panic!("invalid protocol version must fail at server wrap"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("unsupported protocol version 778"), "{err}");
    }
}
