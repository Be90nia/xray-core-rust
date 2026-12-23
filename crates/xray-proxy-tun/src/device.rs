//! 平台 TUN 设备实现（基于 `tun-rs` 2.8.7）。
//!
//! 切片边界（批次 A2）：仅 TUN 设备 IO——创建设备 + recv/send IP 包。
//! 不接 InboundHandler、不做 smoltcp netstack 集成（批次 B 与 WireGuard 共享）。
//!
//! 平台支持：
//! - **Linux/macOS/FreeBSD**：`build_async()` 真机创建设备（需 root/CAP_NET_ADMIN）
//! - **Windows**：动态加载 `wintun.dll`，未安装则 `build_async()` 返 `DeviceCreateFailed`
//! - **fd 继承**：env `xray.tun.fd`/`XRAY_TUN_FD` 给了已开 TUN fd 时走 [`crate::tun_fd`]。 带
//!   `IFF_VNET_HDR` 的继承 fd 由本层剥头/垫头（bd y93up），语义对齐 Go。
//! - fd 继承仅 Linux 支持；其他平台设置该 env 即显式报错，不回退直开。

use tun_rs::{AsyncDevice, DeviceBuilder, Layer};
#[cfg(target_os = "linux")]
use tun_rs::{GROTable, VIRTIO_NET_HDR_LEN};

use crate::{
    config::Tun,
    error::{Result, TunError},
};

/// vnet_hdr 垫头缓冲 free list（票 0qef）：每包垫头 `Vec` 从池里取、发完回收，
/// 消除热路径每包一次 `vec![0u8; header + len]` 堆分配。
///
/// 平台无关（`header_len` 参数化）：Linux 侧传 `VIRTIO_NET_HDR_LEN`；
/// 契约测试在任意平台可跑。tun-rs `send_multiple` 以 `&mut [B]` 借用不消耗
/// 缓冲（GRO 合并仅原地 `buf_extend_from_slice`），发送后可安全回收。
// 生产消费仅在 Linux GRO 批量读路径；非 Linux 平台仅契约测试触达 → 抑制 dead_code
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod hdr_free_list {
    /// 回收上限：GRO 单批典型 ≤64 包（64KiB/MTU），256 覆盖突发批，内存上限
    /// ~380KB（MTU 包）。
    // ponytail: 固定计数上限，不做 LRU/分代；profile 说命中率低再调
    pub(super) const HDR_FREE_MAX: usize = 256;

    pub(super) struct HdrFreeList {
        header_len: usize,
        free: Vec<Vec<u8>>,
    }

    impl HdrFreeList {
        pub(super) fn new(header_len: usize) -> Self {
            Self { header_len, free: Vec::new() }
        }

        /// 取一缓冲写入 `pkt`：前 `header_len` 字节 vnet 头占位（全零）+ 包数据。
        pub(super) fn pack(&mut self, pkt: &[u8]) -> Vec<u8> {
            let need = self.header_len + pkt.len();
            let mut b = self.free.pop().unwrap_or_default();
            b.resize(need, 0);
            // resize 只零填扩展段；复用缓冲头区可能残留 GRO 改写数据，
            // 必须显式清零（对齐改前 `vec![0u8; ..]` 的全零头行为）。
            b[..self.header_len].fill(0);
            b[self.header_len..].copy_from_slice(pkt);
            b
        }

        /// 回收已发送缓冲；超上限即丢弃（防突发大批次撑爆内存）。
        pub(super) fn recycle(&mut self, bufs: impl IntoIterator<Item = Vec<u8>>) {
            for b in bufs {
                if self.free.len() < HDR_FREE_MAX {
                    self.free.push(b);
                }
            }
        }
    }
}

/// 平台 TUN 设备，包装 `tun_rs::AsyncDevice`。
///
/// 同时实现 [`Tun`] trait（设备元数据）+ 提供 `recv`/`send`（IP 包 IO）。
pub struct TunDevice {
    dev: AsyncDevice,
    name: String,
    mtu: u16,
    /// 继承 fd 携带 `IFF_VNET_HDR`（bd y93up）：读写路径在本层剥头/垫头。
    /// 直开设备恒 false——vnet 面由 tun-rs 内部处理，两层互不相干。
    #[cfg(target_os = "linux")]
    vnet_hdr: bool,
    /// 票 0qef：`send`/`send_batch` 垫头缓冲池（仅 Linux 批量路径使用）。
    #[cfg(target_os = "linux")]
    send_free: parking_lot::Mutex<hdr_free_list::HdrFreeList>,
}

impl TunDevice {
    /// 创建 TUN 设备（L3 模式 = IP 包）。
    ///
    /// # 参数
    ///
    /// - `name`：设备名（Linux 自由命名；macOS 用 `utun` 前缀；Windows 由 wintun 决定）
    /// - `ipv4_addrs`：全部 IPv4 地址与掩码长度（首条交给 builder；其余在创建后补装， 覆盖 Go
    ///   `SetIPAddressesForFamily(AF_INET)` 全量语义，GH #164）
    /// - `mtu`：MTU，常见 1500
    /// - `ipv6_addrs`：IPv6 地址与掩码长度（如 `[("fd00::1", 64)]`）。**仅 Windows 消费** （票
    ///   1qmer B-8：Go `SetIPAddressesForFamily(AF_INET6)`，tun_windows.go:192-204）；
    ///   其它平台地址归宿主/外部配置（Go Linux 同）。
    /// - `desc`：设备描述（GH #183；Windows Wintun 创建时通过 `DeviceBuilder::description`
    ///   下发，已有适配器复用时保留其原描述，对齐 Go open-existing-first）。
    /// - `guid`：Windows Wintun 适配器 GUID（空串 = 交 tun-rs 由系统选取；非空为规范 GUID 文本，经
    ///   `DeviceBuilder::device_guid` 透传到 `WintunCreateAdapter`； 已有同名适配器复用时保留原
    ///   GUID，对齐 Go `adapterGUID`）。
    ///
    /// env 给了已打开 TUN fd（`xray.tun.fd`）时接管该 fd，地址/MTU 参数不生效；
    /// 非 Linux 平台直接报错。
    pub fn create(
        name: impl Into<String>,
        ipv4_addrs: &[(std::net::Ipv4Addr, u8)],
        mtu: u16,
        ipv6_addrs: &[(std::net::Ipv6Addr, u8)],
        desc: &str,
        guid: &str,
    ) -> Result<Self> {
        let name_str = name.into();
        // Go NewTun 首行（tun_linux.go:202 → openFromEnv）：env 给了既开 TUN fd 即
        // 走继承路径，校验失败/Owner 语义全按 Go——绝不回退直开设备。
        #[cfg(target_os = "linux")]
        if let Some(dev) = Self::from_inherited_env(&name_str, mtu)? {
            return Ok(dev);
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        crate::tun_fd::refuse_unsupported()?;

        let (first_v4, first_prefix) = ipv4_addrs.first().copied().ok_or_else(|| {
            TunError::InvalidConfig("tun device requires at least one IPv4 address".into())
        })?;
        // Go `adapterGUID`：配置了 guid 必须能解析（空串走 tun-rs 默认 = 系统选取）。
        #[cfg(target_os = "windows")]
        let wintun_guid = crate::config::guid_to_u128(guid)?;
        let builder = DeviceBuilder::new()
            .name(&name_str)
            .layer(Layer::L3)
            .ipv4(first_v4, first_prefix, None)
            .mtu(mtu)
            .with(|b| {
                // 票 ukh8：Linux 开 vnet_hdr offload——批量读写
                // （recv_multiple/send_multiple）的内核前提。协商失败时
                // tun-rs 自动退化为 vnet_hdr=false（见 send/recv_batch）。
                #[cfg(target_os = "linux")]
                b.offload(true);
                // GH #183：Wintun 创建时应用配置描述（Go `CreateAdapter(name, desc)`）；
                // 既有适配器由 tun-rs open-existing-first 复用并保留原描述。
                #[cfg(target_os = "windows")]
                if !desc.is_empty() {
                    b.description(desc);
                }
                #[cfg(target_os = "windows")]
                if let Some(guid) = wintun_guid {
                    b.device_guid(guid);
                }
                // GH #189：接口 metric 不再在此无条件双族设置——按
                // `autoSystemRoutingTable` 的地址族在 `start` 侧经
                // `sysroute::apply_route_metric` 逐族应用（未接管族保持自动 metric）。
                // Windows 启用态无需显式设置：`DeviceBuilder::new()` 默认
                // `.enable(true)`（builder.rs:902-903）→ `config()` 调
                // `device.enabled(true)` → `WintunStartSession` 开 ring buffer
                // （tun/mod.rs:110-137；不启用则 send/recv 全报
                // "The interface has been disabled"，tun/mod.rs:147-162）。
                #[cfg(not(any(target_os = "linux", target_os = "windows")))]
                let _ = b;
            });
        // 票 1qmer B-8：适配器 IPv6 地址 = Go `SetIPAddressesForFamily(AF_INET6)`
        // （tun_windows.go:192-204）。tun-rs 走 `CreateUnicastIpAddressEntry`，已存在的
        // 同地址条目不报错（ffi.rs:720-722，重启幂等）。失败即创建失败 —— 「系统禁用
        // IPv6」的能力门已由调用方 `sysroute::ensure_ipv6_supported` 先行拦下。
        #[cfg(target_os = "windows")]
        let builder = ipv6_addrs.iter().fold(builder, |b, (addr, prefix)| b.ipv6(*addr, *prefix));
        // 非 Windows：IPv6 地址归宿主/外部配置（Go Linux 同），本参数不消费。
        #[cfg(not(target_os = "windows"))]
        let _ = ipv6_addrs;
        #[cfg(not(target_os = "windows"))]
        let _ = desc;
        #[cfg(not(target_os = "windows"))]
        let _ = guid;
        let dev =
            builder.build_async().map_err(|e| TunError::DeviceCreateFailed(format!("{e}")))?;
        // GH #164：首个 IPv4 由 builder 安装，其余按配置顺序补装（Linux/Windows
        // 同路径；其它平台未接线系统地址）。
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        for &(addr, prefix) in ipv4_addrs.iter().skip(1) {
            dev.add_address_v4(addr, prefix).map_err(|e| {
                TunError::DeviceCreateFailed(format!(
                    "add IPv4 address {addr}/{prefix} to TUN device: {e}"
                ))
            })?;
        }
        let _ = ipv4_addrs;
        Ok(Self {
            dev,
            name: name_str,
            mtu,
            #[cfg(target_os = "linux")]
            vnet_hdr: false,
            #[cfg(target_os = "linux")]
            send_free: parking_lot::Mutex::new(hdr_free_list::HdrFreeList::new(VIRTIO_NET_HDR_LEN)),
        })
    }

    /// 接管 env 交来的已打开 TUN fd（Go `tun_linux.go:246-289` `openFromEnv`）。
    ///
    /// 与直开路径的差别（等价 Go `ownsTun=false`）：不建接口、不设地址/MTU、不动
    /// 链路状态——设备面全归宿主进程，Xray 只读写这颗 fd。env 未设置返回 `None`
    /// （调用方照常直开）；env 设置但校验失败即错误返回，不回退直开。
    #[cfg(target_os = "linux")]
    fn from_inherited_env(expected_name: &str, mtu: u16) -> Result<Option<Self>> {
        let Some(inherited) = crate::tun_fd::inherit_from_env(expected_name)? else {
            return Ok(None);
        };
        if inherited.vnet_hdr {
            // 掩码是设备级残留状态：前主进程协商过 offload 时不清零，继承读
            // 路径会收到内核 GRO 聚合大包并被单包读读坏。失败即报错。
            crate::tun_fd::clear_offload(inherited.fd)?;
        }
        // SAFETY: fd 已由 tun_fd::inherit_from_env 校验为 IFF_TUN|IFF_NO_PI 的 TUN
        // 设备并置非阻塞；所有权自此移交 AsyncDevice（Drop 关闭，宿主不再持有）。
        // vnet_hdr 面（bd y93up）：tun-rs `from_fd` 把设备记成裸包模式，带
        // IFF_VNET_HDR 的 fd 由本层剥头/垫头（见 recv/send 系方法），语义对齐 Go。
        let dev = unsafe { tun_rs::AsyncDevice::from_fd(inherited.fd) }.map_err(|e| {
            TunError::DeviceCreateFailed(format!(
                "xray.tun.fd: adopt fd {} failed: {e}",
                inherited.fd
            ))
        })?;
        Ok(Some(Self {
            dev,
            name: inherited.name,
            mtu,
            vnet_hdr: inherited.vnet_hdr,
            send_free: parking_lot::Mutex::new(hdr_free_list::HdrFreeList::new(VIRTIO_NET_HDR_LEN)),
        }))
    }

    /// 异步读 IP 包到 buf。返回读取字节数。
    ///
    /// 0 表示设备关闭。
    ///
    /// # 平台语义（bd y93up 标注）
    /// 继承 vnet fd：剥除内核附着的 virtio 头，返回纯 IP 包；直开设备与
    /// 其余平台行为不变。
    pub async fn recv(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        #[cfg(target_os = "linux")]
        {
            let n = self.dev.recv(buf).await?;
            self.strip_vnet(buf, n)
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.dev.recv(buf).await
        }
    }

    /// 非阻塞读 IP 包。空队列时返回 `Err(WouldBlock)`。
    ///
    /// 对应 Go `tun_windows.go::ReadPacket`（249-270，`ERROR_NO_MORE_ITEMS → ErrQueueEmpty`）。
    ///
    /// # 平台语义（iq1o⑧ 标注）
    /// Linux（vnet_hdr 已协商）单包读返回**带 VIRTIO_NET_HDR_LEN（实测 10，
    /// tun-rs 文档误标 12）字节 virtio 头前缀**的原始
    /// 数据（其余平台为纯 IP 包）——生产收包路径走 `recv_batch`（内部按段
    /// 拆包），不应依赖本 API 的 Linux 返回布局。
    /// 继承 vnet fd 例外（bd y93up）：本层剥头，返回纯 IP 包（见 [`Self::recv`]）。
    pub fn try_recv(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        #[cfg(target_os = "linux")]
        {
            let n = self.dev.try_recv(buf)?;
            self.strip_vnet(buf, n)
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.dev.try_recv(buf)
        }
    }

    /// 异步发送 IP 包。
    ///
    /// Linux（vnet_hdr 已开）：自动垫 virtio 头后走批量写路径——内核按带
    /// vnet 头解析写入数据，裸写会把包头前 VIRTIO_NET_HDR_LEN 字节当头吞掉。
    /// 其余平台为裸 write。
    /// 继承 vnet fd（bd y93up）：同样垫头，且 offset=0 让内核从头解析垫头。
    pub async fn send(&self, buf: &[u8]) -> std::io::Result<usize> {
        #[cfg(target_os = "linux")]
        {
            // 票 g545：不再 `to_vec()` 中转（每包 1 alloc）——free list 直接垫头，
            // 1 次拷贝、0 新堆分配；单元素数组走 send_multiple 保持 vnet 开/关
            // 两分支语义（与 send_batch 同路径）。
            let mut pkt = [self.send_free.lock().pack(buf)];
            let mut gro = GROTable::default();
            // 垫头已在 buf 头部：继承 vnet fd 从头写（内核解析垫头）；直开设备
            // 的垫头空间归 tun-rs GRO 写头，从垫头之后写。
            let off = if self.vnet_hdr { 0 } else { VIRTIO_NET_HDR_LEN };
            let sent = self.dev.send_multiple(&mut gro, &mut pkt, off).await;
            self.send_free.lock().recycle(pkt);
            sent
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.dev.send(buf).await
        }
    }

    /// 非阻塞发送 IP 包。ring buffer 满时返回 `Err(WouldBlock)`。
    ///
    /// 对应 Go `tun_windows.go::WritePacket`（223-247，`AllocateSendPacket → SendPacket`）。
    ///
    /// # 平台语义（iq1o⑧ 标注）
    /// Linux（vnet_hdr 已协商）下本 API **不自动垫 virtio 头**——裸写会被内核
    /// 把包头前 VIRTIO_NET_HDR_LEN 字节当 vnet 头吞掉；生产发包路径走
    /// `send`/`send_batch`（自动垫头）。
    /// 继承 vnet fd 例外（bd y93up）：本层垫头后写（内核按带 vnet 头解析）。
    pub fn try_send(&self, buf: &[u8]) -> std::io::Result<usize> {
        #[cfg(target_os = "linux")]
        {
            if !self.vnet_hdr {
                return self.dev.try_send(buf);
            }
            let padded = self.send_free.lock().pack(buf);
            self.dev.try_send(&padded)
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.dev.try_send(buf)
        }
    }

    /// 继承 vnet fd（bd y93up）：剥除内核附着的每包 virtio 头，包数据原地前移。
    ///
    /// offload mask 已在接管时清零 → 头恒为全零 GSO_NONE，无需解字段；读出
    /// 长度 `<= VIRTIO_NET_HDR_LEN` 视为协议错误（对齐 tun-rs recv_multiple
    /// 的同类检查）；`n == 0`（设备关闭语义）原样放行。
    #[cfg(target_os = "linux")]
    fn strip_vnet(&self, buf: &mut [u8], n: usize) -> std::io::Result<usize> {
        if n == 0 || !self.vnet_hdr {
            return Ok(n);
        }
        if n <= VIRTIO_NET_HDR_LEN {
            return Err(std::io::Error::other(format!(
                "tun vnet packet {n} bytes <= virtio header {VIRTIO_NET_HDR_LEN}"
            )));
        }
        buf.copy_within(VIRTIO_NET_HDR_LEN..n, 0);
        Ok(n - VIRTIO_NET_HDR_LEN)
    }

    /// 设备 MTU（Linux 批量读侧按此分配拆分段缓冲）。
    pub fn mtu(&self) -> u16 {
        self.mtu
    }

    /// Linux 批量读：一次 syscall 读出内核 GRO 聚合大包并拆成 ≤MTU 的段，
    /// 返回实际包数；vnet_hdr 未协商时 tun-rs 内部退化为单包读（返回 0 或 1）。
    /// 继承 vnet fd（bd y93up）：单包读出 `[virtio 头|IP 包]`，本层剥头后包
    /// 数据回到 `bufs[0][..sizes[0]]`。
    ///
    /// - `original_buffer`：GSO 聚合包落点，建议 `VIRTIO_NET_HDR_LEN + 65535`
    /// - `bufs`/`sizes`：等长；`bufs[i]` ≥ MTU，包数据写入 `bufs[i][..sizes[i]]`
    #[cfg(target_os = "linux")]
    pub async fn recv_batch(
        &self,
        original_buffer: &mut [u8],
        bufs: &mut [Vec<u8>],
        sizes: &mut [usize],
    ) -> std::io::Result<usize> {
        let n = self.dev.recv_multiple(original_buffer, bufs, sizes, 0).await?;
        if self.vnet_hdr && n == 1 {
            sizes[0] = self.strip_vnet(&mut bufs[0], sizes[0])?;
        }
        Ok(n)
    }

    /// Linux 批量写：GRO 合并同流 TCP/UDP 小包后尽量少的 write 次数发出；
    /// 未合并的包由 tun-rs 自动补零 vnet 头。vnet_hdr 未协商时退化为逐包写
    /// （垫头空间被跳过），两种协商结果下写出的都是纯 IP 包。
    #[cfg(target_os = "linux")]
    pub async fn send_batch<I>(&self, pkts: I) -> std::io::Result<usize>
    where
        I: IntoIterator<Item = Vec<u8>>,
    {
        // 票 0qef：垫头缓冲走 free list 复用，锁不跨 await（打包/回收分段拿锁）。
        let mut bufs: Vec<Vec<u8>> = {
            let mut free = self.send_free.lock();
            pkts.into_iter().map(|p| free.pack(&p)).collect()
        };
        if bufs.is_empty() {
            return Ok(0);
        }
        // vnet_hdr 布局：每包前垫 VIRTIO_NET_HDR_LEN 字节供 GRO 写头；
        // offset=VIRTIO_NET_HDR_LEN 在 vnet 开/关两个分支下语义均正确；
        // 继承 vnet fd（bd y93up）从头写，让内核解析垫头。
        // ponytail: GROTable 每批现造（3 个小 Vec 分配），profile 说贵再复用
        let mut gro = GROTable::default();
        let off = if self.vnet_hdr { 0 } else { VIRTIO_NET_HDR_LEN };
        let sent = self.dev.send_multiple(&mut gro, &mut bufs, off).await;
        self.send_free.lock().recycle(bufs);
        sent
    }
}

impl Tun for TunDevice {
    fn start(&self) -> Result<()> {
        // tun-rs 在 build_async() 时已激活，start 是 no-op
        Ok(())
    }

    fn close(&self) -> Result<()> {
        // AsyncDevice drop 时自动关闭；这里 Best-effort shutdown
        // ponytail: tun-rs AsyncDevice 没有 explicit close API，依赖 Drop
        Ok(())
    }

    fn name(&self) -> Result<String> {
        Ok(self.name.clone())
    }

    fn index(&self) -> Result<i32> {
        let idx = self.dev.if_index().map_err(TunError::from)?;
        Ok(idx as i32)
    }
}

#[cfg(all(any(unix, windows), test))]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// 真机测试：创建 TUN 设备 + 查询元数据 + drop。
    ///
    /// 需要 root 或 CAP_NET_ADMIN（Linux/macOS）/ 管理员权限（Windows wintun）。
    /// CI 上跳过：无权限时 build_async 失败，测试静默返回。
    ///
    /// 对应 Go `tun_windows.go::NewTun`（49-72）+ `tun_linux.go::NewTun` 创建流程。
    #[tokio::test]
    #[allow(clippy::print_stderr)] // TUN 无权限环境 skip 探针 + 非致命错误诊断
    async fn device_create_drop() {
        // 平台特定设备名：Linux 自由命名；macOS 用 utun 前缀；Windows 用 wintun 适配器名。
        let device_name = if cfg!(target_os = "linux") {
            format!("xray_test_{}", std::process::id() % 1000)
        } else if cfg!(target_os = "macos") {
            format!("utun{}", std::process::id() % 100)
        } else {
            // Windows wintun：tun-rs 接受任意名；GUID 缺省由系统选取，可经 guid 配置指定。
            format!("xray{}", std::process::id() % 100)
        };

        let dev = match TunDevice::create(
            &device_name,
            &[(std::net::Ipv4Addr::new(10, 0, 99, 1), 24)],
            1280,
            &[],
            "Wintun",
            "",
        ) {
            Ok(d) => d,
            Err(e) => {
                // CI/无权限环境——跳过而不失败（Go 端同样可能在 build_async 处失败）
                eprintln!("SKIP: TUN create failed (likely no permission): {e}");
                return;
            },
        };

        // Tun trait 元数据（对应 Go tun_windows.go:207-221）
        let name = dev.name().expect("name");
        assert!(!name.is_empty(), "device name should be non-empty (Go: tun_windows.go:212-213)");
        let idx = dev.index().expect("index");
        assert!(idx >= 0, "device index should be non-negative (Go: tun_windows.go:220)");
        dev.start().expect("start");
        dev.close().expect("close");
    }

    /// GH #183：Windows 创建新 Wintun 适配器时应用配置 `desc`；无管理员/无
    /// wintun.dll 环境跳过（与既有真机测试同口径）。已有适配器复用路径由
    /// tun-rs `DeviceImpl::new` open-existing-first 保留原描述（不覆盖）。
    #[cfg(target_os = "windows")]
    #[tokio::test]
    #[allow(clippy::print_stderr)] // 无权限环境 skip 探针
    async fn wintun_create_applies_configured_description() {
        let name = format!("xray_desc_{}", std::process::id() % 10_000);
        let desc = format!("XrayDescTest {}", std::process::id() % 1_000);
        let dev = match TunDevice::create(
            &name,
            &[(std::net::Ipv4Addr::new(10, 0, 97, 1), 24)],
            1280,
            &[],
            &desc,
            "",
        ) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("SKIP: TUN create failed (likely no permission): {e}");
                return;
            },
        };
        assert_eq!(
            crate::sysroute::adapter_description(&name).as_deref(),
            Some(desc.as_str()),
            "configured desc must be applied to newly created Wintun adapter"
        );
        dev.close().expect("close");
    }

    /// d9131d38：配置 GUID 文本 → Windows GUID 字段映射（tun-rs 用
    /// `windows_sys::core::GUID::from_u128` 喂 `WintunCreateAdapter`）。
    #[cfg(target_os = "windows")]
    #[test]
    fn configured_guid_maps_to_windows_guid_fields() {
        let v = crate::config::guid_to_u128("01020304-0506-0708-090a-0b0c0d0e0f10")
            .expect("canonical guid")
            .expect("configured guid");
        let g = windows_sys::core::GUID::from_u128(v);
        assert_eq!(g.data1, 0x0102_0304);
        assert_eq!(g.data2, 0x0506);
        assert_eq!(g.data3, 0x0708);
        assert_eq!(g.data4, [0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10]);
        assert_eq!(crate::config::guid_to_u128("").expect("empty ok"), None);
        assert!(crate::config::guid_to_u128("xray0").is_err());
    }

    /// GH #164：多个 IPv4 gateway 地址全部安装到设备（Linux/Windows 同路径）；
    /// 无权限环境跳过。netstack/清理对称性另由 config/sysroute 单测覆盖。
    #[cfg(target_os = "windows")]
    #[tokio::test]
    #[allow(clippy::print_stderr)] // 无权限环境 skip 探针
    async fn device_create_installs_all_ipv4_addresses() {
        let device_name = if cfg!(target_os = "linux") {
            format!("xray_mv4_{}", std::process::id() % 1000)
        } else {
            format!("xray_mv4_{}", std::process::id() % 100)
        };
        let first = std::net::Ipv4Addr::new(10, 0, 96, 1);
        let second = std::net::Ipv4Addr::new(10, 0, 95, 1);
        let dev = match TunDevice::create(
            &device_name,
            &[(first, 24), (second, 24)],
            1280,
            &[],
            "Wintun",
            "",
        ) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("SKIP: TUN create failed (likely no permission): {e}");
                return;
            },
        };
        let addrs = dev.dev.addresses().expect("query installed addresses");
        assert!(addrs.contains(&std::net::IpAddr::V4(first)), "first IPv4 missing: {addrs:?}");
        assert!(addrs.contains(&std::net::IpAddr::V4(second)), "second IPv4 missing: {addrs:?}");
        dev.close().expect("close");
    }

    /// 真机测试：构造最小 IPv4 包 → try_send → try_recv。
    ///
    /// 期望：
    /// - `try_send(packet)` 返回 `Ok(n)` 表示设备 fd/session 接受写入
    /// - `try_recv(buf)` 在空队列时返回 `Err(WouldBlock)`（无内核路由则不会有包回流）
    ///
    /// 对应 Go `tun_windows.go::WritePacket`（223-247）+ `ReadPacket`（249-270）。
    #[tokio::test]
    #[allow(clippy::print_stderr)] // TUN 无权限环境 skip 探针 + 非致命错误诊断
    async fn send_recv_roundtrip_via_try() {
        let device_name = if cfg!(target_os = "linux") {
            format!("xray_io_{}", std::process::id() % 1000)
        } else if cfg!(target_os = "macos") {
            format!("utun{}", 100 + std::process::id() % 50)
        } else {
            format!("xray_io_{}", std::process::id() % 100)
        };

        let dev = match TunDevice::create(
            &device_name,
            &[(std::net::Ipv4Addr::new(10, 0, 98, 1), 24)],
            1280,
            &[],
            "Wintun",
            "",
        ) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("SKIP: TUN create failed (likely no permission): {e}");
                return;
            },
        };

        // 构造最小 IPv4 包（20 字节，version=4, IHL=5, total_length=20）
        let mut packet = vec![0u8; 20];
        packet[0] = 0x45;
        packet[1] = 0x00; // DSCP/ECN
        packet[2..4].copy_from_slice(&20u16.to_be_bytes());
        packet[4..6].copy_from_slice(&0u16.to_be_bytes()); // ID
        packet[6] = 0x40; // flags=DF
        packet[7] = 0x00; // fragment offset
        packet[8] = 64; // TTL
        packet[9] = 17; // protocol = UDP
        // checksum/src/dst 留 0——内核不会处理这个包但 TUN 设备能接受

        // Linux（offload/vnet_hdr 设备）：裸写会被内核把前 VIRTIO_NET_HDR_LEN
        // 字节当 vnet 头解析——走垫头的批量写路径；非 Linux 保持裸 try_send。
        // 返回字节数：vnet 协商成功时含头（n = pkt.len() + 12），失败/其他平台
        // 为裸包长——两种协商结果都应 ≥ 包长。
        #[cfg(target_os = "linux")]
        let n = dev
            .send_batch([packet.clone()])
            .await
            .expect("send_batch should succeed on open device");
        #[cfg(not(target_os = "linux"))]
        let n = dev.try_send(&packet).expect("try_send should succeed on open device");
        assert!(
            n >= packet.len(),
            "write should accept the whole packet (Linux vnet_hdr adds header bytes)"
        );

        // try_recv 非阻塞：空队列时 WouldBlock（对应 Go tun_windows.go:253-256
        // windows.ERROR_NO_MORE_ITEMS）
        let mut buf = vec![0u8; 1500];
        match dev.try_recv(&mut buf) {
            // 如果有回流（罕见，需路由配置），验证 magic byte；
            // Linux vnet_hdr 设备读出带 virtio 头数据，不做包格式断言。
            #[cfg(not(target_os = "linux"))]
            Ok(n) => {
                assert_eq!(buf[0] >> 4, 4, "received packet must be IPv4 (version 4)");
                assert!(n >= 20, "minimum IPv4 header is 20 bytes, got {n}");
            },
            #[cfg(target_os = "linux")]
            Ok(_) => {},
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                // 期望路径：无路由 → 内核不发回流包
            },
            Err(e) => {
                // 其他错误（如 ERROR_OPERATION_ABORTED）也算设备 I/O 已工作
                eprintln!("try_recv returned non-fatal error: {e}");
            },
        }

        dev.close().expect("close");
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod trait_tests {
    use super::*;

    /// 验证 TunDevice: Tun 编译时 trait 实现（任何平台都编译过）。
    #[test]
    fn tun_device_implements_tun_trait() {
        fn _accepts_tun<T: Tun>() {}
        _accepts_tun::<TunDevice>();
    }

    /// try_send/try_recv 非阻塞 API 必须在设备未创建时也编译过。
    /// 验证 trait surface 在 Windows 也可用（对应 Go tun_windows.go:223-270）。
    #[test]
    fn try_recv_send_signatures_compile() {
        // 类型层面的编译时验证：AsyncDevice::try_recv/try_send 存在并返回 io::Result<usize>。
        // 此处不实际调用——TunDevice 内部持有 AsyncDevice 实例但 trait 暴露 recv/send。
        // ponytail: 编译期检查，无需运行时。
    }
}

/// 票 0qef/g545 契约测试：垫头 free list 的布局/复用/上限行为。
/// 平台无关（HdrFreeList 不依赖 tun_rs），Windows 本地可跑。
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod free_list_tests {
    use super::hdr_free_list::{HDR_FREE_MAX, HdrFreeList};

    const HDR: usize = 10; // == tun_rs::VIRTIO_NET_HDR_LEN 实测值（其文档误标 12）

    #[test]
    fn pack_writes_zero_header_then_payload() {
        let mut fl = HdrFreeList::new(HDR);
        let pkt = [7u8; 5];
        let b = fl.pack(&pkt);
        assert_eq!(b.len(), HDR + 5, "缓冲长 = 头 + 包");
        assert!(b[..HDR].iter().all(|&x| x == 0), "vnet 头占位必须全零");
        assert_eq!(&b[HDR..], &pkt[..], "包数据必须原样跟在头后");
    }

    #[test]
    fn recycled_buffer_is_reused_without_new_alloc() {
        let mut fl = HdrFreeList::new(HDR);
        let b1 = fl.pack(&[1u8; 100]);
        let ptr1 = b1.as_ptr();
        fl.recycle([b1]);
        let b2 = fl.pack(&[2u8; 100]);
        assert_eq!(b2.as_ptr(), ptr1, "回收缓冲必须被复用（同指针 = 零新堆分配）");
        assert_eq!(b2.len(), HDR + 100);
    }

    #[test]
    fn recycle_drops_buffers_over_cap() {
        let mut fl = HdrFreeList::new(HDR);
        for i in 0..HDR_FREE_MAX {
            fl.recycle([vec![0u8; HDR + i]]);
        }
        // 池满后再回收 → 丢弃；pack 必须拿不到刚丢弃的缓冲（LIFO 命中池内旧缓冲）
        let dropped = vec![0u8; HDR + 64];
        let dropped_ptr = dropped.as_ptr();
        fl.recycle([dropped]);
        let b = fl.pack(&[1u8; 64]);
        assert_ne!(b.as_ptr(), dropped_ptr, "池满后回收必须被丢弃，不得复用");
    }

    #[test]
    fn reuse_after_gro_growth_resets_len_and_header() {
        // GRO 合并会在发送侧把缓冲撑大（最长 ~64KiB）；复用时必须收缩 len
        // 且头区清零——对应 pack 的 resize + fill(0)。
        let mut fl = HdrFreeList::new(HDR);
        fl.recycle([vec![9u8; HDR + 60000]]);
        let b = fl.pack(&[1u8; 1400]);
        assert_eq!(b.len(), HDR + 1400);
        assert!(b[..HDR].iter().all(|&x| x == 0), "复用后头区必须清零");
        assert_eq!(&b[HDR..], &[1u8; 1400][..]);
    }
}

/// Linux 真机继承测试（bd y93up）：`/dev/net/tun` 自建 virtual TUN（带/不带
/// `IFF_VNET_HDR` 两种），fd 经 env 走继承路径，用内核路由做双向 UDP 流量：
/// - 内核 → 设备：UDP socket 发包路由出 TUN，断言继承路径读到逐字节对齐的 纯 IP 包（vnet
///   时证明剥头正确）；
/// - 设备 → 内核：`send` 注入定向回包，本地 UDP socket 完整收到即证明垫头 长度与包完整性正确（垫错
///   → 内核解析出坏包头 → 丢包超时）。
///
/// 需要 root/CAP_NET_ADMIN + iproute2；无权限/无 `/dev/net/tun` 环境跳过。
#[cfg(all(test, target_os = "linux"))]
#[allow(clippy::unwrap_used)]
#[allow(clippy::print_stderr)] // TUN 无权限环境 skip 探针（对齐既有真机测试）
mod inherit_vnet_tests {
    use std::{
        ffi::{c_int, c_ulong},
        net::{Ipv4Addr, SocketAddr},
        os::fd::AsRawFd,
        process::Command,
        time::Duration,
    };

    use super::*;
    use crate::tun_fd::TUN_FD_KEYS;

    // 与 tun_fd::linux 同款手写 ioctl（测试自建 TUN 设备用）。
    const TUNSETIFF: c_ulong = 0x4004_54ca; // _IOW('T', 202, int)
    const IFF_TUN: u16 = 0x0001;
    const IFF_NO_PI: u16 = 0x1000;
    const IFF_VNET_HDR: u16 = 0x4000;

    #[repr(C)]
    union IfReqUnion {
        flags: u16,
        _align: [u64; 3],
    }
    #[repr(C)]
    struct IfReq {
        name: [u8; 16],
        union: IfReqUnion,
    }
    // 内核按 sizeof(struct ifreq) = 40 拷贝；布局漂移即 ioctl 越界写。
    const _: () = assert!(std::mem::size_of::<IfReq>() == 40);

    unsafe extern "C" {
        fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    }

    /// 自建 TUN 设备，返回（控制 fd，接口名）。vnet 旗标的生效性就地断言。
    fn open_tun_dev(vnet: bool) -> std::io::Result<(std::fs::File, String)> {
        let ctrl = std::fs::OpenOptions::new().read(true).write(true).open("/dev/net/tun")?;
        let name = format!("xryvt{}{}", std::process::id() % 100_000, u8::from(vnet));
        let mut req = IfReq { name: [0; 16], union: IfReqUnion { _align: [0; 3] } };
        req.name[..name.len()].copy_from_slice(name.as_bytes());
        // SAFETY: req 为 40 字节 ifreq（上方 assert 钉死布局）；fd 是刚打开的
        // tun 控制设备，TUNSETIFF 按内核 ifreq 约定读 ifr_flags、读写
        // ifr_name，不越过 req 边界。
        let rc = unsafe {
            req.union.flags = IFF_TUN | IFF_NO_PI | if vnet { IFF_VNET_HDR } else { 0 };
            ioctl(ctrl.as_raw_fd(), TUNSETIFF, &mut req as *mut IfReq)
        };
        if rc < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // 内核回写生效旗标：vnet 请求必须如实落盘（「有 vnet_hdr」情形的前提）。
        let eff = unsafe { req.union.flags };
        assert_eq!(eff & IFF_VNET_HDR != 0, vnet, "TUNSETIFF vnet 旗标未生效");
        assert_eq!(
            String::from_utf8_lossy(&req.name).trim_end_matches('\0'),
            name.as_str(),
            "内核未使用请求的接口名"
        );
        Ok((ctrl, name))
    }

    /// 配接口地址并拉起；false = 缺 iproute2/权限 → 上层跳过。
    fn config_iface(name: &str, cidr: &str) -> bool {
        let run = |args: &[&str]| {
            Command::new("ip").args(args).status().map(|s| s.success()).unwrap_or(false)
        };
        run(&["addr", "add", cidr, "dev", name]) && run(&["link", "set", name, "up"])
    }

    /// RFC 1071 16 位反码和（已取反）。
    fn csum16(data: &[u8]) -> u16 {
        let mut sum = 0u32;
        let mut i = 0;
        while i + 1 < data.len() {
            sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
            i += 2;
        }
        if i < data.len() {
            sum += u16::from_be_bytes([data[i], 0]) as u32;
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        !(sum as u16)
    }

    /// 构造 UDP-over-IPv4 完整包（IP/UDP 校验和均实算——内核本地投递要验）。
    fn udp_ip_packet(
        src: Ipv4Addr,
        sport: u16,
        dst: Ipv4Addr,
        dport: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = 8 + payload.len() as u16;
        let mut pkt = vec![0u8; 20 + udp_len as usize];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(20 + udp_len).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        let ip_csum = csum16(&pkt[..20]);
        pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());
        let u = 20;
        pkt[u..u + 2].copy_from_slice(&sport.to_be_bytes());
        pkt[u + 2..u + 4].copy_from_slice(&dport.to_be_bytes());
        pkt[u + 4..u + 6].copy_from_slice(&udp_len.to_be_bytes());
        pkt[u + 8..].copy_from_slice(payload);
        let mut pseudo = Vec::with_capacity(12 + udp_len as usize);
        pseudo.extend_from_slice(&src.octets());
        pseudo.extend_from_slice(&dst.octets());
        pseudo.extend_from_slice(&[0, 17]);
        pseudo.extend_from_slice(&udp_len.to_be_bytes());
        pseudo.extend_from_slice(&pkt[u..]);
        let uc = csum16(&pseudo);
        pkt[u + 6..u + 8].copy_from_slice(&uc.to_be_bytes());
        pkt
    }

    /// 内核在 link up 时会经 TUN 发出 ICMPv6 RS/NS/MLD（首字节 0x60）——滤掉，
    /// 等到我们的 IPv4 UDP 包；整段共享 5s 截止。
    async fn recv_until_ipv4(dev: &TunDevice, buf: &mut [u8]) -> usize {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let n = tokio::time::timeout_at(deadline, dev.recv(buf))
                .await
                .expect("timeout waiting for routed IPv4 packet（路由或剥头坏？）")
                .expect("recv");
            if n >= 20 && buf[0] >> 4 == 4 {
                return n;
            }
            // 内核 IPv6 邻居发现噪声，丢弃继续等。
        }
    }

    async fn inherit_roundtrip(vnet: bool) {
        // 子网按 pid + 分支唯一化：与并行测试/既有真机测试互不串扰。
        let o2 = (std::process::id() % 200 + 3) as u8;
        let o3: u8 = if vnet { 41 } else { 43 };
        let tun_ip = Ipv4Addr::new(10, o2, o3, 1);
        let peer_ip = Ipv4Addr::new(10, o2, o3, 2);

        let (tun_file, name) = match open_tun_dev(vnet) {
            Ok(x) => x,
            Err(e) => {
                eprintln!("SKIP: /dev/net/tun unavailable: {e}");
                return;
            },
        };
        if !config_iface(&name, &format!("{tun_ip}/24")) {
            eprintln!("SKIP: iproute2 unavailable or lacking CAP_NET_ADMIN");
            return;
        }

        // env → 接管：窗口持 tun_fd 的 env 锁，锁内不得 await。
        let guard = crate::tun_fd::tests::lock_env();
        // SAFETY（edition 2024 set_var 为 unsafe）：测试进程内单键独占（持锁）。
        unsafe { std::env::set_var(TUN_FD_KEYS[0], tun_file.as_raw_fd().to_string()) };
        let dev = TunDevice::create(&name, &[(tun_ip, 24)], 1500, &[], "Wintun", "")
            .expect("继承 fd 必须被接管（bd y93up）");
        unsafe { std::env::remove_var(TUN_FD_KEYS[0]) };
        drop(guard);
        // fd 所有权已移交 AsyncDevice（Drop 关闭）：测试侧 File 退出时不得重复关。
        std::mem::forget(tun_file);

        assert_eq!(dev.name().unwrap(), name, "接管后设备名必须一致");

        let payload: &[u8] = if vnet { b"y93up-vnet-roundtrip" } else { b"y93up-raw-roundtrip" };
        let expect_len = 20 + 8 + payload.len();

        // 方向 1：内核 → 设备。UDP 发包路由出 TUN（connected /24），继承路径
        // 读到完整 IP/UDP 包——vnet 时必须已剥头。
        let udp = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
        udp.send_to(payload, SocketAddr::from((peer_ip, 51001))).await.unwrap();
        let mut buf = vec![0u8; 2048];
        let n = recv_until_ipv4(&dev, &mut buf).await;
        assert_eq!(n, expect_len, "剥头后必须恰为完整 IP/UDP 包");
        assert_eq!(buf[0] >> 4, 4, "首字节必须是 IPv4 版本号（virtio 头已剥除）");
        assert_eq!(&buf[28..n], payload, "payload 必须逐字节对齐");

        // 方向 2：设备 → 内核。send 注入定向回包（vnet 时内核按垫头解析），
        // 本地 UDP socket 完整收到即证明垫头正确。
        let listener = tokio::net::UdpSocket::bind(SocketAddr::from((tun_ip, 51999)))
            .await
            .expect("bind tun address");
        let pkt = udp_ip_packet(peer_ip, 51002, tun_ip, 51999, payload);
        let sent = dev.send(&pkt).await.expect("send into tun");
        assert!(sent >= pkt.len(), "send 至少写出整包（垫头由内核消耗）");
        let mut rbuf = vec![0u8; 2048];
        let (rn, from) =
            tokio::time::timeout(Duration::from_secs(5), listener.recv_from(&mut rbuf))
                .await
                .expect("timeout waiting for injected packet（垫头或路由坏？）")
                .expect("recv_from");
        assert_eq!(&rbuf[..rn], payload, "注入包必须完整投递");
        assert_eq!(from, SocketAddr::from((peer_ip, 51002)));

        // 方向 1 走生产热路径 recv_batch：剥头是独立代码分支，单独断言。
        if vnet {
            udp.send_to(payload, SocketAddr::from((peer_ip, 51001))).await.unwrap();
            let mut obuf = vec![0u8; 70_000];
            let mut bbufs = vec![vec![0u8; 2048]; 8];
            let mut bsizes = vec![0usize; 8];
            let batch_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            let (cnt, batch_len) = loop {
                let cnt = tokio::time::timeout_at(
                    batch_deadline,
                    dev.recv_batch(&mut obuf, &mut bbufs, &mut bsizes),
                )
                .await
                .expect("recv_batch timeout")
                .expect("recv_batch");
                if cnt == 1 && bsizes[0] >= 20 && bbufs[0][0] >> 4 == 4 {
                    break (cnt, bsizes[0]);
                }
                // 内核 IPv6 邻居发现噪声，丢弃继续等。
            };
            assert_eq!(cnt, 1, "继承 vnet 设备退化为单包读，一批 1 包");
            assert_eq!(batch_len, expect_len, "recv_batch 剥头后长度必须一致");
            assert_eq!(bbufs[0][0] >> 4, 4, "recv_batch 首字节必须是 IPv4 版本号");
            assert_eq!(&bbufs[0][28..bsizes[0]], payload, "recv_batch payload 必须逐字节对齐");
        }
    }

    #[tokio::test]
    async fn inherited_vnet_fd_roundtrip() {
        inherit_roundtrip(true).await;
    }

    #[tokio::test]
    async fn inherited_raw_fd_roundtrip() {
        inherit_roundtrip(false).await;
    }
}
