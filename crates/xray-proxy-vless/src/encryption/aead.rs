//! VLESS encryption AEAD wrapper。
//!
//! 对齐 Go `proxy/vless/encryption/common.go` 的 `NewAEAD`/`Seal`/`Open`/`IncreaseNonce`：
//! blake3 `DeriveKey` 派生 32 字节密钥 → AES-256-GCM 或 ChaCha20-Poly1305 + 自增 nonce。
//! nonce 达到全 0xFF（MaxNonce）时调用方应重新派生 AEAD（对应 Go `MaxNonce`）。
//!
//! AEAD 本体走 ring（BoringSSL 派生汇编：AES-NI + PCLMULQDQ 硬件交错）——RustCrypto
//! `aes-gcm 0.11` 的 CTR/GHASH 未交错（TODO tarcieri，AEADs#74），单核 seal+open
//! ~0.90 ns/B vs ring ~0.40（bd 3qcfi：vision_enc 残差主导项）。同算法同 wire，
//! 密文/tag 逐字节不变。

use ring::aead::{AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use xray_common::alloc_site;

use crate::error::{Result, VlessError};

/// Nonce 字节长度（AES-GCM/ChaCha20-Poly1305 标准 12 字节）。
pub const NONCE_LEN: usize = 12;

/// GCM/Poly1305 认证标签长度。
pub const TAG_LEN: usize = 16;

/// MaxNonce：全 0xFF，对应 Go `MaxNonce = bytes.Repeat([]byte{255}, 12)`。
///
/// nonce 达到此值后必须重新派生密钥（防 nonce 复用）。
pub const MAX_NONCE: [u8; NONCE_LEN] = [0xFF; NONCE_LEN];

/// VLESS 加密 AEAD：blake3 派生密钥 + AES-GCM/ChaCha20-Poly1305（ring）+ 自增 nonce。
///
/// 对应 Go 的 `*AEAD`。`nonce = None` 时先 `IncreaseNonce` 再用新 nonce（小端 +1），
/// 与 Go `AEAD.Seal(dst, nil, ...)` 行为一致。
pub struct Aead {
    key: LessSafeKey,
    nonce: [u8; NONCE_LEN],
}

impl Aead {
    /// 创建：`blake3.DeriveKey(context, key)` → 32B 密钥 → AES-GCM（`use_aes`）或 ChaCha20。
    ///
    /// 对应 Go `NewAEAD(ctx, key, useAES)`。
    pub fn new(context: &[u8], key: &[u8], use_aes: bool) -> Self {
        // SAFETY: blake3 derive_key 在算法层面把 context 当字节序列哈希，不执行 UTF-8 语义操作。
        // Go lukechampine blake3 的 DeriveKey 接受任意字节 context（Go string = []byte）。
        // 协议中 context（iv / 密钥哈希 / 密文切片等）可能含任意字节，为 wire 兼容必须按字节处理。
        // blake3 crate 的 &str 限制是 API 设计选择（鼓励可读 context），底层处理字节，故 unchecked
        // 安全。
        let ctx_str = unsafe { std::str::from_utf8_unchecked(context) };
        let derived = blake3::derive_key(ctx_str, key);
        let algorithm = if use_aes { &AES_256_GCM } else { &CHACHA20_POLY1305 };
        // UnboundKey::new 仅在密钥长度不匹配算法要求时失败；blake3::derive_key 恒输出
        // 32B（两种算法的密钥长度），该分支构造上不可达。
        let unbound = UnboundKey::new(algorithm, &derived).expect("derived key is always 32 bytes");
        Self { key: LessSafeKey::new(unbound), nonce: [0u8; NONCE_LEN] }
    }

    /// 当前 nonce（不可变借用）。
    pub fn nonce(&self) -> &[u8; NONCE_LEN] {
        &self.nonce
    }

    /// nonce 是否达到 MaxNonce（全 0xFF）。
    pub fn is_max(&self) -> bool {
        self.nonce == MAX_NONCE
    }

    /// 测试专用：直接钉 nonce（MaxNonce 轮换需 2^96 条记录，真实流量无法构造）。
    #[cfg(test)]
    pub(crate) fn set_nonce_for_test(&mut self, nonce: [u8; NONCE_LEN]) {
        self.nonce = nonce;
    }

    /// nonce 小端 +1（对齐 Go `IncreaseNonce`：`nonce[11]++` 进位向 `nonce[0]`）。
    ///
    /// MaxNonce（全 0xFF）自然溢出回绕为全 0（Go common.go:184-191 同语义）：
    /// 耗尽记录以旧钥 nonce 0 收尾，随后由调用方（CommonConn）以该记录换派生新 AEAD。
    fn increase_nonce(&mut self) {
        for i in (0..NONCE_LEN).rev() {
            self.nonce[i] = self.nonce[i].wrapping_add(1);
            if self.nonce[i] != 0 {
                break;
            }
        }
    }

    /// 加密：附加密文到 `dst`。`nonce = None` 时先用内部 nonce（递增后再用，对齐 Go）。
    ///
    /// 对应 Go `AEAD.Seal(dst, nonce, plaintext, additionalData)`，`nonce=nil` 时先
    /// `IncreaseNonce`。
    ///
    /// # Errors
    /// 底层 AEAD 加密失败（罕见，多为密钥/nonce 异常）返回 [`VlessError::Other`]。
    pub fn seal(
        &mut self,
        dst: &mut Vec<u8>,
        nonce: Option<&[u8; NONCE_LEN]>,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<()> {
        // 站点归因（z02z8）：enc 封装唯一堆分配点（密文 Vec + dst 追加；数据面
        // 走零分配的 seal_in_place，此处量的是握手/非池路径封装成本）。
        let _site = alloc_site::enter(alloc_site::VLESS_ENC_SEAL);
        let used: [u8; NONCE_LEN] = match nonce {
            Some(n) => *n,
            None => {
                self.increase_nonce();
                self.nonce
            },
        };
        // ring 只有原地 API：握手路径经临时缓冲（明文 → 密文 + tag）再追加到 dst。
        let mut buf = plaintext.to_vec();
        let tag = self
            .key
            .seal_in_place_separate_tag(self.nonce_value(used), Aad::from(aad), &mut buf)
            .map_err(|e| VlessError::Other(format!("AEAD seal failed: {e}")))?;
        dst.extend_from_slice(&buf);
        dst.extend_from_slice(tag.as_ref());
        Ok(())
    }

    /// 解密：附加明文到 `dst`。nonce 语义同 [`Aead::seal`]。
    ///
    /// # Errors
    /// 解密失败（密文损坏 / nonce 不匹配 / tag 校验失败）返回 [`VlessError::Other`]。
    pub fn open(
        &mut self,
        dst: &mut Vec<u8>,
        nonce: Option<&[u8; NONCE_LEN]>,
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<()> {
        let used: [u8; NONCE_LEN] = match nonce {
            Some(n) => *n,
            None => {
                self.increase_nonce();
                self.nonce
            },
        };
        let mut buf = ciphertext.to_vec();
        let pt = self
            .key
            .open_in_place(self.nonce_value(used), Aad::from(aad), &mut buf)
            .map_err(|e| VlessError::Other(format!("AEAD open failed: {e}")))?;
        dst.extend_from_slice(pt);
        Ok(())
    }

    /// 原地加密（数据面热路径）：加密 `buf` 全部内容，返回认证 tag 由调用方追加。
    ///
    /// 对应 Go `AEAD.Seal` 的池化 in-place 形态；nonce 语义与 [`Aead::seal`]
    /// 一致（`None` 时先 IncreaseNonce），但全程零堆分配。
    ///
    /// # Errors
    /// 底层 AEAD 加密失败（罕见，多为密钥/nonce 异常）返回 [`VlessError::Other`]。
    pub fn seal_in_place(
        &mut self,
        nonce: Option<&[u8; NONCE_LEN]>,
        buf: &mut [u8],
        aad: &[u8],
    ) -> Result<[u8; TAG_LEN]> {
        let used: [u8; NONCE_LEN] = match nonce {
            Some(n) => *n,
            None => {
                self.increase_nonce();
                self.nonce
            },
        };
        let tag = self
            .key
            .seal_in_place_separate_tag(self.nonce_value(used), Aad::from(aad), buf)
            .map_err(|e| VlessError::Other(format!("AEAD seal failed: {e}")))?;
        let mut out = [0u8; TAG_LEN];
        out.copy_from_slice(tag.as_ref());
        Ok(out)
    }

    /// 原地解密（数据面热路径）：`buf` = 密文 || tag，认证成功后截断为明文。
    ///
    /// 对应 Go `AEAD.Open` 的池化 in-place 形态；nonce 语义与 [`Aead::open`]
    /// 一致（`None` 时先 IncreaseNonce），但全程零堆分配。
    ///
    /// # Errors
    /// 解密失败（密文损坏 / nonce 不匹配 / tag 校验失败）返回 [`VlessError::Other`]。
    pub fn open_in_place(
        &mut self,
        nonce: Option<&[u8; NONCE_LEN]>,
        buf: &mut Vec<u8>,
        aad: &[u8],
    ) -> Result<()> {
        let used: [u8; NONCE_LEN] = match nonce {
            Some(n) => *n,
            None => {
                self.increase_nonce();
                self.nonce
            },
        };
        let pt = self
            .key
            .open_in_place(self.nonce_value(used), Aad::from(aad), buf)
            .map_err(|e| VlessError::Other(format!("AEAD open failed: {e}")))?;
        // ring 成功后明文落在 buf 前缀且不自动截断；失败时缓冲内容未定义（RustCrypto
        // 版失败清零）——调用方失败即断连，不消费残余。
        let plain_len = pt.len();
        buf.truncate(plain_len);
        Ok(())
    }

    /// 构造 ring `Nonce`。
    ///
    /// ring 文档要求同一 key 下 nonce 不重复（`assume_unique_for_key` 契约）——协议层
    /// 满足：nonce 由 `increase_nonce` 自增管理，MaxNonce 触发调用方重建 AEAD（换 key）；
    /// 显式 nonce 的调用方同样承担唯一性。
    fn nonce_value(&self, used: [u8; NONCE_LEN]) -> Nonce {
        Nonce::assume_unique_for_key(used)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// AES-GCM round-trip：两个独立 Aead（同 context/key/use_aes）各自管理 nonce，
    /// seal(None) 与 open(None) 第一次都递增到 ...0001，nonce 匹配解密成功。
    #[test]
    fn aes_seal_open_round_trip() {
        let ctx = b"test-context";
        let key = b"test-key";
        let aad = b"aad-data";

        let mut seal_aead = Aead::new(ctx, key, true);
        let mut open_aead = Aead::new(ctx, key, true);

        let mut ct = Vec::new();
        seal_aead.seal(&mut ct, None, b"hello", aad).unwrap();
        assert_eq!(ct.len(), 5 + 16); // plaintext + GCM tag

        let mut pt = Vec::new();
        open_aead.open(&mut pt, None, &ct, aad).unwrap();
        assert_eq!(pt, b"hello");
    }

    /// ChaCha20-Poly1305 round-trip：同上，验证非 AES 路径。
    #[test]
    fn chacha_seal_open_round_trip() {
        let ctx = b"chacha-ctx";
        let key = b"chacha-key";
        let aad = b"aad";

        let mut seal_aead = Aead::new(ctx, key, false);
        let mut open_aead = Aead::new(ctx, key, false);

        let mut ct = Vec::new();
        seal_aead.seal(&mut ct, None, b"world", aad).unwrap();
        assert_eq!(ct.len(), 5 + 16);

        let mut pt = Vec::new();
        open_aead.open(&mut pt, None, &ct, aad).unwrap();
        assert_eq!(pt, b"world");
    }

    /// nonce 小端递增：首次 ...0001，256 次后进位 ...0100。
    #[test]
    fn nonce_increments_little_endian() {
        let mut a = Aead::new(b"c", b"k", true);
        assert_eq!(&a.nonce, &[0u8; NONCE_LEN]);

        // seal(None) 触发递增，首次变 ...0001
        let mut ct = Vec::new();
        a.seal(&mut ct, None, b"x", b"").unwrap();
        let mut expected = [0u8; NONCE_LEN];
        expected[11] = 1;
        assert_eq!(a.nonce, expected);

        // 连续到 255，下一次进位
        for _ in 0..254 {
            let mut tmp = Vec::new();
            a.seal(&mut tmp, None, b"x", b"").unwrap();
        }
        assert_eq!(a.nonce[11], 255);
        assert_eq!(a.nonce[10], 0);

        let mut tmp = Vec::new();
        a.seal(&mut tmp, None, b"x", b"").unwrap();
        assert_eq!(a.nonce[11], 0);
        assert_eq!(a.nonce[10], 1);
    }

    /// 显式 nonce 加密（不递增内部状态）。
    #[test]
    fn explicit_nonce_does_not_advance_internal() {
        let mut a = Aead::new(b"c", b"k", true);
        let fixed = [0xAA; NONCE_LEN];

        let mut ct = Vec::new();
        a.seal(&mut ct, Some(&fixed), b"data", b"").unwrap();
        // 显式 nonce 不应改变内部 nonce
        assert_eq!(a.nonce, [0u8; NONCE_LEN]);
    }

    /// is_max 在 nonce 达到全 0xFF 时为真。
    #[test]
    fn is_max_nonce_detection() {
        let mut a = Aead::new(b"c", b"k", true);
        assert!(!a.is_max());
        a.nonce = MAX_NONCE;
        assert!(a.is_max());
    }

    /// MaxNonce 时 increase 自然溢出回绕为全 0，再 +1 为 ...01（对齐 Go IncreaseNonce）。
    #[test]
    fn increase_nonce_wraps_at_max() {
        let mut a = Aead::new(b"c", b"k", true);
        a.nonce = MAX_NONCE;
        a.increase_nonce();
        assert_eq!(a.nonce, [0u8; NONCE_LEN]);
        a.increase_nonce();
        let mut expect = [0u8; NONCE_LEN];
        expect[NONCE_LEN - 1] = 1;
        assert_eq!(a.nonce, expect);
    }

    /// 任意字节 context（非 UTF-8）：wire 兼容验证，不应 panic。
    #[test]
    fn non_utf8_context_does_not_panic() {
        let non_utf8: [u8; 16] = [
            0xFF, 0xFE, 0x00, 0x01, 0x80, 0xC0, 0xE0, 0xF0, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x12,
            0x34, 0x56,
        ];
        let mut a = Aead::new(&non_utf8, b"key", true);
        let mut ct = Vec::new();
        a.seal(&mut ct, None, b"compat", b"").unwrap();
        assert!(!ct.is_empty());
    }

    /// in-place 数据面 API round-trip：seal_in_place → open_in_place 字节级等价，
    /// nonce 递增序列与 seal/open 一致。
    #[test]
    fn in_place_round_trip() {
        for use_aes in [true, false] {
            let mut a = Aead::new(b"ctx", b"k", use_aes);
            let mut b = Aead::new(b"ctx", b"k", use_aes);
            let mut buf = b"hello in-place".to_vec();
            let tag = a.seal_in_place(None, &mut buf, b"aad").unwrap();
            buf.extend_from_slice(&tag);
            b.open_in_place(None, &mut buf, b"aad").unwrap();
            assert_eq!(buf, b"hello in-place");
            // 双端 nonce 同步递增到 1（首用递增语义对齐 Go）
            let mut expect = [0u8; NONCE_LEN];
            expect[NONCE_LEN - 1] = 1;
            assert_eq!(a.nonce, expect);
            assert_eq!(b.nonce, expect);
        }
    }

    /// open_in_place 拒绝篡改密文。
    #[test]
    fn open_in_place_rejects_tampered() {
        let mut a = Aead::new(b"ctx", b"k", true);
        let mut b = Aead::new(b"ctx", b"k", true);
        let mut buf = b"payload".to_vec();
        let tag = a.seal_in_place(None, &mut buf, b"").unwrap();
        buf.extend_from_slice(&tag);
        buf[0] ^= 0x01;
        assert!(b.open_in_place(None, &mut buf, b"").is_err());
    }

    /// in-place 与追加式 seal 产出相同密文（同一 nonce 显式指定时逐字节一致）。
    #[test]
    fn in_place_matches_appending_form() {
        let nonce = [7u8; NONCE_LEN];
        let mut a = Aead::new(b"ctx", b"k", true);
        let mut b = Aead::new(b"ctx", b"k", true);

        let mut appended = Vec::new();
        a.seal(&mut appended, Some(&nonce), b"same bytes", b"h").unwrap();

        let mut inplace = b"same bytes".to_vec();
        let tag = b.seal_in_place(Some(&nonce), &mut inplace, b"h").unwrap();
        inplace.extend_from_slice(&tag);
        assert_eq!(appended, inplace);
    }
}
