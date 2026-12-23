//! AEAD (Authenticated Encryption with Associated Data) and stream
//! cipher implementations for Xray-core.
//!
//! This module provides:
//! - **AES-GCM**: Authenticated encryption via ring (hot path)
//! - **AES-CFB**: Stream cipher encryption/decryption via RustCrypto
//! - **AES-CTR**: Counter mode stream cipher via RustCrypto
//! - **ChaCha20**: Stream cipher via RustCrypto
//! - **ChaCha20-Poly1305**: AEAD via RustCrypto
//! - **XChaCha20-Poly1305**: AEAD with extended nonce via RustCrypto
//!
//! # Design
//!
//! The implementation follows the Go `common/crypto` API:
//! - `NewAesGcm(key)` -> AEAD cipher
//! - `NewAesEncryptionStream(key, iv)` -> CFB encryptor
//! - `NewAesDecryptionStream(key, iv)` -> CFB decryptor
//! - `NewAesCtrStream(key, iv)` -> CTR stream
//! - `NewChaCha20Stream(key, iv)` -> ChaCha20 stream
//!
//! # Security
//!
//! - AES-128/192/256 require 16/24/32-byte keys (Go `crypto/aes` parity)
//! - GCM nonces must be 12 bytes
//! - CFB/CTR IVs must be 16 bytes
//! - ChaCha20 keys must be 32 bytes, nonces 8 or 12 bytes
//! - ChaCha20-Poly1305 nonces must be 12 bytes
//! - XChaCha20-Poly1305 nonces must be 24 bytes
//! - All public APIs return `Result` instead of panicking

use std::mem::MaybeUninit;

use aes::{
    Aes128, Aes192, Aes256,
    cipher::{KeyIvInit, StreamCipher},
};
use cfb_mode::{BufDecryptor as CfbDecryptor, BufEncryptor as CfbEncryptor};
use chacha20::ChaCha20;
use chacha20poly1305::{
    ChaCha20Poly1305, XChaCha20Poly1305,
    aead::{Aead, AeadInOut, KeyInit, Payload},
};
use ctr::Ctr128BE;
use ring::aead::{AES_128_GCM, AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};

/// Cryptographic operation errors.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    /// Invalid key length (expected 16, 24 or 32 bytes).
    #[error("invalid key length: expected 16, 24 or 32 bytes, got {0}")]
    InvalidKeyLength(usize),

    /// Invalid nonce/IV length.
    #[error("invalid nonce length: expected {expected} bytes, got {actual}")]
    InvalidNonceLength {
        /// Expected length in bytes.
        expected: usize,
        /// Actual length provided.
        actual: usize,
    },

    /// AEAD authentication failed during decryption.
    #[error("authentication failed: ciphertext may be corrupted or tampered")]
    AuthenticationFailed,

    /// Encryption operation failed.
    #[error("encryption error: {0}")]
    EncryptionError(String),
}

/// AEAD cipher trait for authenticated encryption.
///
/// Provides seal (encrypt+authenticate) and open (decrypt+verify)
/// operations with associated data support.
pub trait AeadCipher {
    /// Returns the required nonce size in bytes.
    fn nonce_size(&self) -> usize;

    /// Returns the authentication tag size in bytes.
    fn tag_size(&self) -> usize;

    /// Returns the required key size in bytes.
    fn key_size(&self) -> usize;

    /// Encrypts and authenticates `plaintext` with `nonce` and
    /// `aad`.
    ///
    /// Returns ciphertext with authentication tag appended.
    ///
    /// # Errors
    ///
    /// Returns `CryptoError::InvalidNonceLength` if nonce size is
    /// incorrect.
    fn seal(&self, nonce: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError>;
    /// Like [`Self::seal`] but appends the sealed output (ciphertext+tag)
    /// to `out` instead of returning a new Vec.
    ///
    /// Backends that can encrypt in place override this to avoid the
    /// intermediate allocation; the default falls back to [`Self::seal`].
    ///
    /// # Invariant
    ///
    /// On `Err`, `out` is left byte-for-byte as it was before the call —
    /// nothing is appended. Callers reuse `out` across chunks (SS chunk write,
    /// VMess body chunk), so a leftover plaintext copy would be sent as if it
    /// were ciphertext.
    ///
    /// # Errors
    ///
    /// Same as [`Self::seal`].
    fn seal_into(
        &self,
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), CryptoError> {
        out.extend_from_slice(&self.seal(nonce, aad, plaintext)?);
        Ok(())
    }

    /// Like [`Self::seal`] but encrypts **in place**: `payload` is overwritten
    /// with its ciphertext (same length) and the authentication tag lands in
    /// `tag` (which must be exactly [`Self::tag_size`] bytes).
    ///
    /// This is the zero-copy seal entry point: with a buffer whose tail carries
    /// `tag_size` bytes of uninitialized spare (see
    /// `xray_buf::buffer::Buffer::seal_window`), `[ciphertext][tag]` ends up
    /// contiguous in one allocation — the wire frame can then be emitted with a
    /// vectored write, no second copy of the payload.
    ///
    /// The default implementation falls back to [`Self::seal`] + split (one
    /// extra copy of the payload); hot backends override it.
    ///
    /// # Invariant
    ///
    /// On `Err`, `payload` and `tag` are left byte-for-byte as they were before
    /// the call — a caller must never be able to ship plaintext where
    /// ciphertext is expected.
    ///
    /// # Errors
    ///
    /// - `CryptoError::InvalidNonceLength` if `nonce.len() != nonce_size()`, or `tag.len() !=
    ///   tag_size()`.
    /// - `CryptoError::EncryptionError` if sealing fails.
    fn seal_in_place_with_tag(
        &self,
        nonce: &[u8],
        aad: &[u8],
        payload: &mut [u8],
        tag: &mut [MaybeUninit<u8>],
    ) -> Result<(), CryptoError> {
        check_seal_in_place(self.nonce_size(), self.tag_size(), nonce, tag)?;
        // seal 会复核 nonce 长度；此处已校验，错误面只剩加密失败。
        let sealed = self.seal(nonce, aad, payload)?;
        let (ct, t) = sealed.split_at(payload.len());
        payload.copy_from_slice(ct);
        write_tag(tag, t);
        Ok(())
    }

    /// Decrypts and verifies `ciphertext` with `nonce` and `aad`.
    ///
    /// The `ciphertext` must include the authentication tag.
    ///
    /// # Errors
    ///
    /// - `CryptoError::InvalidNonceLength` if nonce size is incorrect.
    /// - `CryptoError::AuthenticationFailed` if tag verification fails.
    fn open(&self, nonce: &[u8], aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError>;

    /// Like [`Self::open`] but decrypts `ciphertext` in place and returns
    /// the plaintext sub-slice, avoiding intermediate allocations.
    ///
    /// `ciphertext` must include the authentication tag; on success the
    /// returned slice borrows the decrypted prefix of the input buffer.
    ///
    /// # Errors
    ///
    /// Same as [`Self::open`].
    fn open_in_place<'a>(
        &self,
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &'a mut [u8],
    ) -> Result<&'a mut [u8], CryptoError> {
        let plaintext = self.open(nonce, aad, ciphertext)?;
        ciphertext[..plaintext.len()].copy_from_slice(&plaintext);
        Ok(&mut ciphertext[..plaintext.len()])
    }
}

// ---------------------------------------------------------------------------
// 原地 seal 的入参校验
// ---------------------------------------------------------------------------

/// `seal_in_place_with_tag` 的入参校验：nonce 长度 + tag 区长度。
///
/// 返回 `Err` 时**一字节未写**（调用方缓冲保持原样），因此各后端可以把它放在
/// 真正加密之前当唯一的前置失败面——这也是原地 seal 的「失败不污染」不变量
/// 能成立的原因（ring `seal_in_place_separate_tag` / rustcrypto
/// `encrypt_inout_detached` 的其余失败面都在写缓冲之前）。
fn check_seal_in_place(
    nonce_size: usize,
    tag_size: usize,
    nonce: &[u8],
    tag: &[MaybeUninit<u8>],
) -> Result<(), CryptoError> {
    if nonce.len() != nonce_size {
        return Err(CryptoError::InvalidNonceLength { expected: nonce_size, actual: nonce.len() });
    }
    if tag.len() != tag_size {
        return Err(CryptoError::InvalidNonceLength { expected: tag_size, actual: tag.len() });
    }
    Ok(())
}

/// 已初始化 `&mut [u8]` → 未初始化视图（恒安全，无需前置条件）。
///
/// `MaybeUninit<u8>` 接受任意位模式（含已初始化值），布局与对齐同 `u8`，故该转换
/// 不需要 `unsafe` 契约——供「tag 区本来就是已初始化内存」（栈数组 / `Vec`）的
/// 调用方对齐 [`seal_in_place_with_tag`](AeadCipher::seal_in_place_with_tag) 的入参形态。
#[inline]
pub fn uninit_mut(buf: &mut [u8]) -> &mut [std::mem::MaybeUninit<u8>] {
    // SAFETY: 见上——同布局同对齐，目标类型无无效位模式约束。
    unsafe { &mut *(buf as *mut [u8] as *mut [std::mem::MaybeUninit<u8>]) }
}

/// 把 AEAD tag 写进**未初始化** tag 区（`Buffer::seal_window` 的尾部 headroom）。
///
/// 只写不读：逐字节 `MaybeUninit::write`，与 `copy_from_slice` 同样的 store 数，
/// 零额外分配/拷贝。tag 区越过底层 `len` 时构造 `&mut [u8]` 会违约，故入口形态是
/// 未初始化视图。
fn write_tag(tag: &mut [MaybeUninit<u8>], src: &[u8]) {
    for (dst, byte) in tag.iter_mut().zip(src) {
        dst.write(*byte);
    }
}

// ---------------------------------------------------------------------------
// 追加式 seal 的失败回滚
// ---------------------------------------------------------------------------

/// 就地加密 `plaintext` 并追加到 `out`；失败时把 `out` 截断回调用前长度。
///
/// 不变量（错误返回时 `out` 逐字节等于调用前）：ring 的
/// `seal_in_place_separate_tag` 只在写入 `in_out` **之前**失败
/// （`ring-0.17.14/src/aead/gcm.rs:60-68` 的 `Context::new` 检查 in_out 超长），
/// 失败时 `out[start..]` 仍留着明文副本——留着复用就是「明文当密文上线」。
/// SS chunk 写（`xray-proxy-ss/src/stream.rs:294-301`）与 VMess body chunk 都复用
/// 同一个 `out`，因此错误路径必须自清。
///
/// Go 侧无此问题：`crypto/cipher.AEAD.Seal` 无错误返回（失败即 panic），
/// 调用方不可能观察到「部分追加」状态。
fn seal_append_rollback<T, E>(
    out: &mut Vec<u8>,
    plaintext: &[u8],
    seal: impl FnOnce(&mut [u8]) -> Result<T, E>,
) -> Result<T, E> {
    let start = out.len();
    out.extend_from_slice(plaintext);
    match seal(&mut out[start..]) {
        Ok(tag) => Ok(tag),
        Err(e) => {
            out.truncate(start);
            Err(e)
        },
    }
}

// ---------------------------------------------------------------------------
// AES-GCM (ring backend)
// ---------------------------------------------------------------------------

/// AES-128-GCM authenticated cipher (ring backend).
///
/// Provides high-performance authenticated encryption suitable for
/// transport layer security (TLS) and VPN protocols.
///
/// # Example
///
/// ```
/// use xray_crypto::aead::{AeadCipher, Aes128Gcm, CryptoError};
///
/// let key = [0u8; 16];
/// let nonce = [0u8; 12];
/// let aad = b"additional data";
/// let plaintext = b"secret message";
///
/// let cipher = Aes128Gcm::new(&key)?;
/// let ciphertext = cipher.seal(&nonce, aad, plaintext)?;
/// let decrypted = cipher.open(&nonce, aad, &ciphertext)?;
/// assert_eq!(plaintext.as_slice(), decrypted.as_slice());
/// # Ok::<(), CryptoError>(())
/// ```
pub struct Aes128Gcm {
    key: LessSafeKey,
}

impl Aes128Gcm {
    /// Creates a new AES-128-GCM cipher.
    ///
    /// # Errors
    ///
    /// Returns `CryptoError::InvalidKeyLength` if key is not 16
    /// bytes.
    pub fn new(key: &[u8]) -> Result<Self, CryptoError> {
        if key.len() != 16 {
            return Err(CryptoError::InvalidKeyLength(key.len()));
        }
        let unbound = UnboundKey::new(&AES_128_GCM, key)
            .map_err(|e| CryptoError::EncryptionError(e.to_string()))?;
        Ok(Self { key: LessSafeKey::new(unbound) })
    }
}

impl AeadCipher for Aes128Gcm {
    #[inline]
    fn nonce_size(&self) -> usize {
        12
    }

    fn seal_in_place_with_tag(
        &self,
        nonce: &[u8],
        aad: &[u8],
        payload: &mut [u8],
        tag: &mut [MaybeUninit<u8>],
    ) -> Result<(), CryptoError> {
        check_seal_in_place(self.nonce_size(), self.tag_size(), nonce, tag)?;
        let ring_nonce = Nonce::try_assume_unique_for_key(nonce)
            .map_err(|e| CryptoError::EncryptionError(e.to_string()))?;
        let t = self
            .key
            .seal_in_place_separate_tag(ring_nonce, Aad::from(aad), payload)
            .map_err(|_| CryptoError::EncryptionError("seal failed".into()))?;
        write_tag(tag, t.as_ref());
        Ok(())
    }

    #[inline]
    fn tag_size(&self) -> usize {
        16
    }

    #[inline]
    fn key_size(&self) -> usize {
        16
    }

    fn seal(&self, nonce: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if nonce.len() != self.nonce_size() {
            return Err(CryptoError::InvalidNonceLength {
                expected: self.nonce_size(),
                actual: nonce.len(),
            });
        }
        let ring_nonce = Nonce::try_assume_unique_for_key(nonce)
            .map_err(|e| CryptoError::EncryptionError(e.to_string()))?;
        let ring_aad = Aad::from(aad);
        let mut in_out = plaintext.to_vec();
        self.key
            .seal_in_place_append_tag(ring_nonce, ring_aad, &mut in_out)
            .map_err(|_| CryptoError::EncryptionError("seal failed".into()))?;
        Ok(in_out)
    }

    fn seal_into(
        &self,
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), CryptoError> {
        if nonce.len() != self.nonce_size() {
            return Err(CryptoError::InvalidNonceLength {
                expected: self.nonce_size(),
                actual: nonce.len(),
            });
        }
        let ring_nonce = Nonce::try_assume_unique_for_key(nonce)
            .map_err(|e| CryptoError::EncryptionError(e.to_string()))?;
        let ring_aad = Aad::from(aad);
        let tag = seal_append_rollback(out, plaintext, |buf| {
            self.key.seal_in_place_separate_tag(ring_nonce, ring_aad, buf)
        })
        .map_err(|_| CryptoError::EncryptionError("seal failed".into()))?;
        out.extend_from_slice(tag.as_ref());
        Ok(())
    }

    fn open(&self, nonce: &[u8], aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if nonce.len() != self.nonce_size() {
            return Err(CryptoError::InvalidNonceLength {
                expected: self.nonce_size(),
                actual: nonce.len(),
            });
        }
        let ring_nonce = Nonce::try_assume_unique_for_key(nonce)
            .map_err(|e| CryptoError::EncryptionError(e.to_string()))?;
        let ring_aad = Aad::from(aad);
        let mut in_out = ciphertext.to_vec();
        let plaintext = self
            .key
            .open_in_place(ring_nonce, ring_aad, &mut in_out)
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        Ok(plaintext.to_vec())
    }

    fn open_in_place<'a>(
        &self,
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &'a mut [u8],
    ) -> Result<&'a mut [u8], CryptoError> {
        if nonce.len() != self.nonce_size() {
            return Err(CryptoError::InvalidNonceLength {
                expected: self.nonce_size(),
                actual: nonce.len(),
            });
        }
        let ring_nonce = Nonce::try_assume_unique_for_key(nonce)
            .map_err(|e| CryptoError::EncryptionError(e.to_string()))?;
        let pt_len = ciphertext
            .len()
            .checked_sub(self.tag_size())
            .ok_or(CryptoError::AuthenticationFailed)?;
        self.key
            .open_in_place(ring_nonce, Aad::from(aad), ciphertext)
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        Ok(&mut ciphertext[..pt_len])
    }
}

/// AES-256-GCM authenticated cipher (ring backend).
///
/// Provides high-security authenticated encryption with 256-bit
/// keys.
///
/// # Example
///
/// ```
/// use xray_crypto::aead::{AeadCipher, Aes256Gcm, CryptoError};
///
/// let key = [0u8; 32];
/// let nonce = [0u8; 12];
/// let aad = b"additional data";
/// let plaintext = b"secret message";
///
/// let cipher = Aes256Gcm::new(&key)?;
/// let ciphertext = cipher.seal(&nonce, aad, plaintext)?;
/// let decrypted = cipher.open(&nonce, aad, &ciphertext)?;
/// assert_eq!(plaintext.as_slice(), decrypted.as_slice());
/// # Ok::<(), CryptoError>(())
/// ```
pub struct Aes256Gcm {
    key: LessSafeKey,
}

impl Aes256Gcm {
    /// Creates a new AES-256-GCM cipher.
    ///
    /// # Errors
    ///
    /// Returns `CryptoError::InvalidKeyLength` if key is not 32
    /// bytes.
    pub fn new(key: &[u8]) -> Result<Self, CryptoError> {
        if key.len() != 32 {
            return Err(CryptoError::InvalidKeyLength(key.len()));
        }
        let unbound = UnboundKey::new(&AES_256_GCM, key)
            .map_err(|e| CryptoError::EncryptionError(e.to_string()))?;
        Ok(Self { key: LessSafeKey::new(unbound) })
    }
}

impl AeadCipher for Aes256Gcm {
    #[inline]
    fn nonce_size(&self) -> usize {
        12
    }

    fn seal_in_place_with_tag(
        &self,
        nonce: &[u8],
        aad: &[u8],
        payload: &mut [u8],
        tag: &mut [MaybeUninit<u8>],
    ) -> Result<(), CryptoError> {
        check_seal_in_place(self.nonce_size(), self.tag_size(), nonce, tag)?;
        let ring_nonce = Nonce::try_assume_unique_for_key(nonce)
            .map_err(|e| CryptoError::EncryptionError(e.to_string()))?;
        let t = self
            .key
            .seal_in_place_separate_tag(ring_nonce, Aad::from(aad), payload)
            .map_err(|_| CryptoError::EncryptionError("seal failed".into()))?;
        write_tag(tag, t.as_ref());
        Ok(())
    }

    #[inline]
    fn tag_size(&self) -> usize {
        16
    }

    #[inline]
    fn key_size(&self) -> usize {
        32
    }

    fn seal(&self, nonce: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if nonce.len() != self.nonce_size() {
            return Err(CryptoError::InvalidNonceLength {
                expected: self.nonce_size(),
                actual: nonce.len(),
            });
        }
        let ring_nonce = Nonce::try_assume_unique_for_key(nonce)
            .map_err(|e| CryptoError::EncryptionError(e.to_string()))?;
        let ring_aad = Aad::from(aad);
        let mut in_out = plaintext.to_vec();
        self.key
            .seal_in_place_append_tag(ring_nonce, ring_aad, &mut in_out)
            .map_err(|_| CryptoError::EncryptionError("seal failed".into()))?;
        Ok(in_out)
    }

    fn seal_into(
        &self,
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), CryptoError> {
        if nonce.len() != self.nonce_size() {
            return Err(CryptoError::InvalidNonceLength {
                expected: self.nonce_size(),
                actual: nonce.len(),
            });
        }
        let ring_nonce = Nonce::try_assume_unique_for_key(nonce)
            .map_err(|e| CryptoError::EncryptionError(e.to_string()))?;
        let ring_aad = Aad::from(aad);
        let tag = seal_append_rollback(out, plaintext, |buf| {
            self.key.seal_in_place_separate_tag(ring_nonce, ring_aad, buf)
        })
        .map_err(|_| CryptoError::EncryptionError("seal failed".into()))?;
        out.extend_from_slice(tag.as_ref());
        Ok(())
    }

    fn open(&self, nonce: &[u8], aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if nonce.len() != self.nonce_size() {
            return Err(CryptoError::InvalidNonceLength {
                expected: self.nonce_size(),
                actual: nonce.len(),
            });
        }
        let ring_nonce = Nonce::try_assume_unique_for_key(nonce)
            .map_err(|e| CryptoError::EncryptionError(e.to_string()))?;
        let ring_aad = Aad::from(aad);
        let mut in_out = ciphertext.to_vec();
        let plaintext = self
            .key
            .open_in_place(ring_nonce, ring_aad, &mut in_out)
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        Ok(plaintext.to_vec())
    }

    fn open_in_place<'a>(
        &self,
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &'a mut [u8],
    ) -> Result<&'a mut [u8], CryptoError> {
        if nonce.len() != self.nonce_size() {
            return Err(CryptoError::InvalidNonceLength {
                expected: self.nonce_size(),
                actual: nonce.len(),
            });
        }
        let ring_nonce = Nonce::try_assume_unique_for_key(nonce)
            .map_err(|e| CryptoError::EncryptionError(e.to_string()))?;
        let pt_len = ciphertext
            .len()
            .checked_sub(self.tag_size())
            .ok_or(CryptoError::AuthenticationFailed)?;
        self.key
            .open_in_place(ring_nonce, Aad::from(aad), ciphertext)
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        Ok(&mut ciphertext[..pt_len])
    }
}

// ---------------------------------------------------------------------------
// AES-192-GCM (RustCrypto backend)
// ---------------------------------------------------------------------------

/// AES-192-GCM 后端：aes-gcm 只给 128/256 位别名，192 位按泛型实例化。
type Aes192GcmBackend = aes_gcm::AesGcm<aes_gcm::aes::Aes192, aes_gcm::aead::consts::U12>;

/// AES-192-GCM 的 12 字节 nonce 视图。
type Aes192Nonce = aes_gcm::Nonce<aes_gcm::aead::consts::U12>;

/// AES-192-GCM authenticated cipher (RustCrypto backend).
///
/// Go `NewAesGcm` accepts 24-byte keys via `crypto/aes.NewCipher`; ring only
/// ships AES-128/256-GCM, so this variant runs on the `aes-gcm` crate.
///
/// # Example
///
/// ```
/// use xray_crypto::aead::{AeadCipher, Aes192Gcm, CryptoError};
///
/// let key = [0u8; 24];
/// let nonce = [0u8; 12];
/// let cipher = Aes192Gcm::new(&key)?;
/// let sealed = cipher.seal(&nonce, b"aad", b"secret")?;
/// assert_eq!(cipher.open(&nonce, b"aad", &sealed)?.as_slice(), b"secret");
/// # Ok::<(), CryptoError>(())
/// ```
pub struct Aes192Gcm {
    key: Aes192GcmBackend,
}

impl Aes192Gcm {
    /// Creates a new AES-192-GCM cipher.
    ///
    /// # Errors
    ///
    /// Returns `CryptoError::InvalidKeyLength` if key is not 24 bytes.
    pub fn new(key: &[u8]) -> Result<Self, CryptoError> {
        if key.len() != 24 {
            return Err(CryptoError::InvalidKeyLength(key.len()));
        }
        let key = Aes192GcmBackend::new_from_slice(key)
            .map_err(|_| CryptoError::InvalidKeyLength(key.len()))?;
        Ok(Self { key })
    }
}

impl AeadCipher for Aes192Gcm {
    #[inline]
    fn nonce_size(&self) -> usize {
        12
    }

    fn seal_in_place_with_tag(
        &self,
        nonce: &[u8],
        aad: &[u8],
        payload: &mut [u8],
        tag: &mut [MaybeUninit<u8>],
    ) -> Result<(), CryptoError> {
        check_seal_in_place(self.nonce_size(), self.tag_size(), nonce, tag)?;
        let nonce_arr: Aes192Nonce = nonce.try_into().map_err(|_| {
            CryptoError::InvalidNonceLength { expected: self.nonce_size(), actual: nonce.len() }
        })?;
        let t = self
            .key
            .encrypt_inout_detached(&nonce_arr, aad, payload.into())
            .map_err(|e| CryptoError::EncryptionError(e.to_string()))?;
        write_tag(tag, t.as_ref());
        Ok(())
    }

    #[inline]
    fn tag_size(&self) -> usize {
        16
    }

    #[inline]
    fn key_size(&self) -> usize {
        24
    }

    fn seal(&self, nonce: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if nonce.len() != self.nonce_size() {
            return Err(CryptoError::InvalidNonceLength {
                expected: self.nonce_size(),
                actual: nonce.len(),
            });
        }
        let nonce_arr: Aes192Nonce = nonce.try_into().map_err(|_| {
            CryptoError::InvalidNonceLength { expected: self.nonce_size(), actual: nonce.len() }
        })?;
        self.key
            .encrypt(&nonce_arr, Payload { msg: plaintext, aad })
            .map_err(|e| CryptoError::EncryptionError(e.to_string()))
    }

    fn seal_into(
        &self,
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), CryptoError> {
        if nonce.len() != self.nonce_size() {
            return Err(CryptoError::InvalidNonceLength {
                expected: self.nonce_size(),
                actual: nonce.len(),
            });
        }
        let nonce_arr: Aes192Nonce = nonce.try_into().map_err(|_| {
            CryptoError::InvalidNonceLength { expected: self.nonce_size(), actual: nonce.len() }
        })?;
        let tag = seal_append_rollback(out, plaintext, |buf| {
            self.key.encrypt_inout_detached(&nonce_arr, aad, buf.into())
        })
        .map_err(|e| CryptoError::EncryptionError(e.to_string()))?;
        out.extend_from_slice(tag.as_ref());
        Ok(())
    }

    fn open(&self, nonce: &[u8], aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if nonce.len() != self.nonce_size() {
            return Err(CryptoError::InvalidNonceLength {
                expected: self.nonce_size(),
                actual: nonce.len(),
            });
        }
        let nonce_arr: Aes192Nonce = nonce.try_into().map_err(|_| {
            CryptoError::InvalidNonceLength { expected: self.nonce_size(), actual: nonce.len() }
        })?;
        self.key
            .decrypt(&nonce_arr, Payload { msg: ciphertext, aad })
            .map_err(|_| CryptoError::AuthenticationFailed)
    }

    fn open_in_place<'a>(
        &self,
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &'a mut [u8],
    ) -> Result<&'a mut [u8], CryptoError> {
        if nonce.len() != self.nonce_size() {
            return Err(CryptoError::InvalidNonceLength {
                expected: self.nonce_size(),
                actual: nonce.len(),
            });
        }
        let nonce_arr: Aes192Nonce = nonce.try_into().map_err(|_| {
            CryptoError::InvalidNonceLength { expected: self.nonce_size(), actual: nonce.len() }
        })?;
        let ct_len = ciphertext
            .len()
            .checked_sub(self.tag_size())
            .ok_or(CryptoError::AuthenticationFailed)?;
        let (ct, tag) = ciphertext.split_at_mut(ct_len);
        let tag_arr = aes_gcm::aead::Tag::<Aes192GcmBackend>::try_from(&*tag)
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        self.key
            .decrypt_inout_detached(&nonce_arr, aad, ct.into(), &tag_arr)
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        Ok(ct)
    }
}

// ---------------------------------------------------------------------------
// AES-CFB (RustCrypto backend)
// ---------------------------------------------------------------------------

/// AES-CFB encryption stream (RustCrypto backend).
///
/// Cipher Feedback mode provides self-synchronizing stream
/// encryption. Each block's ciphertext feeds into the next
/// block's encryption.
///
/// Supports AES-128 (16-byte key), AES-192 (24-byte key) and AES-256 (32-byte key).
///
/// # Example
///
/// ```
/// use xray_crypto::aead::{AesCfbDecryptor, AesCfbEncryptor, CryptoError};
///
/// let key = [0u8; 16];
/// let iv = [0u8; 16];
/// let plaintext = b"secret message";
///
/// let mut encryptor = AesCfbEncryptor::new(&key, &iv)?;
/// let mut ciphertext = plaintext.to_vec();
/// encryptor.encrypt(&mut ciphertext);
///
/// let mut decryptor = AesCfbDecryptor::new(&key, &iv)?;
/// decryptor.decrypt(&mut ciphertext);
/// assert_eq!(plaintext.as_slice(), ciphertext.as_slice());
/// # Ok::<(), CryptoError>(())
/// ```
#[allow(clippy::large_enum_variant)] // AES-128/192/256 各持自家 state，Box 化反增堆分配；尺寸差属算法固有
pub enum AesCfbEncryptor {
    /// AES-128-CFB encryptor.
    Aes128(CfbEncryptor<Aes128>),
    /// AES-192-CFB encryptor.
    Aes192(CfbEncryptor<Aes192>),
    /// AES-256-CFB encryptor.
    Aes256(CfbEncryptor<Aes256>),
}

impl AesCfbEncryptor {
    /// Creates a new AES-CFB encryptor.
    ///
    /// Selects AES-128, AES-192 or AES-256 based on key length.
    ///
    /// # Errors
    ///
    /// - `CryptoError::InvalidKeyLength` if key is not 16, 24 or 32 bytes.
    /// - `CryptoError::InvalidNonceLength` if IV is not 16 bytes.
    pub fn new(key: &[u8], iv: &[u8]) -> Result<Self, CryptoError> {
        if iv.len() != 16 {
            return Err(CryptoError::InvalidNonceLength { expected: 16, actual: iv.len() });
        }
        match key.len() {
            16 => {
                let cipher = CfbEncryptor::<Aes128>::new_from_slices(key, iv)
                    .map_err(|e| CryptoError::EncryptionError(e.to_string()))?;
                Ok(Self::Aes128(cipher))
            },
            24 => {
                let cipher = CfbEncryptor::<Aes192>::new_from_slices(key, iv)
                    .map_err(|e| CryptoError::EncryptionError(e.to_string()))?;
                Ok(Self::Aes192(cipher))
            },
            32 => {
                let cipher = CfbEncryptor::<Aes256>::new_from_slices(key, iv)
                    .map_err(|e| CryptoError::EncryptionError(e.to_string()))?;
                Ok(Self::Aes256(cipher))
            },
            _ => Err(CryptoError::InvalidKeyLength(key.len())),
        }
    }

    /// Encrypts data in-place.
    pub fn encrypt(&mut self, data: &mut [u8]) {
        match self {
            Self::Aes128(c) => c.encrypt(data),
            Self::Aes192(c) => c.encrypt(data),
            Self::Aes256(c) => c.encrypt(data),
        }
    }
}

/// AES-CFB decryption stream (RustCrypto backend).
///
/// Supports AES-128 (16-byte key), AES-192 (24-byte key) and AES-256 (32-byte key).
///
/// # Example
///
/// ```
/// use xray_crypto::aead::{AesCfbDecryptor, AesCfbEncryptor, CryptoError};
///
/// let key = [0u8; 16];
/// let iv = [0u8; 16];
/// let plaintext = b"secret message";
///
/// let mut encryptor = AesCfbEncryptor::new(&key, &iv)?;
/// let mut ciphertext = plaintext.to_vec();
/// encryptor.encrypt(&mut ciphertext);
///
/// let mut decryptor = AesCfbDecryptor::new(&key, &iv)?;
/// decryptor.decrypt(&mut ciphertext);
/// assert_eq!(plaintext.as_slice(), ciphertext.as_slice());
/// # Ok::<(), CryptoError>(())
/// ```
#[allow(clippy::large_enum_variant)] // AES-128/192/256 各持自家 state，Box 化反增堆分配；尺寸差属算法固有
pub enum AesCfbDecryptor {
    /// AES-128-CFB decryptor.
    Aes128(CfbDecryptor<Aes128>),
    /// AES-192-CFB decryptor.
    Aes192(CfbDecryptor<Aes192>),
    /// AES-256-CFB decryptor.
    Aes256(CfbDecryptor<Aes256>),
}

impl AesCfbDecryptor {
    /// Creates a new AES-CFB decryptor.
    ///
    /// Selects AES-128, AES-192 or AES-256 based on key length.
    ///
    /// # Errors
    ///
    /// - `CryptoError::InvalidKeyLength` if key is not 16, 24 or 32 bytes.
    /// - `CryptoError::InvalidNonceLength` if IV is not 16 bytes.
    pub fn new(key: &[u8], iv: &[u8]) -> Result<Self, CryptoError> {
        if iv.len() != 16 {
            return Err(CryptoError::InvalidNonceLength { expected: 16, actual: iv.len() });
        }
        match key.len() {
            16 => {
                let cipher = CfbDecryptor::<Aes128>::new_from_slices(key, iv)
                    .map_err(|e| CryptoError::EncryptionError(e.to_string()))?;
                Ok(Self::Aes128(cipher))
            },
            24 => {
                let cipher = CfbDecryptor::<Aes192>::new_from_slices(key, iv)
                    .map_err(|e| CryptoError::EncryptionError(e.to_string()))?;
                Ok(Self::Aes192(cipher))
            },
            32 => {
                let cipher = CfbDecryptor::<Aes256>::new_from_slices(key, iv)
                    .map_err(|e| CryptoError::EncryptionError(e.to_string()))?;
                Ok(Self::Aes256(cipher))
            },
            _ => Err(CryptoError::InvalidKeyLength(key.len())),
        }
    }

    /// Decrypts data in-place.
    pub fn decrypt(&mut self, data: &mut [u8]) {
        match self {
            Self::Aes128(c) => c.decrypt(data),
            Self::Aes192(c) => c.decrypt(data),
            Self::Aes256(c) => c.decrypt(data),
        }
    }
}
// ---------------------------------------------------------------------------
// AES-CTR (RustCrypto backend)
// ---------------------------------------------------------------------------

/// AES-CTR stream cipher (RustCrypto backend).
///
/// Counter mode turns a block cipher into a stream cipher by
/// encrypting successive counter values. Same operation for
/// encryption and decryption (XOR with keystream).
///
/// Supports AES-128 (16-byte key), AES-192 (24-byte key) and AES-256 (32-byte key).
///
/// # Example
///
/// ```
/// use xray_crypto::aead::{AesCtrStream, CryptoError};
///
/// let key = [0u8; 16];
/// let iv = [0u8; 16];
/// let plaintext = b"secret message";
///
/// let mut cipher = AesCtrStream::new(&key, &iv)?;
/// let mut data = plaintext.to_vec();
/// cipher.apply_keystream(&mut data);
///
/// // Decrypt by applying keystream again
/// let mut cipher2 = AesCtrStream::new(&key, &iv)?;
/// cipher2.apply_keystream(&mut data);
/// assert_eq!(plaintext.as_slice(), data.as_slice());
/// # Ok::<(), CryptoError>(())
/// ```
#[allow(clippy::large_enum_variant)] // AES-128/192/256 各持自家 state，Box 化反增堆分配；尺寸差属算法固有
pub enum AesCtrStream {
    /// AES-128-CTR stream cipher.
    Aes128(Ctr128BE<Aes128>),
    /// AES-192-CTR stream cipher.
    Aes192(Ctr128BE<Aes192>),
    /// AES-256-CTR stream cipher.
    Aes256(Ctr128BE<Aes256>),
}

impl AesCtrStream {
    /// Creates a new AES-CTR stream cipher.
    ///
    /// Selects AES-128, AES-192 or AES-256 based on key length.
    ///
    /// # Errors
    ///
    /// - `CryptoError::InvalidKeyLength` if key is not 16, 24 or 32 bytes.
    /// - `CryptoError::InvalidNonceLength` if IV is not 16 bytes.
    pub fn new(key: &[u8], iv: &[u8]) -> Result<Self, CryptoError> {
        if iv.len() != 16 {
            return Err(CryptoError::InvalidNonceLength { expected: 16, actual: iv.len() });
        }
        match key.len() {
            16 => {
                let cipher = Ctr128BE::<Aes128>::new_from_slices(key, iv)
                    .map_err(|e| CryptoError::EncryptionError(e.to_string()))?;
                Ok(Self::Aes128(cipher))
            },
            24 => {
                let cipher = Ctr128BE::<Aes192>::new_from_slices(key, iv)
                    .map_err(|e| CryptoError::EncryptionError(e.to_string()))?;
                Ok(Self::Aes192(cipher))
            },
            32 => {
                let cipher = Ctr128BE::<Aes256>::new_from_slices(key, iv)
                    .map_err(|e| CryptoError::EncryptionError(e.to_string()))?;
                Ok(Self::Aes256(cipher))
            },
            _ => Err(CryptoError::InvalidKeyLength(key.len())),
        }
    }

    /// Applies the keystream to data (XOR operation).
    ///
    /// Same operation for encryption and decryption.
    pub fn apply_keystream(&mut self, data: &mut [u8]) {
        match self {
            Self::Aes128(c) => c.apply_keystream(data),
            Self::Aes192(c) => c.apply_keystream(data),
            Self::Aes256(c) => c.apply_keystream(data),
        }
    }
}

// ---------------------------------------------------------------------------
// ChaCha20 Stream Cipher (RustCrypto backend)
// ---------------------------------------------------------------------------

/// ChaCha20 stream cipher (RustCrypto backend).
///
/// Provides XOR keystream encryption/decryption, corresponding to
/// Go `common/crypto/chacha20.go`'s `NewChaCha20Stream`.
///
/// # Nonce formats
///
/// - 12-byte nonce: IETF RFC 8439 standard format
/// - 8-byte nonce: Legacy Bernstein format (padded to 12 bytes internally with 4 zero bytes
///   prepended)
///
/// # Example
///
/// ```
/// use xray_crypto::aead::{ChaCha20Stream, CryptoError};
///
/// let key = [0x42u8; 32];
/// let nonce = [0x24u8; 12];
/// let mut stream = ChaCha20Stream::new(&key, &nonce)?;
///
/// let mut data = b"hello world".to_vec();
/// stream.xor_key_stream(&mut data);
///
/// // Decrypt by applying the same keystream
/// let mut stream2 = ChaCha20Stream::new(&key, &nonce)?;
/// stream2.xor_key_stream(&mut data);
/// assert_eq!(b"hello world".as_slice(), data.as_slice());
/// # Ok::<(), CryptoError>(())
/// ```
pub struct ChaCha20Stream {
    inner: ChaCha20,
}

/// ChaCha20 key size in bytes.
pub const CHACHA20_KEY_SIZE: usize = 32;

/// ChaCha20 standard nonce size (IETF RFC 8439).
pub const CHACHA20_NONCE_SIZE: usize = 12;

/// ChaCha20 legacy nonce size (original Bernstein format).
pub const CHACHA20_LEGACY_NONCE_SIZE: usize = 8;

/// ChaCha20-Poly1305 nonce size in bytes.
pub const CHACHA20POLY1305_NONCE_SIZE: usize = 12;

/// XChaCha20-Poly1305 nonce size in bytes.
pub const XCHACHA20POLY1305_NONCE_SIZE: usize = 24;

/// Poly1305 authentication tag size in bytes.
pub const POLY1305_TAG_SIZE: usize = 16;

impl ChaCha20Stream {
    /// Creates a new ChaCha20 stream cipher.
    ///
    /// Corresponds to Go `NewChaCha20Stream(key, iv)`.
    ///
    /// # Errors
    ///
    /// - `CryptoError::InvalidKeyLength` if key is not 32 bytes
    /// - `CryptoError::InvalidNonceLength` if nonce is not 8 or 12 bytes
    pub fn new(key: &[u8], nonce: &[u8]) -> Result<Self, CryptoError> {
        if key.len() != CHACHA20_KEY_SIZE {
            return Err(CryptoError::InvalidKeyLength(key.len()));
        }

        match nonce.len() {
            CHACHA20_NONCE_SIZE => {
                let cipher = ChaCha20::new_from_slices(key, nonce)
                    .map_err(|e| CryptoError::EncryptionError(e.to_string()))?;
                Ok(Self { inner: cipher })
            },
            CHACHA20_LEGACY_NONCE_SIZE => {
                // 8-byte nonce padded to 12 bytes:
                // [0, 0, 0, 0] + nonce[0..8]
                let mut padded = [0u8; CHACHA20_NONCE_SIZE];
                padded[4..].copy_from_slice(nonce);
                let cipher = ChaCha20::new_from_slices(key, &padded)
                    .map_err(|e| CryptoError::EncryptionError(e.to_string()))?;
                Ok(Self { inner: cipher })
            },
            _ => Err(CryptoError::InvalidNonceLength {
                expected: CHACHA20_NONCE_SIZE,
                actual: nonce.len(),
            }),
        }
    }

    /// Applies XOR keystream to data in-place.
    ///
    /// Corresponds to Go `cipher.Stream.XORKeyStream`.
    /// ChaCha20 is symmetric: encryption and decryption use the
    /// same operation.
    pub fn xor_key_stream(&mut self, buf: &mut [u8]) {
        self.inner.apply_keystream(buf);
    }

    /// Applies XOR keystream from `src` to `dst`.
    ///
    /// When `dst` and `src` point to the same buffer, this is
    /// equivalent to `xor_key_stream`.
    ///
    /// # Errors
    ///
    /// Returns `CryptoError::EncryptionError` if `dst` is shorter
    /// than `src`.
    pub fn xor_key_stream_b2b(&mut self, dst: &mut [u8], src: &[u8]) -> Result<(), CryptoError> {
        if dst.len() < src.len() {
            return Err(CryptoError::EncryptionError("destination buffer too short".into()));
        }
        self.inner.apply_keystream_b2b(src, dst);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// ChaCha20-Poly1305 AEAD (RustCrypto backend)
// ---------------------------------------------------------------------------

/// ChaCha20-Poly1305 authenticated cipher (RustCrypto backend).
///
/// Provides authenticated encryption with a 12-byte nonce and
/// 16-byte authentication tag.
///
/// # Example
///
/// ```
/// use xray_crypto::aead::{AeadCipher, ChaCha20Poly1305Aead, CryptoError};
///
/// let key = [0x42u8; 32];
/// let cipher = ChaCha20Poly1305Aead::new(&key)?;
/// let nonce = [0u8; 12];
///
/// let sealed = cipher.seal(&nonce, b"aad", b"secret")?;
/// let opened = cipher.open(&nonce, b"aad", &sealed)?;
/// assert_eq!(b"secret".as_slice(), opened.as_slice());
/// # Ok::<(), CryptoError>(())
/// ```
pub struct ChaCha20Poly1305Aead {
    inner: ChaCha20Poly1305,
}

impl ChaCha20Poly1305Aead {
    /// Creates a new ChaCha20-Poly1305 AEAD cipher.
    ///
    /// # Errors
    ///
    /// Returns `CryptoError::InvalidKeyLength` if key is not 32
    /// bytes.
    pub fn new(key: &[u8]) -> Result<Self, CryptoError> {
        if key.len() != CHACHA20_KEY_SIZE {
            return Err(CryptoError::InvalidKeyLength(key.len()));
        }
        let inner = ChaCha20Poly1305::new_from_slice(key)
            .map_err(|_| CryptoError::InvalidKeyLength(key.len()))?;
        Ok(Self { inner })
    }
}

impl AeadCipher for ChaCha20Poly1305Aead {
    #[inline]
    fn nonce_size(&self) -> usize {
        CHACHA20POLY1305_NONCE_SIZE
    }

    fn seal_in_place_with_tag(
        &self,
        nonce: &[u8],
        aad: &[u8],
        payload: &mut [u8],
        tag: &mut [MaybeUninit<u8>],
    ) -> Result<(), CryptoError> {
        check_seal_in_place(self.nonce_size(), self.tag_size(), nonce, tag)?;
        let nonce_arr: chacha20poly1305::Nonce = nonce.try_into().map_err(|_| {
            CryptoError::InvalidNonceLength { expected: self.nonce_size(), actual: nonce.len() }
        })?;
        let t = self
            .inner
            .encrypt_inout_detached(&nonce_arr, aad, payload.into())
            .map_err(|e| CryptoError::EncryptionError(e.to_string()))?;
        write_tag(tag, t.as_ref());
        Ok(())
    }

    #[inline]
    fn tag_size(&self) -> usize {
        POLY1305_TAG_SIZE
    }

    #[inline]
    fn key_size(&self) -> usize {
        CHACHA20_KEY_SIZE
    }

    fn seal(&self, nonce: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if nonce.len() != self.nonce_size() {
            return Err(CryptoError::InvalidNonceLength {
                expected: self.nonce_size(),
                actual: nonce.len(),
            });
        }
        let nonce_arr: chacha20poly1305::Nonce = nonce.try_into().map_err(|_| {
            CryptoError::InvalidNonceLength { expected: self.nonce_size(), actual: nonce.len() }
        })?;
        self.inner
            .encrypt(&nonce_arr, Payload { msg: plaintext, aad })
            .map_err(|e| CryptoError::EncryptionError(e.to_string()))
    }

    fn open(&self, nonce: &[u8], aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if nonce.len() != self.nonce_size() {
            return Err(CryptoError::InvalidNonceLength {
                expected: self.nonce_size(),
                actual: nonce.len(),
            });
        }
        let nonce_arr: chacha20poly1305::Nonce = nonce.try_into().map_err(|_| {
            CryptoError::InvalidNonceLength { expected: self.nonce_size(), actual: nonce.len() }
        })?;
        self.inner
            .decrypt(&nonce_arr, Payload { msg: ciphertext, aad })
            .map_err(|_| CryptoError::AuthenticationFailed)
    }

    fn seal_into(
        &self,
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), CryptoError> {
        if nonce.len() != self.nonce_size() {
            return Err(CryptoError::InvalidNonceLength {
                expected: self.nonce_size(),
                actual: nonce.len(),
            });
        }
        let nonce_arr: chacha20poly1305::Nonce = nonce.try_into().map_err(|_| {
            CryptoError::InvalidNonceLength { expected: self.nonce_size(), actual: nonce.len() }
        })?;
        let start = out.len();
        out.extend_from_slice(plaintext);
        match self.inner.encrypt_inout_detached(&nonce_arr, aad, (&mut out[start..]).into()) {
            Ok(tag) => {
                out.extend_from_slice(tag.as_ref());
                Ok(())
            },
            Err(e) => {
                out.truncate(start);
                Err(CryptoError::EncryptionError(e.to_string()))
            },
        }
    }

    fn open_in_place<'a>(
        &self,
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &'a mut [u8],
    ) -> Result<&'a mut [u8], CryptoError> {
        if nonce.len() != self.nonce_size() {
            return Err(CryptoError::InvalidNonceLength {
                expected: self.nonce_size(),
                actual: nonce.len(),
            });
        }
        let nonce_arr: chacha20poly1305::Nonce = nonce.try_into().map_err(|_| {
            CryptoError::InvalidNonceLength { expected: self.nonce_size(), actual: nonce.len() }
        })?;
        let ct_len = ciphertext
            .len()
            .checked_sub(self.tag_size())
            .ok_or(CryptoError::AuthenticationFailed)?;
        let (ct, tag) = ciphertext.split_at_mut(ct_len);
        let tag_arr = chacha20poly1305::aead::Tag::<ChaCha20Poly1305>::try_from(&*tag)
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        self.inner
            .decrypt_inout_detached(&nonce_arr, aad, ct.into(), &tag_arr)
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        Ok(ct)
    }
}

// ---------------------------------------------------------------------------
// XChaCha20-Poly1305 AEAD (RustCrypto backend)
// ---------------------------------------------------------------------------

/// XChaCha20-Poly1305 authenticated cipher (RustCrypto backend).
///
/// Provides authenticated encryption with an extended 24-byte nonce,
/// reducing collision probability without requiring a global nonce
/// counter.
///
/// # Example
///
/// ```
/// use xray_crypto::aead::{AeadCipher, CryptoError, XChaCha20Poly1305Aead};
///
/// let key = [0x42u8; 32];
/// let cipher = XChaCha20Poly1305Aead::new(&key)?;
/// let nonce = [0u8; 24];
///
/// let sealed = cipher.seal(&nonce, b"aad", b"secret")?;
/// let opened = cipher.open(&nonce, b"aad", &sealed)?;
/// assert_eq!(b"secret".as_slice(), opened.as_slice());
/// # Ok::<(), CryptoError>(())
/// ```
pub struct XChaCha20Poly1305Aead {
    inner: XChaCha20Poly1305,
}

impl XChaCha20Poly1305Aead {
    /// Creates a new XChaCha20-Poly1305 AEAD cipher.
    ///
    /// # Errors
    ///
    /// Returns `CryptoError::InvalidKeyLength` if key is not 32
    /// bytes.
    pub fn new(key: &[u8]) -> Result<Self, CryptoError> {
        if key.len() != CHACHA20_KEY_SIZE {
            return Err(CryptoError::InvalidKeyLength(key.len()));
        }
        let inner = XChaCha20Poly1305::new_from_slice(key)
            .map_err(|_| CryptoError::InvalidKeyLength(key.len()))?;
        Ok(Self { inner })
    }
}

impl AeadCipher for XChaCha20Poly1305Aead {
    #[inline]
    fn nonce_size(&self) -> usize {
        XCHACHA20POLY1305_NONCE_SIZE
    }

    fn seal_in_place_with_tag(
        &self,
        nonce: &[u8],
        aad: &[u8],
        payload: &mut [u8],
        tag: &mut [MaybeUninit<u8>],
    ) -> Result<(), CryptoError> {
        check_seal_in_place(self.nonce_size(), self.tag_size(), nonce, tag)?;
        let nonce_arr: chacha20poly1305::XNonce = nonce.try_into().map_err(|_| {
            CryptoError::InvalidNonceLength { expected: self.nonce_size(), actual: nonce.len() }
        })?;
        let t = self
            .inner
            .encrypt_inout_detached(&nonce_arr, aad, payload.into())
            .map_err(|e| CryptoError::EncryptionError(e.to_string()))?;
        write_tag(tag, t.as_ref());
        Ok(())
    }

    #[inline]
    fn tag_size(&self) -> usize {
        POLY1305_TAG_SIZE
    }

    #[inline]
    fn key_size(&self) -> usize {
        CHACHA20_KEY_SIZE
    }

    fn seal(&self, nonce: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if nonce.len() != self.nonce_size() {
            return Err(CryptoError::InvalidNonceLength {
                expected: self.nonce_size(),
                actual: nonce.len(),
            });
        }
        let nonce_arr: chacha20poly1305::XNonce = nonce.try_into().map_err(|_| {
            CryptoError::InvalidNonceLength { expected: self.nonce_size(), actual: nonce.len() }
        })?;
        self.inner
            .encrypt(&nonce_arr, Payload { msg: plaintext, aad })
            .map_err(|e| CryptoError::EncryptionError(e.to_string()))
    }

    fn open(&self, nonce: &[u8], aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if nonce.len() != self.nonce_size() {
            return Err(CryptoError::InvalidNonceLength {
                expected: self.nonce_size(),
                actual: nonce.len(),
            });
        }
        let nonce_arr: chacha20poly1305::XNonce = nonce.try_into().map_err(|_| {
            CryptoError::InvalidNonceLength { expected: self.nonce_size(), actual: nonce.len() }
        })?;
        self.inner
            .decrypt(&nonce_arr, Payload { msg: ciphertext, aad })
            .map_err(|_| CryptoError::AuthenticationFailed)
    }

    fn seal_into(
        &self,
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), CryptoError> {
        if nonce.len() != self.nonce_size() {
            return Err(CryptoError::InvalidNonceLength {
                expected: self.nonce_size(),
                actual: nonce.len(),
            });
        }
        let nonce_arr: chacha20poly1305::XNonce = nonce.try_into().map_err(|_| {
            CryptoError::InvalidNonceLength { expected: self.nonce_size(), actual: nonce.len() }
        })?;
        let start = out.len();
        out.extend_from_slice(plaintext);
        match self.inner.encrypt_inout_detached(&nonce_arr, aad, (&mut out[start..]).into()) {
            Ok(tag) => {
                out.extend_from_slice(tag.as_ref());
                Ok(())
            },
            Err(e) => {
                out.truncate(start);
                Err(CryptoError::EncryptionError(e.to_string()))
            },
        }
    }

    fn open_in_place<'a>(
        &self,
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &'a mut [u8],
    ) -> Result<&'a mut [u8], CryptoError> {
        if nonce.len() != self.nonce_size() {
            return Err(CryptoError::InvalidNonceLength {
                expected: self.nonce_size(),
                actual: nonce.len(),
            });
        }
        let nonce_arr: chacha20poly1305::XNonce = nonce.try_into().map_err(|_| {
            CryptoError::InvalidNonceLength { expected: self.nonce_size(), actual: nonce.len() }
        })?;
        let ct_len = ciphertext
            .len()
            .checked_sub(self.tag_size())
            .ok_or(CryptoError::AuthenticationFailed)?;
        let (ct, tag) = ciphertext.split_at_mut(ct_len);
        let tag_arr = chacha20poly1305::aead::Tag::<XChaCha20Poly1305>::try_from(&*tag)
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        self.inner
            .decrypt_inout_detached(&nonce_arr, aad, ct.into(), &tag_arr)
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        Ok(ct)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // === AES-GCM Tests ===

    #[test]
    fn aes128_gcm_seal_open_roundtrip() {
        let key = [1u8; 16];
        let nonce = [2u8; 12];
        let aad = b"additional authenticated data";
        let plaintext = b"secret message to encrypt";

        let cipher = Aes128Gcm::new(&key).expect("key should be valid");
        let ciphertext = cipher.seal(&nonce, aad, plaintext).expect("seal should work");
        assert!(ciphertext.len() > plaintext.len());

        let decrypted = cipher.open(&nonce, aad, &ciphertext).expect("open should work");
        assert_eq!(plaintext.as_slice(), decrypted.as_slice());
    }

    #[test]
    fn aes256_gcm_seal_open_roundtrip() {
        let key = [1u8; 32];
        let nonce = [2u8; 12];
        let aad = b"aad";
        let plaintext = b"secret message";

        let cipher = Aes256Gcm::new(&key).expect("key should be valid");
        let ciphertext = cipher.seal(&nonce, aad, plaintext).expect("seal should work");
        let decrypted = cipher.open(&nonce, aad, &ciphertext).expect("open should work");
        assert_eq!(plaintext.as_slice(), decrypted.as_slice());
    }

    /// seal_into 必须产生与 seal 完全一致的字节，且支持向非空 out 追加
    /// （SS chunk 写路径依赖：size 段+payload 段拼同一缓冲单次写出）。
    #[test]
    fn seal_into_matches_seal_and_appends() {
        let key = [3u8; 32];
        let nonce = [4u8; 24];
        let aad = b"";
        let ciphers: Vec<Box<dyn AeadCipher>> = vec![
            Box::new(Aes128Gcm::new(&[3u8; 16]).expect("aes128")),
            Box::new(Aes192Gcm::new(&[3u8; 24]).expect("aes192")),
            Box::new(Aes256Gcm::new(&key).expect("aes256")),
            Box::new(ChaCha20Poly1305Aead::new(&key).expect("chacha")),
            Box::new(XChaCha20Poly1305Aead::new(&key).expect("xchacha")),
        ];
        for cipher in &ciphers {
            let n = cipher.nonce_size();
            let nonce = &nonce[..n];
            let part1 = b"first segment";
            let part2 = b"second segment payload";
            let mut out = Vec::new();
            cipher.seal_into(nonce, aad, part1, &mut out).expect("seal_into 1");
            cipher.seal_into(nonce, aad, part2, &mut out).expect("seal_into 2");
            let expected = [
                cipher.seal(nonce, aad, part1).expect("seal 1"),
                cipher.seal(nonce, aad, part2).expect("seal 2"),
            ]
            .concat();
            assert_eq!(out, expected);
        }
    }

    /// 默认 impl（seal + split）与 4 个覆盖 impl 都必须与 `seal()` 逐字节等价，
    /// 且 tag 落在独立 tag 区——原地 seal 是 SS/VMess 写侧零拷贝的地基。
    #[test]
    fn seal_in_place_matches_seal_all_backends() {
        /// 只覆写 seal/open → 走 trait 默认 `seal_in_place_with_tag`（兜底路径）。
        struct DefaultOnly(Aes128Gcm);
        impl AeadCipher for DefaultOnly {
            fn nonce_size(&self) -> usize {
                self.0.nonce_size()
            }

            fn tag_size(&self) -> usize {
                self.0.tag_size()
            }

            fn key_size(&self) -> usize {
                self.0.key_size()
            }

            fn seal(&self, nonce: &[u8], aad: &[u8], p: &[u8]) -> Result<Vec<u8>, CryptoError> {
                self.0.seal(nonce, aad, p)
            }

            fn open(&self, nonce: &[u8], aad: &[u8], c: &[u8]) -> Result<Vec<u8>, CryptoError> {
                self.0.open(nonce, aad, c)
            }
        }

        let key = [5u8; 32];
        let ciphers: Vec<(&str, Box<dyn AeadCipher>)> = vec![
            ("aes-128-gcm", Box::new(Aes128Gcm::new(&key[..16]).expect("aes128"))),
            ("aes-192-gcm", Box::new(Aes192Gcm::new(&key[..24]).expect("aes192"))),
            ("aes-256-gcm", Box::new(Aes256Gcm::new(&key).expect("aes256"))),
            ("chacha20-poly1305", Box::new(ChaCha20Poly1305Aead::new(&key).expect("chacha"))),
            ("xchacha20-poly1305", Box::new(XChaCha20Poly1305Aead::new(&key).expect("xchacha"))),
            (
                "trait-default-fallback",
                Box::new(DefaultOnly(Aes128Gcm::new(&key[..16]).expect("aes128"))),
            ),
        ];
        let plaintext: Vec<u8> = (0..=255u8).cycle().take(1000).collect();
        for (name, cipher) in ciphers {
            let nonce = vec![7u8; cipher.nonce_size()];
            let aad = b"ss-chunk-aad";
            let expected = cipher.seal(&nonce, aad, &plaintext).expect("seal");

            let mut payload = plaintext.clone();
            let mut tag = vec![0xEEu8; cipher.tag_size()];
            cipher
                .seal_in_place_with_tag(&nonce, aad, &mut payload, uninit_mut(&mut tag))
                .expect(name);

            assert_eq!(payload, expected[..plaintext.len()], "{name}: 载荷原地成密文");
            assert_eq!(tag, expected[plaintext.len()..], "{name}: tag 落独立 tag 区");
            let mut wire = payload;
            wire.extend_from_slice(&tag);
            assert_eq!(wire, expected, "{name}: [ciphertext][tag] 与 seal() 逐字节相同");

            // 原地密文自洽：标准 open_in_place 能解回（wire 直接可解）。
            let mut back = wire;
            let plain = cipher.open_in_place(&nonce, aad, &mut back).expect(name);
            assert_eq!(plain, &plaintext[..], "{name}: 原地密文可被标准 open 解回");
        }
    }

    /// 原地 seal 的失败面：非法 nonce 长度 / 错 tag 区长度 → Err 且载荷一字节不动
    /// （否则明文会被当密文发上线）。
    #[test]
    fn seal_in_place_error_leaves_payload_untouched() {
        let key = [6u8; 32];
        let ciphers: Vec<Box<dyn AeadCipher>> = vec![
            Box::new(Aes128Gcm::new(&key[..16]).expect("aes128")),
            Box::new(Aes192Gcm::new(&key[..24]).expect("aes192")),
            Box::new(Aes256Gcm::new(&key).expect("aes256")),
            Box::new(ChaCha20Poly1305Aead::new(&key).expect("chacha")),
            Box::new(XChaCha20Poly1305Aead::new(&key).expect("xchacha")),
        ];
        for cipher in ciphers {
            let before = b"plaintext-must-not-survive-as-ciphertext".to_vec();
            let nonce = vec![0u8; cipher.nonce_size()];
            let mut payload = before.clone();
            let mut tag = vec![0xAAu8; cipher.tag_size()];

            assert!(
                cipher
                    .seal_in_place_with_tag(&nonce[..1], b"", &mut payload, uninit_mut(&mut tag))
                    .is_err()
            );
            assert_eq!(payload, before, "错 nonce 长度后载荷必须逐字节不变");
            assert_eq!(tag, vec![0xAAu8; cipher.tag_size()], "错 nonce 长度后 tag 区不得被写");

            let mut short_tag = vec![0xAAu8; cipher.tag_size() - 1];
            assert!(
                cipher
                    .seal_in_place_with_tag(&nonce, b"", &mut payload, uninit_mut(&mut short_tag))
                    .is_err()
            );
            assert_eq!(payload, before, "错 tag 区长度后载荷必须逐字节不变");
            assert_eq!(short_tag, vec![0xAAu8; cipher.tag_size() - 1], "短 tag 区保持原样");
        }
    }

    /// 失败路径不变量（bd bqro）：seal 失败时 `out` 必须逐字节回到调用前。
    /// ring 的失败点在写入 `in_out` 之前（`gcm.rs` `Context::new`），失败时
    /// `out[start..]` 仍是明文副本——不截断就是「明文被当密文复用」。
    #[test]
    fn seal_append_rollback_leaves_out_untouched_on_error() {
        let mut out = b"prefix-sentinel".to_vec();
        let before = out.clone();
        let res: Result<(), &'static str> =
            seal_append_rollback(&mut out, b"plaintext-must-not-survive", |_| Err("boom"));
        assert_eq!(res, Err("boom"));
        assert_eq!(out, before, "failed seal must leave out byte-identical");

        // 成功路径：明文就地被改写，tag 由闭包返回交给调用方追加。
        let tag = seal_append_rollback(&mut out, b"payload", |buf| {
            for b in buf.iter_mut() {
                *b ^= 0xFF;
            }
            Ok::<[u8; 2], &'static str>([0xAA, 0xBB])
        })
        .expect("seal ok");
        assert_eq!(tag, [0xAA, 0xBB]);
        let mut expected = before;
        expected.extend(b"payload".iter().map(|b| b ^ 0xFF));
        assert_eq!(out, expected);
    }

    /// open_in_place 必须与 open 产出相同明文（原地返回借用切片），
    /// 且拒绝篡改密文（tag 校验失败）。VMess pump 数据面依赖此 API。
    #[test]
    fn open_in_place_matches_open_and_rejects_tamper() {
        let key = [5u8; 32];
        let nonce = [6u8; 24];
        let aad = b"hdr";
        let plaintext = b"vmess body chunk payload";
        let ciphers: Vec<Box<dyn AeadCipher>> = vec![
            Box::new(Aes128Gcm::new(&[5u8; 16]).expect("aes128")),
            Box::new(Aes192Gcm::new(&[5u8; 24]).expect("aes192")),
            Box::new(Aes256Gcm::new(&key).expect("aes256")),
            Box::new(ChaCha20Poly1305Aead::new(&key).expect("chacha")),
        ];
        for cipher in &ciphers {
            let nonce = &nonce[..cipher.nonce_size()];
            let sealed = cipher.seal(nonce, aad, plaintext).expect("seal");

            let mut buf = sealed.clone();
            buf.extend_from_slice(b"trailing-sentinel");
            let opened =
                cipher.open_in_place(nonce, aad, &mut buf[..sealed.len()]).expect("open_in_place");
            assert_eq!(opened, plaintext);
            assert_eq!(&buf[sealed.len()..], b"trailing-sentinel");

            let mut tampered = sealed.clone();
            tampered[0] ^= 0x01;
            assert!(cipher.open_in_place(nonce, aad, &mut tampered).is_err());
        }
    }

    #[test]
    fn aes128_gcm_invalid_key_length() {
        let key = [0u8; 15];
        let result = Aes128Gcm::new(&key);
        assert!(matches!(result, Err(CryptoError::InvalidKeyLength(15))));
    }

    #[test]
    fn aes256_gcm_invalid_key_length() {
        let key = [0u8; 31];
        let result = Aes256Gcm::new(&key);
        assert!(matches!(result, Err(CryptoError::InvalidKeyLength(31))));
    }

    #[test]
    fn aes_gcm_invalid_nonce_length() {
        let key = [0u8; 16];
        let cipher = Aes128Gcm::new(&key).expect("key should be valid");
        let bad_nonce = [0u8; 10];
        let result = cipher.seal(&bad_nonce, b"", b"test");
        assert!(matches!(
            result,
            Err(CryptoError::InvalidNonceLength { expected: 12, actual: 10 })
        ));
    }

    #[test]
    fn aes_gcm_authentication_failed() {
        let key = [0u8; 16];
        let nonce = [0u8; 12];
        let cipher = Aes128Gcm::new(&key).expect("key should be valid");
        let result = cipher.open(&nonce, b"", b"corrupted ciphertext");
        assert!(matches!(result, Err(CryptoError::AuthenticationFailed)));
    }

    #[test]
    fn aes_gcm_aad_sizes() {
        let key = [0u8; 16];
        let nonce = [0u8; 12];
        let cipher = Aes128Gcm::new(&key).expect("key should be valid");

        // Empty AAD
        let ct = cipher.seal(&nonce, b"", b"msg").expect("empty aad seal");
        let pt = cipher.open(&nonce, b"", &ct).expect("empty aad open");
        assert_eq!(b"msg".as_slice(), pt.as_slice());

        // Non-empty AAD
        let ct2 = cipher.seal(&nonce, b"auth data", b"msg2").expect("non-empty aad seal");
        let pt2 = cipher.open(&nonce, b"auth data", &ct2).expect("non-empty aad open");
        assert_eq!(b"msg2".as_slice(), pt2.as_slice());

        // Wrong AAD should fail
        assert!(cipher.open(&nonce, b"wrong", &ct2).is_err());
    }

    #[test]
    fn aes_gcm_empty_plaintext() {
        let key = [0u8; 16];
        let nonce = [0u8; 12];
        let cipher = Aes128Gcm::new(&key).expect("key should be valid");

        let ct = cipher.seal(&nonce, b"", b"").expect("empty seal");
        // Tag only (16 bytes) for empty plaintext
        assert_eq!(ct.len(), 16);
        let pt = cipher.open(&nonce, b"", &ct).expect("empty open");
        assert!(pt.is_empty());
    }

    // === AES-CFB Tests ===

    #[test]
    fn aes_cfb128_encrypt_decrypt_roundtrip() {
        let key = [0u8; 16];
        let iv = [0u8; 16];
        let plaintext = b"secret message for cfb mode";

        let mut encryptor = AesCfbEncryptor::new(&key, &iv).expect("new encryptor");
        let mut ciphertext = plaintext.to_vec();
        encryptor.encrypt(&mut ciphertext);
        assert_ne!(plaintext.as_slice(), ciphertext.as_slice());

        let mut decryptor = AesCfbDecryptor::new(&key, &iv).expect("new decryptor");
        decryptor.decrypt(&mut ciphertext);
        assert_eq!(plaintext.as_slice(), ciphertext.as_slice());
    }

    #[test]
    fn aes_cfb256_encrypt_decrypt_roundtrip() {
        let key = [0u8; 32];
        let iv = [0u8; 16];
        let plaintext = b"secret message for cfb-256";

        let mut encryptor = AesCfbEncryptor::new(&key, &iv).expect("new encryptor");
        let mut ciphertext = plaintext.to_vec();
        encryptor.encrypt(&mut ciphertext);

        let mut decryptor = AesCfbDecryptor::new(&key, &iv).expect("new decryptor");
        decryptor.decrypt(&mut ciphertext);
        assert_eq!(plaintext.as_slice(), ciphertext.as_slice());
    }

    #[test]
    fn aes_cfb_invalid_key_length() {
        let key = [0u8; 8];
        let iv = [0u8; 16];
        let result = AesCfbEncryptor::new(&key, &iv);
        assert!(matches!(result, Err(CryptoError::InvalidKeyLength(8))));
    }

    #[test]
    fn aes_cfb_invalid_iv_length() {
        let key = [0u8; 16];
        let iv = [0u8; 8];
        let result = AesCfbEncryptor::new(&key, &iv);
        assert!(matches!(result, Err(CryptoError::InvalidNonceLength { expected: 16, actual: 8 })));
    }

    #[test]
    fn aes_cfb_empty_data() {
        let key = [0u8; 16];
        let iv = [0u8; 16];
        let mut encryptor = AesCfbEncryptor::new(&key, &iv).expect("new encryptor");
        let mut data: [u8; 0] = [];
        encryptor.encrypt(&mut data);
        assert!(data.is_empty());
    }

    // === AES-CTR Tests ===

    #[test]
    fn aes_ctr128_roundtrip() {
        let key = [0u8; 16];
        let iv = [0u8; 16];
        let plaintext = b"secret message for ctr mode";

        let mut cipher = AesCtrStream::new(&key, &iv).expect("new ctr cipher");
        let mut data = plaintext.to_vec();
        cipher.apply_keystream(&mut data);
        assert_ne!(plaintext.as_slice(), data.as_slice());

        let mut cipher2 = AesCtrStream::new(&key, &iv).expect("new ctr cipher");
        cipher2.apply_keystream(&mut data);
        assert_eq!(plaintext.as_slice(), data.as_slice());
    }

    #[test]
    fn aes_ctr256_roundtrip() {
        let key = [0u8; 32];
        let iv = [0u8; 16];
        let plaintext = b"secret message for ctr-256";

        let mut cipher = AesCtrStream::new(&key, &iv).expect("new ctr cipher");
        let mut data = plaintext.to_vec();
        cipher.apply_keystream(&mut data);

        let mut cipher2 = AesCtrStream::new(&key, &iv).expect("new ctr cipher");
        cipher2.apply_keystream(&mut data);
        assert_eq!(plaintext.as_slice(), data.as_slice());
    }

    #[test]
    fn aes_ctr_invalid_key_length() {
        let key = [0u8; 8];
        let iv = [0u8; 16];
        let result = AesCtrStream::new(&key, &iv);
        assert!(matches!(result, Err(CryptoError::InvalidKeyLength(8))));
    }

    #[test]
    fn aes_ctr_invalid_iv_length() {
        let key = [0u8; 16];
        let iv = [0u8; 8];
        let result = AesCtrStream::new(&key, &iv);
        assert!(matches!(result, Err(CryptoError::InvalidNonceLength { expected: 16, actual: 8 })));
    }

    #[test]
    fn aes_ctr_empty_data() {
        let key = [0u8; 16];
        let iv = [0u8; 16];
        let mut cipher = AesCtrStream::new(&key, &iv).expect("new ctr cipher");
        let mut data: [u8; 0] = [];
        cipher.apply_keystream(&mut data);
        assert!(data.is_empty());
    }

    #[test]
    fn aes_ctr_streaming() {
        // Test that CTR can process data in chunks
        let key = [0u8; 16];
        let iv = [0u8; 16];
        let plaintext = b"hello world streaming test";

        let mut cipher1 = AesCtrStream::new(&key, &iv).expect("new ctr cipher");
        let mut full_data = plaintext.to_vec();
        cipher1.apply_keystream(&mut full_data);

        // Process in two chunks
        let mut cipher2 = AesCtrStream::new(&key, &iv).expect("new ctr cipher");
        let mut chunked_data = plaintext.to_vec();
        cipher2.apply_keystream(&mut chunked_data[..5]);
        cipher2.apply_keystream(&mut chunked_data[5..]);

        assert_eq!(full_data.as_slice(), chunked_data.as_slice());
    }

    // === AES Go-parity KAT (16/24/32-byte keys) ===

    /// Go-generated known-answer vectors for AES-CFB/CTR/GCM with 16/24/32-byte keys.
    ///
    /// Source: Go 1.25.12 `crypto/aes.NewCipher` + `cipher.NewCFBEncrypter` /
    /// `cipher.NewCTR` / `cipher.NewGCM`, matching the pinned Go baseline
    /// (`XTLS/Xray-core@676eaf66/common/crypto/aes.go`). Generator:
    /// `verify/2026-12-06-aes192-kat/katgen.go`.
    const KAT_PLAINTEXT: &[u8] = b"The quick brown fox jumps over the lazy dog.";
    const KAT_IV: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    const KAT_NONCE: [u8; 12] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
    const KAT_AAD: &[u8] = b"xray-aes-kat";

    fn kat_key(len: usize) -> Vec<u8> {
        (0..len).map(|i| i as u8).collect()
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }

    #[test]
    fn aes_cfb_go_kat_all_key_sizes() {
        let cases: [(usize, &str); 3] = [
            (
                16,
                "5efc6e95301b99269ae3f62aa924847ad5df2269f7ab86138cf231166f472d89c1ccbffeb781ce0a33487855",
            ),
            (
                24,
                "5408dade37f622dbb17c9bd470854e8e5629a60ae3b9929eea70140de7fb42c23853bc7c5b7afa1bf62330b6",
            ),
            (
                32,
                "0e066177798e18f59b0e374f6db4c8b2d56c27018b55045eaa6f7e80c4643e2808a77a38644c843e849f69ff",
            ),
        ];
        for (len, expected_hex) in cases {
            let key = kat_key(len);
            let expected = unhex(expected_hex);

            let mut encryptor = AesCfbEncryptor::new(&key, &KAT_IV).expect("cfb encryptor");
            let mut ciphertext = KAT_PLAINTEXT.to_vec();
            encryptor.encrypt(&mut ciphertext);
            assert_eq!(ciphertext, expected, "AES-{len} CFB: Go KAT mismatch");

            // Chunked calls must carry CFB state across block boundaries.
            let mut chunked = KAT_PLAINTEXT.to_vec();
            let mut encryptor = AesCfbEncryptor::new(&key, &KAT_IV).expect("cfb encryptor");
            encryptor.encrypt(&mut chunked[..1]);
            encryptor.encrypt(&mut chunked[1..17]);
            encryptor.encrypt(&mut chunked[17..]);
            assert_eq!(chunked, expected, "AES-{len} CFB: chunked output must equal single-shot");

            let mut decryptor = AesCfbDecryptor::new(&key, &KAT_IV).expect("cfb decryptor");
            decryptor.decrypt(&mut chunked[..7]);
            decryptor.decrypt(&mut chunked[7..]);
            assert_eq!(chunked, KAT_PLAINTEXT, "AES-{len} CFB: decrypt roundtrip");
        }
    }

    #[test]
    fn aes_ctr_go_kat_all_key_sizes() {
        let cases: [(usize, &str); 3] = [
            (
                16,
                "5efc6e95301b99269ae3f62aa924847a640c94b40c6d1fe6e9fa92792ed62fa87248b4df7066dcd8d9adaf63",
            ),
            (
                24,
                "5408dade37f622dbb17c9bd470854e8e4f981bc8cb00abcfd674fbff77f665813ba230959d5e85c1ff20ff19",
            ),
            (
                32,
                "0e066177798e18f59b0e374f6db4c8b2069c68f5a9f0352d26369427179700bb740057375bbfb584df8e6c8b",
            ),
        ];
        for (len, expected_hex) in cases {
            let key = kat_key(len);
            let expected = unhex(expected_hex);

            let mut cipher = AesCtrStream::new(&key, &KAT_IV).expect("ctr cipher");
            let mut ciphertext = KAT_PLAINTEXT.to_vec();
            cipher.apply_keystream(&mut ciphertext);
            assert_eq!(ciphertext, expected, "AES-{len} CTR: Go KAT mismatch");

            let mut chunked = KAT_PLAINTEXT.to_vec();
            let mut cipher = AesCtrStream::new(&key, &KAT_IV).expect("ctr cipher");
            cipher.apply_keystream(&mut chunked[..1]);
            cipher.apply_keystream(&mut chunked[1..17]);
            cipher.apply_keystream(&mut chunked[17..]);
            assert_eq!(chunked, expected, "AES-{len} CTR: chunked output must equal single-shot");

            let mut cipher = AesCtrStream::new(&key, &KAT_IV).expect("ctr cipher");
            cipher.apply_keystream(&mut chunked[..7]);
            cipher.apply_keystream(&mut chunked[7..]);
            assert_eq!(chunked, KAT_PLAINTEXT, "AES-{len} CTR: decrypt roundtrip");
        }
    }

    #[test]
    fn aes_gcm_go_kat_all_key_sizes() {
        let cases: [(usize, &str); 3] = [
            (
                16,
                "c704c2ee176e9e3720f203f859d41e28d54962c63998908695019e5b71368218edc1fb9b95facec3249b6ec994a9ede2b7e3af8fb32cdcc3b03fa113",
            ),
            (
                24,
                "b29147bbe8cca06dbb13bef090deb25068f04b2b52d43bce0c7f044ea8e40128bf11d71d7b26742b97c8764a237666b2f66753afd8d199876ac132d5",
            ),
            (
                32,
                "136ab33bb490ab78e661f5f9de9e164de5b9ff149a0e320c4b478af3781b20c669758e90cebb6bb810cb18c3a2fc239a8adb18e05b6b6ae7703ef124",
            ),
        ];
        for (len, expected_hex) in cases {
            let key = kat_key(len);
            let cipher: Box<dyn AeadCipher> = match len {
                16 => Box::new(Aes128Gcm::new(&key).expect("aes128")),
                24 => Box::new(Aes192Gcm::new(&key).expect("aes192")),
                _ => Box::new(Aes256Gcm::new(&key).expect("aes256")),
            };
            let expected = unhex(expected_hex);

            let sealed = cipher.seal(&KAT_NONCE, KAT_AAD, KAT_PLAINTEXT).expect("seal");
            assert_eq!(sealed, expected, "AES-{len} GCM: Go KAT mismatch");

            let opened = cipher.open(&KAT_NONCE, KAT_AAD, &sealed).expect("open");
            assert_eq!(opened, KAT_PLAINTEXT, "AES-{len} GCM: decrypt roundtrip");

            let mut tampered = sealed.clone();
            tampered[0] ^= 0x01;
            assert!(cipher.open(&KAT_NONCE, KAT_AAD, &tampered).is_err(), "AES-{len} GCM: tamper");
        }
    }

    /// Only 16/24/32 are valid AES key lengths (Go `crypto/aes` parity).
    #[test]
    fn aes_stream_rejects_unsupported_key_lengths() {
        for len in [8usize, 20, 23, 25, 31, 33] {
            let key = vec![0u8; len];
            assert!(matches!(
                AesCfbEncryptor::new(&key, &KAT_IV),
                Err(CryptoError::InvalidKeyLength(n)) if n == len
            ));
            assert!(matches!(
                AesCfbDecryptor::new(&key, &KAT_IV),
                Err(CryptoError::InvalidKeyLength(n)) if n == len
            ));
            assert!(matches!(
                AesCtrStream::new(&key, &KAT_IV),
                Err(CryptoError::InvalidKeyLength(n)) if n == len
            ));
            assert!(matches!(
                Aes128Gcm::new(&key),
                Err(CryptoError::InvalidKeyLength(n)) if n == len
            ));
            assert!(matches!(
                Aes192Gcm::new(&key),
                Err(CryptoError::InvalidKeyLength(n)) if n == len
            ));
            assert!(matches!(
                Aes256Gcm::new(&key),
                Err(CryptoError::InvalidKeyLength(n)) if n == len
            ));
        }
    }

    // === ChaCha20 Stream Tests ===

    #[test]
    fn chacha20_stream_roundtrip_12byte_nonce() {
        let key = [0x42u8; 32];
        let nonce = [0x24u8; 12];
        let plaintext = b"hello chacha20 world";

        let mut cipher = ChaCha20Stream::new(&key, &nonce).expect("new chacha20");
        let mut data = plaintext.to_vec();
        cipher.xor_key_stream(&mut data);
        assert_ne!(plaintext.as_slice(), data.as_slice());

        let mut cipher2 = ChaCha20Stream::new(&key, &nonce).expect("new chacha20");
        cipher2.xor_key_stream(&mut data);
        assert_eq!(plaintext.as_slice(), data.as_slice());
    }

    #[test]
    fn chacha20_stream_roundtrip_8byte_nonce() {
        let key = [0x42u8; 32];
        let nonce = [0x24u8; 8];
        let plaintext = b"legacy nonce test";

        let mut cipher = ChaCha20Stream::new(&key, &nonce).expect("new chacha20");
        let mut data = plaintext.to_vec();
        cipher.xor_key_stream(&mut data);

        let mut cipher2 = ChaCha20Stream::new(&key, &nonce).expect("new chacha20");
        cipher2.xor_key_stream(&mut data);
        assert_eq!(plaintext.as_slice(), data.as_slice());
    }

    #[test]
    fn chacha20_stream_invalid_key_length() {
        let key = [0u8; 16];
        let nonce = [0u8; 12];
        let result = ChaCha20Stream::new(&key, &nonce);
        assert!(matches!(result, Err(CryptoError::InvalidKeyLength(16))));
    }

    #[test]
    fn chacha20_stream_invalid_nonce_length() {
        let key = [0u8; 32];
        let nonce = [0u8; 10];
        let result = ChaCha20Stream::new(&key, &nonce);
        assert!(matches!(
            result,
            Err(CryptoError::InvalidNonceLength { expected: 12, actual: 10 })
        ));
    }

    #[test]
    fn chacha20_stream_empty_data() {
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let mut cipher = ChaCha20Stream::new(&key, &nonce).expect("new chacha20");
        let mut data: [u8; 0] = [];
        cipher.xor_key_stream(&mut data);
        assert!(data.is_empty());
    }

    #[test]
    fn chacha20_stream_b2b() {
        let key = [0x42u8; 32];
        let nonce = [0x24u8; 12];
        let plaintext = b"buffer to buffer test";

        let mut cipher = ChaCha20Stream::new(&key, &nonce).expect("new chacha20");
        let mut dst = vec![0u8; plaintext.len()];
        cipher.xor_key_stream_b2b(&mut dst, plaintext).expect("b2b should work");

        // Decrypt back
        let mut cipher2 = ChaCha20Stream::new(&key, &nonce).expect("new chacha20");
        let mut decrypted = vec![0u8; dst.len()];
        cipher2.xor_key_stream_b2b(&mut decrypted, &dst).expect("b2b decrypt");
        assert_eq!(plaintext.as_slice(), decrypted.as_slice());
    }

    // === ChaCha20-Poly1305 AEAD Tests ===

    #[test]
    fn chacha20poly1305_seal_open_roundtrip() {
        let key = [0x42u8; 32];
        let nonce = [0u8; 12];
        let aad = b"additional data";
        let plaintext = b"authenticated secret";

        let cipher = ChaCha20Poly1305Aead::new(&key).expect("new chacha20poly1305");
        let ciphertext = cipher.seal(&nonce, aad, plaintext).expect("seal should work");
        // Ciphertext = encrypted data + 16-byte tag
        assert_eq!(ciphertext.len(), plaintext.len() + 16);

        let decrypted = cipher.open(&nonce, aad, &ciphertext).expect("open should work");
        assert_eq!(plaintext.as_slice(), decrypted.as_slice());
    }

    #[test]
    fn chacha20poly1305_invalid_key_length() {
        let key = [0u8; 16];
        let result = ChaCha20Poly1305Aead::new(&key);
        assert!(matches!(result, Err(CryptoError::InvalidKeyLength(16))));
    }

    #[test]
    fn chacha20poly1305_invalid_nonce_length() {
        let key = [0u8; 32];
        let cipher = ChaCha20Poly1305Aead::new(&key).expect("new chacha20poly1305");
        let bad_nonce = [0u8; 8];
        let result = cipher.seal(&bad_nonce, b"", b"test");
        assert!(matches!(result, Err(CryptoError::InvalidNonceLength { expected: 12, actual: 8 })));
    }

    #[test]
    fn chacha20poly1305_authentication_failed() {
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let cipher = ChaCha20Poly1305Aead::new(&key).expect("new chacha20poly1305");
        let result = cipher.open(&nonce, b"", b"corrupted ciphertext");
        assert!(result.is_err());
    }

    #[test]
    fn chacha20poly1305_aad_mismatch() {
        let key = [0x42u8; 32];
        let nonce = [0u8; 12];
        let cipher = ChaCha20Poly1305Aead::new(&key).expect("new chacha20poly1305");
        let ct = cipher.seal(&nonce, b"correct aad", b"secret").expect("seal");
        let result = cipher.open(&nonce, b"wrong aad", &ct);
        assert!(result.is_err());
    }

    #[test]
    fn chacha20poly1305_empty_plaintext() {
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let cipher = ChaCha20Poly1305Aead::new(&key).expect("new chacha20poly1305");
        let ct = cipher.seal(&nonce, b"", b"").expect("empty seal");
        assert_eq!(ct.len(), 16); // Tag only
        let pt = cipher.open(&nonce, b"", &ct).expect("empty open");
        assert!(pt.is_empty());
    }

    // === XChaCha20-Poly1305 AEAD Tests ===

    #[test]
    fn xchacha20poly1305_seal_open_roundtrip() {
        let key = [0x42u8; 32];
        let nonce = [0u8; 24];
        let aad = b"additional data";
        let plaintext = b"authenticated secret";

        let cipher = XChaCha20Poly1305Aead::new(&key).expect("new xchacha20poly1305");
        let ciphertext = cipher.seal(&nonce, aad, plaintext).expect("seal should work");
        assert_eq!(ciphertext.len(), plaintext.len() + 16);

        let decrypted = cipher.open(&nonce, aad, &ciphertext).expect("open should work");
        assert_eq!(plaintext.as_slice(), decrypted.as_slice());
    }

    #[test]
    fn xchacha20poly1305_invalid_key_length() {
        let key = [0u8; 16];
        let result = XChaCha20Poly1305Aead::new(&key);
        assert!(matches!(result, Err(CryptoError::InvalidKeyLength(16))));
    }

    #[test]
    fn xchacha20poly1305_invalid_nonce_length() {
        let key = [0u8; 32];
        let cipher = XChaCha20Poly1305Aead::new(&key).expect("new xchacha20poly1305");
        let bad_nonce = [0u8; 12];
        let result = cipher.seal(&bad_nonce, b"", b"test");
        assert!(matches!(
            result,
            Err(CryptoError::InvalidNonceLength { expected: 24, actual: 12 })
        ));
    }

    #[test]
    fn xchacha20poly1305_authentication_failed() {
        let key = [0u8; 32];
        let nonce = [0u8; 24];
        let cipher = XChaCha20Poly1305Aead::new(&key).expect("new xchacha20poly1305");
        let result = cipher.open(&nonce, b"", b"corrupted ciphertext");
        assert!(result.is_err());
    }

    #[test]
    fn xchacha20poly1305_aad_mismatch() {
        let key = [0x42u8; 32];
        let nonce = [0u8; 24];
        let cipher = XChaCha20Poly1305Aead::new(&key).expect("new xchacha20poly1305");
        let ct = cipher.seal(&nonce, b"correct aad", b"secret").expect("seal");
        let result = cipher.open(&nonce, b"wrong aad", &ct);
        assert!(result.is_err());
    }

    #[test]
    fn xchacha20poly1305_empty_plaintext() {
        let key = [0u8; 32];
        let nonce = [0u8; 24];
        let cipher = XChaCha20Poly1305Aead::new(&key).expect("new xchacha20poly1305");
        let ct = cipher.seal(&nonce, b"", b"").expect("empty seal");
        assert_eq!(ct.len(), 16); // Tag only
        let pt = cipher.open(&nonce, b"", &ct).expect("empty open");
        assert!(pt.is_empty());
    }

    /// 篡改 tag 或密文体后 open 必须归类为 AuthenticationFailed（三族 AEAD 统一，
    /// 对齐 AES-GCM 与 Go 语义），不得泄漏成后端错误的 EncryptionError。
    #[test]
    fn open_tamper_returns_authentication_failed_all_aead_families() {
        let key = [0x5Au8; 32];
        let ciphers: Vec<(&str, Box<dyn AeadCipher>)> = vec![
            ("aes-128-gcm", Box::new(Aes128Gcm::new(&key[..16]).expect("aes128"))),
            ("aes-192-gcm", Box::new(Aes192Gcm::new(&key[..24]).expect("aes192"))),
            ("aes-256-gcm", Box::new(Aes256Gcm::new(&key).expect("aes256"))),
            ("chacha20-poly1305", Box::new(ChaCha20Poly1305Aead::new(&key).expect("chacha"))),
            ("xchacha20-poly1305", Box::new(XChaCha20Poly1305Aead::new(&key).expect("xchacha"))),
        ];
        let aad = b"aead-tamper-aad";
        let plaintext = b"authenticated payload";
        for (name, cipher) in ciphers {
            let nonce = vec![0x33u8; cipher.nonce_size()];
            let sealed = cipher.seal(&nonce, aad, plaintext).expect(name);

            let mut bad_tag = sealed.clone();
            let last = bad_tag.len() - 1;
            bad_tag[last] ^= 0x01;
            assert_eq!(
                cipher.open(&nonce, aad, &bad_tag),
                Err(CryptoError::AuthenticationFailed),
                "{name}: 篡改 tag 必须返回 AuthenticationFailed"
            );

            let mut bad_body = sealed.clone();
            bad_body[0] ^= 0x01;
            assert_eq!(
                cipher.open(&nonce, aad, &bad_body),
                Err(CryptoError::AuthenticationFailed),
                "{name}: 篡改密文体必须返回 AuthenticationFailed"
            );
        }
    }
}
