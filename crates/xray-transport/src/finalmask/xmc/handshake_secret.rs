//! # XMC 握手加解密安全原语（对应 Go `xmc/handshake_secret.go`）
//!
//! 两处修复（919d0ae8）：
//! - 共享密钥解密采用 RFC 3218 session-key 反制：先选随机 16 字节密钥，再用 PKCS#1 v1.5
//!   解密；只有明文恰为 16 字节时才替换。任何 padding/长度失败 都保留随机密钥并继续加密应答，避免
//!   Bleichenbacher oracle。
//! - verify token 保留 vanilla 行为：普通 PKCS#1 v1.5 解密，失败即拒绝（challenge
//!   本身就是服务端刚发的 4 字节公开随机数，不泄露秘密）；比较走恒时前缀比较。

use subtle::ConstantTimeEq;

/// 共享密钥长度（AES-128 key，同时作为 CFB8 IV）。
pub(crate) const SHARED_SECRET_SIZE: usize = 16;

/// 解出共享密钥；任何失败都返回随机 16 字节（不分支、不报错）。
#[must_use]
pub(crate) fn decrypt_shared_secret(
    key: &rsa::RsaPrivateKey,
    encrypted_shared_secret: &[u8],
) -> [u8; SHARED_SECRET_SIZE] {
    let mut secret = [0u8; SHARED_SECRET_SIZE];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut secret);

    // 错误（字段不是有效 RSA 数或 padding/长度不符）一律被丢弃：随机密钥照常
    // 沿用到后续加密应答，对端无法从应答形态区分 padding 是否有效。
    if let Ok(plaintext) = key.decrypt_blinded(
        &mut rsa::rand_core::OsRng,
        rsa::Pkcs1v15Encrypt,
        encrypted_shared_secret,
    ) {
        if let Ok(exact) = <[u8; SHARED_SECRET_SIZE]>::try_from(plaintext.as_slice()) {
            secret = exact;
        }
    }
    secret
}

/// 解出 challenge 明文（密码模式下后面跟共享密码）。失败返回 `None`。
#[must_use]
pub(crate) fn decrypt_verify_token(
    key: &rsa::RsaPrivateKey,
    encrypted_verify_token: &[u8],
) -> Option<Vec<u8>> {
    key.decrypt_blinded(&mut rsa::rand_core::OsRng, rsa::Pkcs1v15Encrypt, encrypted_verify_token)
        .ok()
}

/// 恒时前缀比较：密码模式下明文为 challenge||password，允许比 challenge 长。
#[must_use]
pub(crate) fn challenges_equal(want: &[u8], got: &[u8]) -> bool {
    if got.len() < want.len() {
        return false;
    }
    bool::from(want.ct_eq(&got[..want.len()]))
}

#[cfg(test)]
mod tests {
    use rsa::{RsaPublicKey, pkcs1v15::Pkcs1v15Encrypt, traits::PublicKeyParts};

    use super::*;
    use crate::finalmask::xmc::derivation;

    fn key() -> rsa::RsaPrivateKey {
        derivation::derive_rsa_key("oracle-test-password").expect("derive")
    }

    fn encrypt(public: &RsaPublicKey, plaintext: &[u8]) -> Vec<u8> {
        let mut rng = rsa::rand_core::OsRng;
        let mut ciphertext = public.encrypt(&mut rng, Pkcs1v15Encrypt, plaintext).expect("encrypt");
        // vanilla/Go 的 Cipher.doFinal 会去掉前导零（最短形式），此处对齐。
        while ciphertext.len() > 1 && ciphertext[0] == 0 {
            ciphertext.remove(0);
        }
        ciphertext
    }

    #[test]
    fn valid_secret_roundtrips_and_invalid_uses_fresh_random() {
        let key = key();
        let public = RsaPublicKey::from(&key);

        let ciphertext = encrypt(&public, &[7u8; SHARED_SECRET_SIZE]);
        assert_eq!(decrypt_shared_secret(&key, &ciphertext), [7u8; SHARED_SECRET_SIZE]);

        // 合法 padding 但长度错误 → 随机回退，每次不同且不是明文。
        let short = encrypt(&public, &[0u8; 15]);
        let first = decrypt_shared_secret(&key, &short);
        let second = decrypt_shared_secret(&key, &short);
        assert_ne!(first, second, "invalid block must yield a fresh random secret");
        assert_ne!(first, [0u8; SHARED_SECRET_SIZE]);

        // 损坏密文同样不报错（返回随机密钥）。
        let mut bad = ciphertext.clone();
        bad[0] ^= 0xff;
        let _ = decrypt_shared_secret(&key, &bad);
        let _ = decrypt_shared_secret(&key, &[]);
        let _ = decrypt_shared_secret(&key, &vec![0u8; key.n().bits() / 8 + 1]);
    }

    #[test]
    fn challenges_equal_compares_prefix_and_length() {
        assert!(challenges_equal(&[1, 2, 3, 4], &[1, 2, 3, 4]));
        assert!(challenges_equal(&[1, 2, 3, 4], &[1, 2, 3, 4, b'p', b'w']));
        assert!(!challenges_equal(&[1, 2, 3, 4], &[1, 2, 3]));
        assert!(!challenges_equal(&[1, 2, 3, 4], &[1, 2, 3, 5, b'p', b'w']));
    }

    #[test]
    fn verify_token_decrypts_only_valid_pkcs1_blocks() {
        let key = key();
        let public = RsaPublicKey::from(&key);
        let block = encrypt(&public, b"abcde-password");
        assert_eq!(decrypt_verify_token(&key, &block).unwrap(), b"abcde-password");
        assert!(decrypt_verify_token(&key, &[]).is_none());
    }
}
