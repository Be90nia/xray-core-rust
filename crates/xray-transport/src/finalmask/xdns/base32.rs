//! # RFC4648 base32 编解码（无 padding，可自定义字母表）
//!
//! 对应 Go `base32.Encoding`（`WithPadding(base32.NoPadding)`）：
//! - 缺省字母表同 Go v26.12.22 `xdns/domain.go`：`abcdefghijklmnopqrstuvwxyz234567`
//!   （小写输出，与旧版 `StdEncoding` + `ToLower` 的 wire 完全一致）。
//! - 自定义字母表：转小写后须为 32 个互不重复的 `[a-z0-9]`（Go `NewDomain` 校验）。
//! - 编码：字节流 → 字母表字符；解码：接受字母大小写 → 字节流；非法字符返回错误。
//!
//! 不依赖外部 crate，自实现约 90 行。

use std::io;

const DEFAULT_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// base32 字母表（无 padding）。
#[derive(Debug, Clone)]
pub(crate) struct Encoding {
    alphabet: [u8; 32],
}

impl Default for Encoding {
    fn default() -> Self {
        let mut alphabet = [0u8; 32];
        alphabet.copy_from_slice(DEFAULT_ALPHABET);
        Self { alphabet }
    }
}

impl Encoding {
    /// 校验并构造自定义字母表，对齐 Go `NewDomain` 的校验 + `base32.NewEncoding`：
    /// 转小写、长度 32、每字符属 `[a-z0-9]` 且互不重复。
    pub(crate) fn new(alphabet: &str) -> io::Result<Self> {
        let lowered = alphabet.to_ascii_lowercase();
        let bytes = lowered.as_bytes();
        if bytes.len() != 32 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "len(alphabet) != 32"));
        }
        for (i, &c) in bytes.iter().enumerate() {
            if !(c.is_ascii_lowercase() || c.is_ascii_digit()) || bytes[..i].contains(&c) {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid alphabet"));
            }
        }
        let mut alphabet = [0u8; 32];
        alphabet.copy_from_slice(bytes);
        Ok(Self { alphabet })
    }

    /// 编码为字母表中的字符串（无 padding）。
    pub(crate) fn encode(&self, p: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; encoded_len(p.len())];
        encode_into(p, &mut out, &self.alphabet);
        out
    }

    /// 解码（接受字母大小写）。非法字符返回错误。
    pub(crate) fn decode(&self, p: &[u8]) -> io::Result<Vec<u8>> {
        let mut bits: u32 = 0;
        let mut nbits: u32 = 0;
        let mut out = Vec::with_capacity(decoded_len(p.len()));
        for &c in p {
            let v = self.decode_char(c)?;
            bits = (bits << 5) | v;
            nbits += 5;
            if nbits >= 8 {
                nbits -= 8;
                out.push((bits >> nbits) as u8);
            }
        }
        Ok(out)
    }

    fn decode_char(&self, c: u8) -> io::Result<u32> {
        let lowered = c.to_ascii_lowercase();
        let Some(idx) = self.alphabet.iter().position(|&a| a == lowered) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid base32 char: {c:#x}"),
            ));
        };
        Ok(idx as u32)
    }
}

/// 计算 base32 编码后长度（无 padding）：ceil(n * 8 / 5)。
fn encoded_len(n: usize) -> usize {
    (n * 8).div_ceil(5)
}

/// 估算 base32 解码后长度上限：floor(n * 5 / 8)。
fn decoded_len(n: usize) -> usize {
    n * 5 / 8
}

/// 把 `input` 编码到 `output`（output 已分配好长度，由 encoded_len 计算）。
fn encode_into(input: &[u8], output: &mut [u8], alphabet: &[u8; 32]) {
    let mut bits: u32 = 0;
    let mut nbits: u32 = 0;
    let mut idx = 0;
    for &b in input {
        bits = (bits << 8) | u32::from(b);
        nbits += 8;
        while nbits >= 5 {
            nbits -= 5;
            output[idx] = alphabet[((bits >> nbits) & 0x1f) as usize];
            idx += 1;
        }
    }
    if nbits > 0 {
        output[idx] = alphabet[((bits << (5 - nbits)) & 0x1f) as usize];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_lower(p: &[u8]) -> Vec<u8> {
        Encoding::default().encode(p)
    }

    fn decode_upper(p: &[u8]) -> io::Result<Vec<u8>> {
        Encoding::default().decode(p)
    }

    #[test]
    fn encode_known_vectors() {
        // RFC4648 测试向量（去掉 padding 后）
        assert_eq!(encode_lower(b""), b"");
        assert_eq!(encode_lower(b"f"), b"my");
        assert_eq!(encode_lower(b"fo"), b"mzxq");
        assert_eq!(encode_lower(b"foo"), b"mzxw6");
        assert_eq!(encode_lower(b"foob"), b"mzxw6yq");
        assert_eq!(encode_lower(b"fooba"), b"mzxw6ytb");
        assert_eq!(encode_lower(b"foobar"), b"mzxw6ytboi");
    }

    #[test]
    fn decode_known_vectors() {
        assert_eq!(decode_upper(b"").unwrap(), b"");
        assert_eq!(decode_upper(b"MY").unwrap(), b"f");
        assert_eq!(decode_upper(b"MZXQ").unwrap(), b"fo");
        assert_eq!(decode_upper(b"mzxw6").unwrap(), b"foo");
        assert_eq!(decode_upper(b"mzxw6yq").unwrap(), b"foob");
        assert_eq!(decode_upper(b"mzxw6ytb").unwrap(), b"fooba");
        assert_eq!(decode_upper(b"mzxw6ytboi").unwrap(), b"foobar");
    }

    #[test]
    fn roundtrip_random_data() {
        // 各种长度都应能 roundtrip
        for n in 0..=32 {
            let data: Vec<u8> = (0..n).map(|i| (i & 0xff) as u8).collect();
            let encoded = encode_lower(&data);
            let decoded = decode_upper(&encoded).unwrap();
            assert_eq!(decoded, data, "roundtrip failed at n={n}");
        }
    }

    #[test]
    fn decode_rejects_invalid_char() {
        assert!(decode_upper(b"abc!").is_err());
        // 1 / 0 / 8 / 9 不是 base32 字符
        assert!(decode_upper(b"0").is_err());
        assert!(decode_upper(b"8").is_err());
        assert!(decode_upper(b"1").is_err());
    }
}
