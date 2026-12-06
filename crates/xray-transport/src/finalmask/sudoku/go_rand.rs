//! Go `math/rand` **v1** 洗牌的 sudoku 侧门面。
//!
//! 实现本体（`rngSource` + 607 项播种常量表 + 取模实现）已上浮到
//! [`xray_common::go_rand`]——**全仓唯一源**（bd 95nfp 收尾去重）。本模块不再持有
//! 任何算法或常量表，只做两件事：
//!
//! 1. 转出 [`GoRand`]：sudoku 的 `table.rs` 只需 `new(seed).shuffle(&mut order)`，
//!    形状与共享实现一致 ⇒ 无需额外适配层。
//! 2. 保留 sudoku 的 **Go 真值 KAT**：洗牌 `order` 必须与 Go 节点逐项一致，否则 byte↔grid
//!    映射两侧不同 ⇒ 与 Go 静默不互通（bd izfz9）。
//!
//! 为什么不能用 `rand` crate：Go `table.go:395` 是 `rand.New(rand.NewSource(seed))` +
//! `rand.Shuffle(...)`，即 **math/rand v1** —— 607 格 lagged-Fibonacci（`rngSource`
//! 叠加 607 项播种常量表，见 [`xray_common::go_rand`]），洗牌是**降序** Fisher-Yates
//! 且取模走 Lemire 乘法归约（`int31n`）。这与 `StdRng`（ChaCha12）+
//! `SliceRandom::shuffle` 完全不同的算法：同一 seed 下 `order` 不同 ⇒ byte↔grid
//! 映射不同 ⇒ 与 Go 节点互相解出垃圾字节（双方都「正常工作」，矩阵 32/32 也发现不了）。

pub(crate) use xray_common::go_rand::GoRand;

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::GoRand;

    /// sudoku `build_table` 的 order 长度（Go `generateAllGrids` 出 288 个 4×4 盘面）。
    const GRIDS: usize = 288;

    /// Go 侧真值：`sha256(password)[..8] BE → int64 seed → rand.NewSource(seed) →
    /// Shuffle(288)`，输出 `order` 每项按 u32 BE 串联的 sha256。
    ///
    /// 生成方式（外部物，非本实现）：拷 `generateAllGrids` 的 DFS 进独立 Go 程序，
    /// 同 password 跑 `math/rand`。
    const VECTORS: [(&str, [u32; 8], &str); 4] = [
        (
            "",
            [284, 28, 251, 47, 72, 127, 147, 81],
            "56425d66af02292bd581a142c8f2b41cf004181fccca03d06038e1acd5507db4",
        ),
        (
            "x",
            [123, 247, 51, 146, 197, 151, 255, 256],
            "8c074e4e85343153d8d17638e6a266db5e32761812b0a200f693cada08405a0d",
        ),
        (
            "sudoku-pass",
            [133, 67, 213, 32, 70, 268, 241, 19],
            "ef7abf2cf6f06dced15ef91835fe5623b33c3bd07702cd7e3a2fb5614ebbcdca",
        ),
        (
            "中文口令",
            [22, 178, 70, 252, 283, 71, 259, 275],
            "c5a00791dbaf9aad98e57defa878e547d25b1fee562b64c42e1030f285cf93cd",
        ),
    ];

    fn seed_of(password: &str) -> i64 {
        let hash = Sha256::digest(password.as_bytes());
        i64::from_be_bytes(hash[..8].try_into().expect("sha256 digest is 32 bytes"))
    }

    fn shuffled_order(password: &str) -> Vec<usize> {
        let mut order: Vec<usize> = (0..GRIDS).collect();
        GoRand::new(seed_of(password)).shuffle(&mut order);
        order
    }

    #[test]
    fn shuffle_matches_go_vectors() {
        for (password, first8, digest) in VECTORS {
            let order = shuffled_order(password);
            let got_first8: [u32; 8] =
                order[..8].iter().map(|v| *v as u32).collect::<Vec<_>>().try_into().unwrap();
            assert_eq!(got_first8, first8, "password={password:?} order 前 8 项与 Go 不符");

            let mut h = Sha256::new();
            for v in &order {
                h.update((*v as u32).to_be_bytes());
            }
            let got = h.finalize();
            let got_hex: String = got.iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(got_hex, digest, "password={password:?} 全 order sha256 与 Go 不符");
        }
    }

    #[test]
    fn shuffle_is_a_permutation() {
        let order = shuffled_order("x");
        let mut sorted = order.clone();
        sorted.sort_unstable();
        assert_eq!(sorted, (0..GRIDS).collect::<Vec<_>>(), "order 必须是 0..288 的排列");
        assert_ne!(order, (0..GRIDS).collect::<Vec<_>>(), "shuffle 不能是恒等（除非凑巧）");
    }
}
