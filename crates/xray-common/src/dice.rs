//! 确定性骰子随机选择工具
//!
//! 对应 Go 版本 `common/dice` 包：确定性路径必须是 Go `math/rand` **v1**
//! （`rand.New(rand.NewSource(seed))`）的同序列，范围提取也必须与 Go 同规则
//! （`Intn`/`Int31n`/`Int63n` 的掩码捷径 + 拒绝采样）。源实现见 `crate::go_rand`。
//!
//! 旧实现（xorshift64 / ChaCha `StdRng` + 无拒绝取模）与 Go 序列完全不同：同种子下
//! 排空量、抖动等「体现 Go 行为」的量全部错位（bd 95nfp）。
//!
//! 无种子的 `roll*` 对应 Go 的全局 `rand`：Go 自 1.20 起默认随机自动播种（进程间
//! 不可复现），因此这里只保证取值范围与均匀性，不保证同值。

use rand::Rng;

use crate::go_rand::GoRand;

/// 确定性骰子，等价 Go `dice.NewDeterministicDice(seed)`（内嵌 `*rand.Rand`）。
///
/// 同一 `seed` 产生与 Go 逐值相同的序列；种子按 Go 规则归一化（`% int32max`、
/// 负值回正、0 → 89482311），`seed = 0` 与负种子都是合法输入。
pub struct DeterministicDice {
    rng: GoRand,
}

impl DeterministicDice {
    /// 使用随机种子创建骰子（Go 无对应构造，仅本仓便利入口）。
    pub fn new() -> Self {
        Self::with_seed(rand::rng().random())
    }

    /// 使用指定种子创建骰子（Go `rand.NewSource(seed)`）。
    pub fn with_seed(seed: i64) -> Self {
        Self { rng: GoRand::new(seed) }
    }

    /// 生成 `[0, n)` 内的随机数，对应 Go `(*DeterministicDice).Roll`（= `Rand.Intn`）。
    ///
    /// Go 对 `n <= 0` panic；本仓调用方传入的是计算值，故返回 0 而不 panic。
    pub fn roll(&mut self, n: i64) -> i64 {
        if n <= 1 {
            return 0;
        }
        self.rng.intn(n)
    }

    /// 生成 `[0, n)` 内的随机数，对应 Go `Rand.Int63n`（始终走 63 位分支）。
    pub fn roll_int63n(&mut self, n: i64) -> i64 {
        if n <= 1 {
            return 0;
        }
        self.rng.int63n(n)
    }

    /// 生成随机 u16，对应 Go `uint16(Rand.Int63() >> 47)`。
    pub fn roll_uint16(&mut self) -> u16 {
        (self.rng.int63() >> 47) as u16
    }

    /// 生成随机 u64，对应 Go `Rand.Uint64`。
    pub fn roll_uint64(&mut self) -> u64 {
        self.rng.uint64()
    }
}

impl Default for DeterministicDice {
    fn default() -> Self {
        Self::new()
    }
}

/// 生成 [0, n) 范围内的随机 i64。
///
/// 对应 Go `dice.RollInt63n(n int64) int64`（n 为 1 时短路返回 0）。
/// 走进程级随机源（Go 全局 `rand` 自动播种，跨进程不可复现）。
pub fn roll_int63n(n: i64) -> i64 {
    if n <= 1 {
        return 0;
    }
    rand::rng().random_range(0..n)
}

/// 生成 [0, n) 范围内的随机整数。
///
/// 对应 Go `dice.Roll(n int) int`（n 为 1 时短路返回 0）。
pub fn roll(n: i64) -> i64 {
    roll_int63n(n)
}

/// 使用固定种子生成 [0, n) 范围内的随机整数。
///
/// 对应 Go `dice.RollDeterministic(n int, seed int64) int`：
/// `rand.New(rand.NewSource(seed)).Intn(n)`，与本模块确定性路径同序列。
pub fn roll_deterministic(n: i64, seed: i64) -> i64 {
    DeterministicDice::with_seed(seed).roll(n)
}

/// 生成随机 u16 值。
///
/// 对应 Go `dice.RollUint16() uint16`（= `uint16(rand.Int63() >> 47)`，等价于
/// 均匀取 16 位；全局源随机播种 ⇒ 只保证取值范围与分布）。
pub fn roll_uint16() -> u16 {
    rand::rng().random()
}

/// 生成随机 u64 值。
///
/// 对应 Go `dice.RollUint64() uint64`（全局源随机播种 ⇒ 只保证取值范围）。
pub fn roll_uint64() -> u64 {
    rand::rng().random()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Go 参考向量：真值由 Go stdlib 产出，生成器见
    /// `verify/2026-12-06-dice-kat/gen.go`（同目录 `kat.txt` 为原始输出）。
    const INT63_SEEDS: &[(i64, [i64; 8])] = &[
        (
            0,
            [
                8717895732742165505,
                2259404117704393152,
                6050128673802995827,
                501233450539197794,
                3390393562759376202,
                2669985732393126063,
                1774932891286980153,
                6044372234677422456,
            ],
        ),
        (
            1,
            [
                5577006791947779410,
                8674665223082153551,
                6129484611666145821,
                4037200794235010051,
                3916589616287113937,
                6334824724549167320,
                605394647632969758,
                1443635317331776148,
            ],
        ),
        (
            -1,
            [
                3644962268338389676,
                550171362161912239,
                3094056749125766625,
                5185619287625335803,
                5303699392440114477,
                2885068457955727142,
                8617297895100121056,
                7780200714598034794,
            ],
        ),
        (
            -42,
            [
                5782451830478893995,
                8611643025839646947,
                3653247762971254806,
                7294302809775027957,
                8816878328844788469,
                5687054151578388913,
                1723854299983929439,
                5676088553284249918,
            ],
        ),
        (
            42,
            [
                3440579354231278675,
                608747136543856411,
                5571782338101878760,
                1926012586526624009,
                404153945743547657,
                3534334367214237261,
                7497468244883513247,
                3545887102062614208,
            ],
        ),
        (
            -9223372036854775808,
            [
                7681445645332086223,
                6777158040660201103,
                8748006033234207912,
                8122988662769882494,
                3557960904741939508,
                670304280163639074,
                5307046844155714958,
                7323770518585569518,
            ],
        ),
    ];

    /// Go `Rand.Intn` 向量（seed 7，12 次）：覆盖 2 的幂（掩码分支）、
    /// 2^24 / 2^31 边界（`Intn` 在 2^31-1 处切换到 `Int63n`）、
    /// 以及 `n = 2^30+1`（`Int31n` 拒绝采样，Go 侧 12 次调用触发 8 次拒绝）。
    const INTN_SEED: i64 = 7;
    const INTN_CASES: &[(i64, [i64; 12])] = &[
        (2, [0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 1]),
        (4, [2, 2, 1, 3, 0, 0, 0, 2, 0, 0, 0, 1]),
        (10, [6, 0, 3, 3, 2, 8, 2, 2, 2, 6, 8, 1]),
        (65536, [16926, 1774, 51629, 4543, 51268, 15604, 59456, 358, 33208, 16188, 50044, 26961]),
        (
            1 << 24,
            [
                10371614, 10618606, 15059373, 11407807, 6277188, 11877620, 5695552, 14483814,
                14254520, 11419452, 12239740, 13199697,
            ],
        ),
        (
            (1 << 24) - 1,
            [
                10371731, 10618635, 15059403, 11407923, 6277277, 11877638, 5695597, 14483857,
                14254522, 11419536, 12239798, 13199746,
            ],
        ),
        (
            (1 << 31) - 2,
            [
                1973305886, 497157870, 518375853, 1957564863, 1499449412, 313867508, 760670272,
                735904102, 47808952, 1420705596, 985318268, 835283281,
            ],
        ),
        (
            (1 << 31) - 1,
            [
                1973305886, 497157870, 518375853, 1957564863, 1499449412, 313867508, 760670272,
                735904102, 47808952, 1420705596, 985318268, 835283281,
            ],
        ),
        (
            1 << 31,
            [
                1162739699, 706028056, 443370454, 424353283, 1013872906, 1287615697, 13459957,
                1547176290, 1913978035, 405308572, 1038902897, 794740006,
            ],
        ),
        (
            1 << 32,
            [
                1162739699, 2853511704, 443370454, 2571836931, 3161356554, 3435099345, 13459957,
                1547176290, 1913978035, 405308572, 3186386545, 794740006,
            ],
        ),
        (
            (1 << 62) + 1,
            [
                2135276795452531224,
                2226407336114473942,
                1348050685572117713,
                3267053941292884469,
                3160684052629424482,
                205337887210011827,
                4231909740397749873,
                3587514375585318182,
                1336974230205902639,
                1347355255869213980,
                1660383332547648097,
                1199976540664898757,
            ],
        ),
    ];

    /// Go `Rand.Int63n` 向量（seed 3，12 次）。`n = 2^62+1` 走拒绝采样
    /// （Go 侧 12 次调用触发 16 次拒绝）。
    const INT63N_SEED: i64 = 3;
    const INT63N_CASES: &[(i64, [i64; 12])] = &[
        (1000, [861, 384, 469, 581, 523, 183, 442, 144, 932, 871, 411, 983]),
        (
            1 << 31,
            [
                736623493, 832898192, 506590605, 557897981, 1861634883, 2080969951, 455220306,
                1237427112, 1971129308, 929061111, 474429075, 1852032375,
            ],
        ),
        (
            (1 << 62) + 1,
            [
                2020579304345769183,
                3944222726417423442,
                2998407484097235932,
                4320568512501274871,
                3231021717350987411,
                3222171773486419689,
                4397698935759010225,
                4606591545819498401,
                3698521211491942941,
                3738357500160082556,
                652167373221711780,
                1716385989974237885,
            ],
        ),
    ];

    /// Go `uint16(Rand.Int63() >> 47)` / `Rand.Uint64` 向量（seed 5，8 次）。
    const STREAM_SEED: i64 = 5;
    const UINT16_KAT: [u16; 8] = [52680, 34053, 64185, 39108, 31416, 45892, 30732, 56225];
    const UINT64_KAT: [u64; 8] = [
        16637531959212575168,
        14016013671540282319,
        18256609487716276474,
        14727409051937129752,
        13644802013445723303,
        15682196539684694215,
        13548597748930041160,
        17136420425795448964,
    ];

    /// seed 1 的 700 次 `Int63`（> 607 ⇒ 走完整滞后表一圈）的 FNV-1a 64。
    const LONG_SEED: i64 = 1;
    const LONG_DRAWS: usize = 700;
    const LONG_FNV1A64: u64 = 0xb73e_2795_75c1_e0df;

    fn fnv1a64(values: impl IntoIterator<Item = i64>) -> u64 {
        const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
        const PRIME: u64 = 0x0000_0100_0000_01b3;
        let mut hash = OFFSET;
        for value in values {
            let mut bytes = value as u64;
            for _ in 0..8 {
                hash ^= bytes & 0xFF;
                hash = hash.wrapping_mul(PRIME);
                bytes >>= 8;
            }
        }
        hash
    }

    #[test]
    fn int63_kat_matches_go() {
        for (seed, expected) in INT63_SEEDS {
            let mut dice = DeterministicDice::with_seed(*seed);
            let actual: Vec<i64> = (0..expected.len()).map(|_| dice.rng.int63()).collect();
            assert_eq!(actual, expected.to_vec(), "seed {seed}");
        }
    }

    #[test]
    fn int63_full_table_cycle_kat_matches_go() {
        let mut dice = DeterministicDice::with_seed(LONG_SEED);
        let stream = (0..LONG_DRAWS).map(|_| dice.rng.int63());
        assert_eq!(fnv1a64(stream), LONG_FNV1A64);
    }

    #[test]
    fn seed_normalization_matches_go() {
        let seq = |seed: i64| {
            let mut dice = DeterministicDice::with_seed(seed);
            (0..8).map(|_| dice.rng.int63()).collect::<Vec<_>>()
        };
        assert_eq!(seq(0), seq(89482311), "seed 0 → 89482311");
        assert_eq!(seq(-1), seq(2147483646), "负种子 % int32max 回正");
        assert_eq!(seq(2147483647), seq(0), "int32max % int32max = 0");
        assert_eq!(seq(i64::MAX), seq(1), "i64::MAX % int32max = 1");
        assert_eq!(seq(1i64 << 31), seq(1), "2^31 % (2^31-1) = 1");
    }

    #[test]
    fn intn_kat_matches_go() {
        for (n, expected) in INTN_CASES {
            let mut dice = DeterministicDice::with_seed(INTN_SEED);
            let actual: Vec<i64> = (0..expected.len()).map(|_| dice.roll(*n)).collect();
            assert_eq!(actual, expected.to_vec(), "n {n}");
        }
    }

    #[test]
    fn int63n_kat_matches_go() {
        for (n, expected) in INT63N_CASES {
            let mut dice = DeterministicDice::with_seed(INT63N_SEED);
            let actual: Vec<i64> = (0..expected.len()).map(|_| dice.roll_int63n(*n)).collect();
            assert_eq!(actual, expected.to_vec(), "n {n}");
        }
    }

    #[test]
    fn uint16_and_uint64_kat_match_go() {
        let mut dice = DeterministicDice::with_seed(STREAM_SEED);
        for (i, expected) in UINT16_KAT.iter().enumerate() {
            assert_eq!(dice.roll_uint16(), *expected, "uint16 #{i}");
        }
        let mut dice = DeterministicDice::with_seed(STREAM_SEED);
        for (i, expected) in UINT64_KAT.iter().enumerate() {
            assert_eq!(dice.roll_uint64(), *expected, "uint64 #{i}");
        }
    }

    #[test]
    fn roll_deterministic_kat_matches_go() {
        // Go `RollDeterministic` 每次调用都新建源 ⇒ 恒返同种子的首个取值。
        let (n, expected) = INTN_CASES[2];
        let mut dice = DeterministicDice::with_seed(INTN_SEED);
        let first = dice.roll(n);
        assert_eq!(first, expected[0]);
        for _ in 0..12 {
            assert_eq!(roll_deterministic(n, INTN_SEED), first);
        }
    }

    #[test]
    fn non_positive_n_returns_zero() {
        // Go 对 n <= 0 panic；本仓调用方会传计算值，约定返回 0（见 rustdoc）。
        let mut dice = DeterministicDice::with_seed(123);
        assert_eq!(dice.roll(0), 0);
        assert_eq!(dice.roll(-1), 0);
        assert_eq!(dice.roll_int63n(0), 0);
        assert_eq!(dice.roll_int63n(-5), 0);
        assert_eq!(roll(0), 0);
        assert_eq!(roll(1), 0);
        assert_eq!(roll_int63n(0), 0);
        assert_eq!(roll_deterministic(0, 42), 0);
        assert_eq!(roll_deterministic(1, 42), 0);
    }

    #[test]
    fn global_rolls_stay_in_range() {
        for _ in 0..200 {
            assert!((0..10).contains(&roll(10)));
            assert!((0..100).contains(&roll_int63n(100)));
            assert!((0..(1i64 << 40)).contains(&roll_int63n(1 << 40)));
            let _: u16 = roll_uint16();
            let _: u64 = roll_uint64();
        }
    }

    #[test]
    fn new_and_default_produce_in_range_values() {
        let mut dice = DeterministicDice::new();
        let mut other = DeterministicDice::default();
        for _ in 0..8 {
            let _: u64 = dice.roll_uint64();
            assert!((0..100).contains(&other.roll(100)));
        }
    }
}
