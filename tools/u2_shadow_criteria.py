#!/usr/bin/env python3
"""U2 xray-buf 账本影子比对判据脚本（设计稿 §4 预登记的机器可读编码）。

设计稿：docs/architecture/udf-u2-账本影子比对设计稿-2026-12-26.md（判据表预登记后
不得临跑改——本文件常量即预登记数值，改动 = 违反预登记纪律）。

输入：tiered_shadow_bench（--features shadow-tiered）产出的 JSONL
（U2_SHADOW_OUT 落盘或 stdout 重定向）。

判据编码（设计稿 §4）：
  ① p50 借还开销  ：每 (scenario,tier,pressure,pair) 按轮取两臂槽中位之比
                    ratio = xbuf_ns / udf_ns；median-of-round-ratios；
                    ±3% 噪声带（NOISE_BAND）+ 方向跨轮稳定（STABLE_ROUNDS）；
                    本仓快 ≥3% 稳定 → KEEP_XBUF（留任 + 反向提炼立票）；
                    udf 快 ≥3% 稳定 → ADOPT_UDF（换装立票）；带内 → 平局走判据④。
  ② 拒绝等价性    ：同压档 xbuf dropped_over_budget 增量 vs udf（bare: rejected /
                    pool: dropped_overflow）增量。⚠️ PM 裁决偏差记录（2026-12-28）：
                    §4 原文「一臂丢另一臂不丢 → 先修 D1/D2 建模再重跑，禁直接裁决」；
                    实测 D2「单 participant 臂下等价」被证伪（xbuf 非弹性分片碎片丢 vs
                    udf 零拒收）且无法用 byte budget 建模对齐 ⇒ PM 授权：不等价 pair
                    排除出 ①③④ 性能裁决（单列 D2 退化证据）；公平 pair 集为空才
                    INDETERMINATE。
  ③ 守恒自检      ：attempts = granted + rejected（Rust 侧硬断言 + 本脚本复核）；
                    conservation_ok=false → CONSERVATION_VIOLATED。
  ④ 治理 tie-break：全 pair 平局（无 pair 本仓快）→ ADOPT_UDF（性能不输即换）。

总纲（CLAUDE.md §5 口径）：离散 >15% 判 CONTAMINATED 重跑；单轮/数据缺口
INDETERMINATE；吞吐/开销主指标，不用分配次数当主指标。

退出码：0 = 裁决产出；1 = 用法/输入错误；2 = INDETERMINATE（单轮/数据缺口）；
3 = CONTAMINATED（离散超带，重跑）；4 = NO_VERDICT（判据②拒绝等价性不过，禁裁决）；
5 = CONSERVATION_VIOLATED（判据③守恒破坏）。

用法：
  python tools/u2_shadow_criteria.py --input run1.jsonl
  python tools/u2_shadow_criteria.py --dry-run            # 空数据不炸，exit 0
  python tools/u2_shadow_criteria.py --self-test          # 判据逻辑自测（合成数据）
"""

import argparse
import json
import os
import sys
from pathlib import Path

# ---- 预登记判据常数（设计稿 §4；改动 = 临跑改判据，禁）----
NOISE_BAND = 0.03          # 判据①：±3% 噪声带（比照现 bench ±6ns/60-70ns 实测噪声）
STABLE_ROUNDS = 7          # 判据①「方向跨轮稳定」的机器编码：10 轮中 ≥7 轮同向
CONTAMINATION_BAND = 0.15  # 总纲：轮间离散 >15% 判 CONTAMINATED（CLAUDE.md §5）

EXIT_OK = 0
EXIT_USAGE = 1
EXIT_INDETERMINATE = 2
EXIT_CONTAMINATED = 3
EXIT_NO_VERDICT = 4
EXIT_CONSERVATION = 5


def median(xs):
    xs = sorted(xs)
    n = len(xs)
    if n == 0:
        return 0.0
    if n % 2:
        return xs[n // 2]
    return (xs[n // 2 - 1] + xs[n // 2]) / 2


def load_records(path):
    records = []
    with open(path, encoding="utf-8") as f:
        for ln, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError as e:
                raise SystemExit(f"{path}:{ln}: 非 JSON 行（{e}）")
    return records


def slot_key(rec):
    return (rec["scenario"], rec.get("tier"), rec.get("pressure_pct"), rec["pair"])


def counter_key(rec):
    return (rec["scenario"], rec.get("tier"), rec.get("pressure_pct"), rec["arm"])


def group_slots(records):
    """(scenario,tier,pressure,pair) -> {(arm, round): [ns_per_pair, ...]}"""
    groups = {}
    for r in records:
        if r.get("type") != "slot":
            continue
        groups.setdefault(slot_key(r), {}).setdefault((r["arm"], r["round"]), []).append(
            r["ns_per_pair"]
        )
    return groups


def aggregate_counters(records):
    """(scenario,tier,pressure,arm) -> 聚合计数 dict（增量求和；守恒标记全量与）"""
    agg = {}
    for r in records:
        if r.get("type") != "counters":
            continue
        a = agg.setdefault(counter_key(r), {"sum": {}, "conservation_ok_all": True, "n": 0})
        a["n"] += 1
        for field in ("dropped_over_budget_delta", "dropped_overflow", "denied_local_delta"):
            if field in r:
                a["sum"][field] = a["sum"].get(field, 0) + int(r[field])
        for field in ("attempts", "granted", "rejected"):
            if field in r:
                a["sum"][field] = a["sum"].get(field, 0) + int(str(r[field]))
        # 守恒标记只属裸账本环臂（udf_bare_*，Rust 侧硬断言随记录上报）；
        # xbuf/pool 计数记录无此字段，不参与守恒判定。
        if r.get("conservation_ok") is not None and r.get("conservation_ok") is not True:
            a["conservation_ok_all"] = False
    return agg


def udf_reject_total(agg, key):
    """udf 臂在该组合的拒绝/丢弃总量（bare: rejected；pool: dropped_overflow）。"""
    s = agg.get(key, {}).get("sum", {})
    return s.get("rejected", 0) + s.get("dropped_overflow", 0)


def analyze_pair(arms, xbuf_arm="xbuf"):
    """单 pair 判据①：返回 dict（verdict / median_ratio / rounds / dispersion / stable）。"""
    udf_arm = None
    for arm, _ in arms:
        if arm != xbuf_arm:
            udf_arm = arm
            break
    xbuf = {rnd: v for (a, rnd), v in arms.items() if a == xbuf_arm}
    udf = {rnd: v for (a, rnd), v in arms.items() if a == udf_arm}
    rounds = sorted(set(xbuf) & set(udf))
    if len(rounds) < 2:
        return {"verdict": "INDETERMINATE", "rounds": len(rounds), "udf_arm": udf_arm}
    ratios = [median(xbuf[r]) / median(udf[r]) for r in rounds]
    med = median(ratios)
    disp = (max(ratios) - min(ratios)) / med if med else float("inf")
    above = sum(1 for r in ratios if r > 1.0)
    stable = max(above, len(ratios) - above) >= STABLE_ROUNDS
    if disp > CONTAMINATION_BAND:
        verdict = "CONTAMINATED"
    elif not stable:
        verdict = "TIE"
    # ratio = xbuf_ns / udf_ns（ratio 越小 = xbuf 越快；2026-12-28 勘误：原实现阈值方向判反）
    elif med <= 1 - NOISE_BAND:
        verdict = "XBUF_FASTER"
    elif med >= 1 + NOISE_BAND:
        verdict = "UDF_FASTER"
    else:
        verdict = "TIE"
    return {
        "verdict": verdict,
        "median_ratio": med,
        "rounds": len(rounds),
        "dispersion": disp,
        "stable": stable,
        "ratios": ratios,
        "udf_arm": udf_arm,
    }


def analyze(records):
    """返回 (exit_code, verdict_line, report_lines)。判据顺序：数据缺口 → 守恒 → 离散 → 等价 → 裁决。"""
    slots = [r for r in records if r.get("type") == "slot"]
    if not slots:
        return EXIT_OK, "U2 criteria: 无 slot 记录（空数据 dry-run OK）", []

    groups = group_slots(records)
    agg = aggregate_counters(records)
    lines = []

    # 数据缺口：有 slot 的 (combo, arm) 必须有 counters 记录
    have_counters = {(s, t, p, a) for (s, t, p, a) in agg}
    gaps = []
    for (s, t, p, pair), arms in groups.items():
        udf_arm = next((a for a, _ in arms if a != "xbuf"), None)
        if udf_arm is None:
            continue
        for arm in ("xbuf", udf_arm):
            if (s, t, p, arm) not in have_counters:
                gaps.append(f"{s} tier={t} pressure={p} arm={arm}")
    if gaps:
        lines.append("数据缺口（有槽无计数器——中断/部分跑）：")
        lines += [f"  - {g}" for g in gaps]
        return EXIT_INDETERMINATE, "VERDICT: NONE — INDETERMINATE（数据缺口，补跑）", lines

    # 判据③：守恒（Rust 侧硬断言 + 本脚本复核；只核裸账本环臂记录）
    bad_conservation = [
        k for k, a in agg.items() if k[3].startswith("udf_bare") and not a["conservation_ok_all"]
    ]
    if bad_conservation:
        lines += [f"判据③守恒破坏：{k}" for k in bad_conservation]
        return EXIT_CONSERVATION, "VERDICT: NONE — CONSERVATION_VIOLATED（attempts≠granted+rejected）", lines

    # 判据②：拒绝等价性（同压档 xbuf dropped 增量 vs udf rejected/dropped_overflow 增量）
    # PM 裁决偏差记录（2026-12-28）：§4 原文「不等价 → 先修 D1/D2 建模再重跑，禁直接裁决」；
    # 实测 D2「单 participant 臂下等价」被证伪（xbuf 非弹性分片碎片丢 vs udf 零拒收），且
    # 任何 byte budget 建模无法只在 xbuf 丢的档位让 udf 也拒收 ⇒ PM 授权：不等价 pair
    # 排除出 ①③④ 性能裁决（单列 D2 退化证据）；公平 pair 集为空才 INDETERMINATE。
    mismatches = []
    excluded_keys = set()
    combos = {(s, t, p) for (s, t, p, _) in groups}
    for (s, t, p) in sorted(combos, key=str):
        xb_total = agg.get((s, t, p, "xbuf"), {}).get("sum", {}).get("dropped_over_budget_delta", 0)
        # agg 按臂名寻址（组键是 pair 名，不能拿来查计数器）
        udf_arms = sorted({a for (cs, ct, cp, a) in agg if (cs, ct, cp) == (s, t, p) and a != "xbuf"})
        for uarm in udf_arms:
            udf_total = udf_reject_total(agg, (s, t, p, uarm))
            if (xb_total > 0) != (udf_total > 0):
                pair = f"xbuf_vs_{uarm}"
                mismatches.append(
                    f"{s} tier={t} pressure={p} pair={pair}: xbuf dropped={xb_total} vs {uarm} rejects={udf_total}"
                )
                excluded_keys.add((s, t, p, pair))

    fair_groups = {k: v for k, v in groups.items() if k not in excluded_keys}

    # 判据①：逐公平 pair
    pair_results = []
    indeterminate = []
    contaminated = []
    for key in sorted(fair_groups, key=str):
        s, t, p, pair = key
        res = analyze_pair(fair_groups[key])
        res["key"] = key
        pair_results.append(res)
        if res["verdict"] == "INDETERMINATE":
            indeterminate.append(key)
        if res["verdict"] == "CONTAMINATED":
            contaminated.append(key)
        if res.get("median_ratio") is not None:
            lines.append(
                f"① {s} tier={t} pressure={p} vs {res['udf_arm']}: "
                f"median_ratio={res['median_ratio']:.4f} "
                f"(rounds={res['rounds']}, dispersion={res['dispersion']:.3f}, "
                f"stable={res['stable']}) -> {res['verdict']}"
            )
            lines.append(
                f"   round_ratios={['%.4f' % r for r in res['ratios']]}"
            )
        else:
            lines.append(f"① {s} tier={t} pressure={p} vs {res.get('udf_arm')}: 单轮/缺口 -> INDETERMINATE")

    if mismatches:
        lines.append(
            "判据②拒绝等价性不等价 pair（D2 退化证据；按 PM 2026-12-28 裁决排除出 ①③④ 性能裁决，"
            "§4 原文为 NO_VERDICT）："
        )
        lines += [f"  - {m}" for m in mismatches]
        lines.append(f"  公平 pair 集：{len(pair_results)} / {len(groups)}")
    if not pair_results:
        return (
            EXIT_INDETERMINATE,
            "VERDICT: NONE — INDETERMINATE（公平 pair 集为空：判据②全部不等价）",
            lines,
        )

    if indeterminate:
        return EXIT_INDETERMINATE, "VERDICT: NONE — INDETERMINATE（单轮数据，补轮）", lines
    if contaminated:
        return EXIT_CONTAMINATED, "VERDICT: NONE — CONTAMINATED（离散 >15%，重跑）", lines

    # 判据①④汇总裁决：任一 pair 本仓快（≥3% 稳定）→ 留任；否则（平局/udf 快）→ 换装
    xbuf_wins = [r["key"] for r in pair_results if r["verdict"] == "XBUF_FASTER"]
    udf_wins = [r["key"] for r in pair_results if r["verdict"] == "UDF_FASTER"]
    ties = [r["key"] for r in pair_results if r["verdict"] == "TIE"]
    lines.append(f"汇总：本仓快 {len(xbuf_wins)} / udf 快 {len(udf_wins)} / 平局 {len(ties)} / 共 {len(pair_results)} pair")
    if xbuf_wins:
        lines.append("本仓快的 pair：")
        lines += [f"  - {k}" for k in xbuf_wins]
        verdict = (
            "VERDICT: KEEP_XBUF — 本仓形态留任；按 CLAUDE.md §3.5.4 反向提炼立票"
            "（判据①任一 pair 本仓快 ≥3% 且跨轮稳定 → 热路径零回归前提不满足换装）"
        )
        code = EXIT_OK
    else:
        lines.append("本仓快 pair：无（平局/udf 快）——判据④平局归 udf（性能不输即换）")
        if udf_wins:
            lines.append("udf 快的 pair：")
            lines += [f"  - {k}" for k in udf_wins]
        verdict = (
            "VERDICT: ADOPT_UDF — 换装立票（判据④：无 pair 本仓快 ≥3% 稳定，"
            "归一化纪律删本地副本优于留两套；换装 PR 三件套见设计稿 §6）"
        )
        code = EXIT_OK

    return code, verdict, lines


# ---- 判据逻辑自测（合成数据走同一 analyze()，不跑正式测量）----

def _synth_slots(scenario, tier, pressure, pair, ratios, slots_per_round=4):
    recs = []
    udf_arm = pair.replace("xbuf_vs_", "")
    for i, ratio in enumerate(ratios, 1):
        for arm, mult in (("xbuf", ratio), (udf_arm, 1.0)):
            for s in range(slots_per_round):
                recs.append({
                    "type": "slot", "scenario": scenario, "tier": tier,
                    "pressure_pct": pressure, "pair": pair, "arm": arm,
                    "round": i, "slot": s, "pairs": 1000, "ns_per_pair": 100.0 * mult,
                })
    return recs


def _synth_counters(scenario, tier, pressure, arm, fields, conservation_ok=True):
    rec = {"type": "counters", "scenario": scenario, "tier": tier,
           "pressure_pct": pressure, "arm": arm}
    rec.update(fields)
    if arm.startswith("udf_bare"):
        rec["conservation_ok"] = conservation_ok
    return [rec]


def self_test():
    """10 个判据分支的合成数据自测；全过 exit 0，任一失败 exit 1。"""
    import subprocess

    ok = []

    def check(name, got, want):
        status = "PASS" if got == want else "FAIL"
        ok.append(got == want)
        print(f"[{status}] {name}: got={got} want={want}")

    # case 0：空数据 dry-run
    code, verdict, _ = analyze([])
    check("empty-dry-run", code, EXIT_OK)

    # case 1：全平局（带内）→ ADOPT_UDF（判据④）
    recs = _synth_slots("Sa", 8192, None, "xbuf_vs_udf_bare_t0", [1.0, 1.01, 0.99, 1.02, 0.98, 1.0, 1.01, 0.99, 1.0, 1.01])
    recs += _synth_counters("Sa", 8192, None, "xbuf", {"dropped_over_budget_delta": 0})
    recs += _synth_counters("Sa", 8192, None, "udf_bare_t0", {"attempts": 100000, "granted": 100000, "rejected": 0})
    code, verdict, _ = analyze(recs)
    check("all-tie -> ADOPT_UDF", (code, verdict.startswith("VERDICT: ADOPT_UDF")), (EXIT_OK, True))

    # case 2：本仓快 ≥3% 且 10/10 轮同向 → KEEP_XBUF（xbuf_ns < udf_ns，ratio=0.94 档）
    recs = _synth_slots("Sa", 8192, None, "xbuf_vs_udf_bare_t0", [0.94, 0.95, 0.93, 0.94, 0.95, 0.94, 0.93, 0.94, 0.95, 0.94])
    recs += _synth_counters("Sa", 8192, None, "xbuf", {"dropped_over_budget_delta": 0})
    recs += _synth_counters("Sa", 8192, None, "udf_bare_t0", {"attempts": 100000, "granted": 100000, "rejected": 0})
    code, verdict, _ = analyze(recs)
    check("xbuf-faster -> KEEP_XBUF", (code, verdict.startswith("VERDICT: KEEP_XBUF")), (EXIT_OK, True))

    # case 3：udf 快 ≥3% 稳定 → ADOPT_UDF（xbuf_ns > udf_ns，ratio=1.06 档）
    recs = _synth_slots("Sa", 8192, None, "xbuf_vs_udf_bare_t2", [1.06, 1.05, 1.07, 1.06, 1.05, 1.06, 1.07, 1.06, 1.05, 1.06])
    recs += _synth_counters("Sa", 8192, None, "xbuf", {"dropped_over_budget_delta": 0})
    recs += _synth_counters("Sa", 8192, None, "udf_bare_t2", {"attempts": 100000, "granted": 100000, "rejected": 0})
    code, verdict, _ = analyze(recs)
    check("udf-faster -> ADOPT_UDF", (code, verdict.startswith("VERDICT: ADOPT_UDF")), (EXIT_OK, True))

    # case 4：离散 >15% → CONTAMINATED
    recs = _synth_slots("Sa", 8192, None, "xbuf_vs_udf_bare_t0", [1.0, 1.6, 0.7, 1.0, 1.2, 0.9, 1.0, 1.0, 1.0, 1.0])
    recs += _synth_counters("Sa", 8192, None, "xbuf", {"dropped_over_budget_delta": 0})
    recs += _synth_counters("Sa", 8192, None, "udf_bare_t0", {"attempts": 100000, "granted": 100000, "rejected": 0})
    code, verdict, _ = analyze(recs)
    check("dispersion >15% -> CONTAMINATED", (code, verdict.startswith("VERDICT: NONE — CONTAMINATED")), (EXIT_CONTAMINATED, True))

    # case 5：单轮 → INDETERMINATE
    recs = _synth_slots("Sa", 8192, None, "xbuf_vs_udf_bare_t0", [1.2])
    recs += _synth_counters("Sa", 8192, None, "xbuf", {"dropped_over_budget_delta": 0})
    recs += _synth_counters("Sa", 8192, None, "udf_bare_t0", {"attempts": 4000, "granted": 4000, "rejected": 0})
    code, verdict, _ = analyze(recs)
    check("single-round -> INDETERMINATE", (code, verdict.startswith("VERDICT: NONE — INDETERMINATE")), (EXIT_INDETERMINATE, True))

    # case 6：同压档一臂丢另一臂不丢 → 排除出性能裁决；公平集空 → INDETERMINATE
    # （2026-12-28 PM 裁决偏差：原 §4 为 NO_VERDICT，实测 D2 不可建模对齐后改排除+单列）
    recs = _synth_slots("Sc", 2048, 400, "xbuf_vs_udf_bare_t0", [1.0] * 10)
    recs += _synth_counters("Sc", 2048, 400, "xbuf", {"dropped_over_budget_delta": 5})
    recs += _synth_counters("Sc", 2048, 400, "udf_bare_t0", {"attempts": 30720, "granted": 30720, "rejected": 0})
    code, verdict, _ = analyze(recs)
    check("reject-mismatch-only -> INDETERMINATE(empty fair set)", (code, verdict.startswith("VERDICT: NONE — INDETERMINATE")), (EXIT_INDETERMINATE, True))

    # case 8：不等价 pair 排除 + 公平 pair 本仓快 → KEEP_XBUF（排除不污染公平裁决）
    recs = _synth_slots("Sa", 8192, None, "xbuf_vs_udf_bare_t0", [0.94, 0.95, 0.93, 0.94, 0.95, 0.94, 0.93, 0.94, 0.95, 0.94])
    recs += _synth_counters("Sa", 8192, None, "xbuf", {"dropped_over_budget_delta": 0})
    recs += _synth_counters("Sa", 8192, None, "udf_bare_t0", {"attempts": 100000, "granted": 100000, "rejected": 0})
    recs += _synth_slots("Sb", 8192, None, "xbuf_vs_udf_bare_t0", [1.0] * 10)
    recs += _synth_counters("Sb", 8192, None, "xbuf", {"dropped_over_budget_delta": 5})
    recs += _synth_counters("Sb", 8192, None, "udf_bare_t0", {"attempts": 100000, "granted": 100000, "rejected": 0})
    code, verdict, _ = analyze(recs)
    check("mismatch-excluded+fair-xbuf-fast -> KEEP_XBUF", (code, verdict.startswith("VERDICT: KEEP_XBUF")), (EXIT_OK, True))

    # case 7：守恒破坏 → CONSERVATION_VIOLATED（判据③脚本复核）
    recs = _synth_slots("Sa", 8192, None, "xbuf_vs_udf_bare_t0", [1.0] * 10)
    recs += _synth_counters("Sa", 8192, None, "xbuf", {"dropped_over_budget_delta": 0})
    recs += _synth_counters("Sa", 8192, None, "udf_bare_t0",
                            {"attempts": 100000, "granted": 90000, "rejected": 0}, conservation_ok=False)
    code, verdict, _ = analyze(recs)
    check("conservation-violated", (code, verdict.startswith("VERDICT: NONE — CONSERVATION_VIOLATED")), (EXIT_CONSERVATION, True))

    # CLI 空跑不炸（--dry-run 无输入文件）
    proc = subprocess.run(
        [sys.executable, str(Path(__file__).resolve()), "--dry-run"],
        capture_output=True, text=True, timeout=30,
    )
    check("cli dry-run no-input exit 0", proc.returncode, EXIT_OK)

    all_ok = all(ok)
    print(f"self-test: {sum(ok)}/{len(ok)} PASS -> {'OK' if all_ok else 'FAIL'}")
    return EXIT_OK if all_ok else EXIT_USAGE


def main():
    ap = argparse.ArgumentParser(
        description="U2 xray-buf 账本影子比对判据脚本（设计稿 §4 预登记机器编码）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("--input", default=os.environ.get("U2_SHADOW_OUT"),
                    help="bench JSONL 路径（缺省读 env U2_SHADOW_OUT）")
    ap.add_argument("--dry-run", action="store_true", help="空数据空跑不炸（exit 0）")
    ap.add_argument("--self-test", action="store_true", help="判据逻辑自测（合成数据）")
    ap.add_argument("--json-out", help="机器可读裁决 JSON 落盘路径")
    args = ap.parse_args()

    if args.self_test:
        return self_test()

    if args.dry_run:
        if not args.input or not Path(args.input).exists():
            print("U2 criteria dry-run: 无输入数据 — 空跑不炸 OK")
            return EXIT_OK
        code, verdict, _ = analyze(load_records(args.input))
        print(verdict)
        return code

    if not args.input:
        ap.error("--input 或 env U2_SHADOW_OUT 必须给出（或用 --dry-run / --self-test）")
    records = load_records(args.input)
    code, verdict, lines = analyze(records)
    print("\n".join(lines))
    print(verdict)
    if args.json_out:
        import datetime
        payload = {
            "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "exit_code": code,
            "verdict": verdict,
            "criteria": {"noise_band": NOISE_BAND, "stable_rounds": STABLE_ROUNDS,
                         "contamination_band": CONTAMINATION_BAND},
        }
        Path(args.json_out).write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return code


if __name__ == "__main__":
    sys.exit(main())
