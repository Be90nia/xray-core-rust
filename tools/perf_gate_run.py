#!/usr/bin/env python3
"""perf-gate 编排层（票 gdtm3 MVP；设计稿 reports/2026-12-27-perf-gate-design/DESIGN.md）。

wrapper 纪律：禁改 tools/loopback_alloc_bench.py —— 以模块导入覆写其
Windows 硬编码路径（WORK/CERT/KEY/BIG）后直调 bench_once()，取结构化
吞吐与仓内基线 JSON 对比出判。本 harness 无 TTFB 指标，TTFB 门按设计
§6 留 Phase 2；吞吐是唯一判罚指标，alloc/MB 只记账不判罚（CLAUDE.md
A/B 门同源口径）。

模式：
  compare    基线文件存在且未开 --calibration：逐拓扑判级，REGRESSION → exit 1
  calibrate  基线缺失或 --calibration：只记录恒 exit 0，另写 baseline-proposal.json
             （人工复核后把它提交到 --baseline 路径即激活门禁；校准期 5-7 晚）

判级（设计 §6）：ratio = median(今)/median(基线)；
  ratio < 1-tol → REGRESSION；> 1+tol → IMPROVEMENT（记录并写基线刷新提案）；
  其余 → PASS；轮间离散度 > 15% 自动重跑一窗，仍超 → INCONCLUSIVE 不出判。
tol 取基线 per-topo "tol" 字段，缺省用 --tol（per-topo 浮动预算挂点，设计 §4.8）。

退出码：0 = PASS/IMPROVEMENT/INCONCLUSIVE/RECORDED（校准）；
        1 = 任一拓扑 REGRESSION；2 = 基建/用法错误（拓扑名/密钥/证书/起链失败）。

用法：
  python3 tools/perf_gate_run.py --xray target/release/xray \
      --baseline docs/benchmarks/perf-gate-baseline.json --out reports/perf-gate
自检（离线，不出网不测速）：
  python3 tools/perf_gate_run.py --self-check
"""
import argparse
import json
import os
import shutil
import statistics
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
# 导入不可改的 harness 本体；其 WORK/CERT/KEY/BIG 是模块常量，prepare_work 覆写
import loopback_alloc_bench as lab

DEFAULT_TOPOS = ['vless-xhttp-reality', 'vless-xhttp-h2-packetup',
                 'vmess-tcp', 'ss2022-tcp']
RESULTS_SCHEMA = 'perf-gate-results/1'
BASELINE_SCHEMA = 'perf-gate-baseline/1'
DISP_RETRIES = 1                    # 离散度超限自动重跑窗数（设计 §4.7）


def fail(msg):
    print(f'perf-gate: {msg}', file=sys.stderr)
    sys.exit(2)


def parse_topos(csv):
    """逗号分隔 → 校验过的拓扑名列表；空 = 默认四拓扑。未知名 → ValueError。"""
    names = [t.strip() for t in csv.split(',') if t.strip()] or DEFAULT_TOPOS
    bad = [t for t in names if t not in lab.TOPOLOGIES]
    if bad:
        raise ValueError(f'未知拓扑 {bad}；可选：{sorted(lab.TOPOLOGIES)}')
    return names


def prepare_work(xray, work):
    """生成 harness 外置料（密钥对/自签证书）并覆写 lab 路径常量。"""
    os.makedirs(work, exist_ok=True)
    lab.WORK = work
    lab.BIG = os.path.join(work, 'big.bin')
    lab.CERT = os.path.join(work, 'interop_cert.pem')
    lab.KEY = os.path.join(work, 'interop_key.pem')
    for fname, cmd in (('vlessenc.txt', [xray, 'vlessenc']),
                       ('x25519.txt', [xray, 'x25519'])):
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        if r.returncode != 0:
            fail(f'`xray {cmd[1]}` 生成失败 rc={r.returncode}: {r.stderr.strip()}')
        with open(os.path.join(work, fname), 'w', encoding='utf-8') as f:
            f.write(r.stdout)
    if not os.path.exists(lab.CERT):
        r = subprocess.run(
            ['openssl', 'req', '-x509', '-newkey', 'ec',
             '-pkeyopt', 'ec_paramgen_curve:P-256',
             '-keyout', lab.KEY, '-out', lab.CERT, '-days', '3650',
             '-nodes', '-subj', '/CN=localhost',
             '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1'],
            capture_output=True, text=True, timeout=60)
        if r.returncode != 0:
            fail(f'自签证书生成失败（openssl rc={r.returncode}）: {r.stderr.strip()}')
    try:
        lab.read_keys()
        lab.cert_pin()
    except Exception as e:
        fail(f'密钥/证书解析失败（CLI 输出与 harness 预期不符？）: {e}')


def measure_topo(xray, topo, rounds):
    """单拓扑测窗；离散度超限重跑一窗（设计 §4.7），末窗数据随 INCONCLUSIVE 留证。"""
    rec = None
    for attempt in range(1 + DISP_RETRIES):
        win = lab.bench_once(xray, f'pg-{topo}-{attempt}', topo, rounds,
                             alloc_stats=True)
        phase = win['phases'][0]
        speeds = phase['speeds']
        rec = {
            'throughput_Bps_rounds': speeds,
            'throughput_mbps_median': statistics.median(speeds) / 1e6,
            'dispersion': lab.dispersion(speeds),
            'alloc_mb': {p: lab.phase_alloc_mb(phase, p) for p in win['logs']},
            'attempt': attempt,
        }
        if rec['dispersion'] <= lab.DISPERSE_THRESH:
            return rec
        print(f'perf-gate: {topo} 窗离散度 {rec["dispersion"]:.1%} > '
              f'{lab.DISPERSE_THRESH:.0%}，重跑一窗...', flush=True)
    return rec


def measure_all(xray, topos, rounds, tol, base_topos, mode):
    """全拓扑测量 + 对比判级；返回 per_topo 记录列表（ERROR 记录不中断其余拓扑）。"""
    per_topo = []
    for topo in topos:
        print(f'=== perf-gate: {topo} (mode={mode}) ===', flush=True)
        try:
            rec = measure_topo(xray, topo, rounds)
        except Exception as e:            # 起链/curl 失败：留证后继续其余拓扑
            print(f'perf-gate: {topo} 测量失败: {type(e).__name__}: {e}',
                  file=sys.stderr, flush=True)
            per_topo.append({'topo': topo, 'verdict': 'ERROR',
                             'error': f'{type(e).__name__}: {e}'})
            continue
        rec['topo'] = topo
        bt = base_topos.get(topo) or {}
        base_med = bt.get('throughput_mbps_median')
        if base_med:
            tol_eff = float(bt.get('tol', tol))
            rec['base_mbps'] = float(base_med)
            rec['tol_effective'] = tol_eff
            rec['ratio'] = rec['throughput_mbps_median'] / float(base_med)
            rec['verdict'] = verdict_for(rec['throughput_mbps_median'],
                                         float(base_med), tol_eff,
                                         rec['dispersion'])
        else:
            rec['verdict'] = 'RECORDED'   # 校准模式 / 基线缺该拓扑
        print(f'perf-gate: {topo} median={rec["throughput_mbps_median"]:.1f} MB/s '
              f'disp={rec["dispersion"]:.1%} -> {rec["verdict"]}', flush=True)
        per_topo.append(rec)
    return per_topo


def verdict_for(med, base_med, tol, disp):
    """判级纯函数（设计 §6）。INCONCLUSIVE 优先于比值判：读数不可判时不出判。"""
    if disp > lab.DISPERSE_THRESH:
        return 'INCONCLUSIVE'
    ratio = med / base_med
    if ratio < 1 - tol:
        return 'REGRESSION'
    if ratio > 1 + tol:
        return 'IMPROVEMENT'
    return 'PASS'


def load_baseline(path):
    if not os.path.exists(path):
        return None
    try:
        with open(path, encoding='utf-8') as f:
            doc = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        fail(f'基线读取失败 {path}: {e}')
    if doc.get('schema') != BASELINE_SCHEMA:
        fail(f'基线 schema 不识别 {doc.get("schema")!r}（期望 {BASELINE_SCHEMA}）')
    return doc


def repo_sha():
    sha = os.environ.get('GITHUB_SHA')
    if sha:
        return sha
    r = subprocess.run(['git', 'rev-parse', 'HEAD'],
                       capture_output=True, text=True)
    return r.stdout.strip() if r.returncode == 0 else 'unknown'


def write_json(path, doc):
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(doc, f, indent=1, ensure_ascii=False)
        f.write('\n')
    print(f'perf-gate: wrote {path}')


def baseline_doc(per_topo, tol, mode):
    """校准/刷新提案：compare 判级所需的全部字段 + 可选 per-topo tol 挂点。"""
    return {
        'schema': BASELINE_SCHEMA,
        'created_utc': lab.utc_now(),
        'xray_sha': repo_sha(),
        'source': mode,
        'tol_default': tol,
        'topologies': {
            r['topo']: {
                'throughput_mbps_median': r['throughput_mbps_median'],
                'throughput_Bps_rounds': r['throughput_Bps_rounds'],
                'dispersion': r['dispersion'],
                'alloc_mb': r['alloc_mb'],
            } for r in per_topo
        },
    }


def summary_rows(per_topo):
    for r in per_topo:
        med = r.get('throughput_mbps_median')
        yield '| ' + ' | '.join([
            r['topo'],
            f'{med:.1f}' if med is not None else '—',
            str(len(r.get('throughput_Bps_rounds') or [])),
            f"{r.get('dispersion') or 0.0:.1%}",
            f"{r['base_mbps']:.1f}" if 'base_mbps' in r else '—',
            f"{r['ratio']:.3f}" if 'ratio' in r else '—',
            f"{r['tol_effective']:.0%}" if 'tol_effective' in r else '—',
            r['verdict'],
        ]) + ' |'


def write_summary(path, doc, rc):
    head = ('# Perf Gate\n\n'
            f"- mode: **{doc['mode']}**  xray_sha: `{doc['xray_sha']}`  "
            f"window: {doc['started_utc']}..{doc['ended_utc']}\n"
            f"- outcome: {'REGRESSION' if doc['regression'] else
                         ('ERROR（测量失败）' if rc == 2 else 'no regression')}\n\n"
            '| topo | median MB/s | rounds | disp | base MB/s | ratio | tol | verdict |\n'
            '|---|---|---|---|---|---|---|---|\n')
    tail = ''
    if doc['mode'] == 'calibrate':
        tail += ('\n\n校准记录模式：判罚未激活。把本 artifact 的 `baseline-proposal.json` '
                 f'复核后提交到 `{doc["baseline_path"]}` 即激活门禁（校准期 5-7 晚）。\n')
    if 'IMPROVEMENT' in {r['verdict'] for r in doc['topologies']}:
        tail += ('\n含 IMPROVEMENT 拓扑：`baseline-proposal.json` 已按本窗刷新为基线提案'
                 '（人工复核后提交，防止陈旧低基线掩盖未来回归）。\n')
    if any(r['verdict'] == 'INCONCLUSIVE' for r in doc['topologies']):
        tail += ('\n含 INCONCLUSIVE 拓扑：runner 噪声超预算，不出判。该拓扑的 INCONCLUSIVE '
                 '频率是校准统计输入（>20% → 重定噪声预算，不放宽 tol）。\n')
    with open(path, 'w', encoding='utf-8') as f:
        f.write(head + '\n'.join(summary_rows(doc['topologies'])) + '\n' + tail)
    print(f'perf-gate: wrote {path}')


FIXTURE_VLESSENC = '\n'.join([
    'Choose one Authentication to use, do not mix them.',
    '',
    'Authentication: X25519, not Post-Quantum',
    '"decryption": "mlkem768x25519plus.native.600s.XDEC1"',
    '"encryption": "mlkem768x25519plus.native.0rtt.XENC1"',
    '',
    'Authentication: ML-KEM-768, Post-Quantum',
    '"decryption": "mlkem768x25519plus.native.600s.MDEC2"',
    '"encryption": "mlkem768x25519plus.native.0rtt.MENC2"',
    '',
])

FIXTURE_X25519 = 'PrivateKey: PRIV123\nPassword (PublicKey): PUB456\nHash32: HASH789\n'

# cert_pin 只做 PEM base64 解码 + sha256（不验签），任意证书体即可测解析路径
FIXTURE_PEM = '-----BEGIN CERTIFICATE-----\nZWJlY2VlZmU=\n-----END CERTIFICATE-----\n'


def self_check():
    """离线自检：拓扑解析 / 密钥·证书解析 / 判级分支 / 基线读写。"""
    tmp = tempfile.mkdtemp(prefix='perf-gate-selfcheck-')
    checks = []

    def expect(name, got, want):
        checks.append((name, got == want, f'{got!r} != {want!r}'))

    try:
        expect('topos default', parse_topos(''), DEFAULT_TOPOS)
        expect('topos strip', parse_topos(' vless-xhttp-reality , vmess-tcp '),
               ['vless-xhttp-reality', 'vmess-tcp'])
        try:
            parse_topos('bogus')
            expect('topos reject', 'no-raise', 'ValueError')
        except ValueError:
            expect('topos reject', 'ValueError', 'ValueError')

        lab.WORK = tmp
        with open(os.path.join(tmp, 'vlessenc.txt'), 'w', encoding='utf-8') as f:
            f.write(FIXTURE_VLESSENC)
        with open(os.path.join(tmp, 'x25519.txt'), 'w', encoding='utf-8') as f:
            f.write(FIXTURE_X25519)
        keys = lab.read_keys()
        # read_keys 返回整段 dot-join 值（mlkem768x25519plus.native.<mode>.<key>）
        expect('read_keys', keys,
               ('mlkem768x25519plus.native.600s.MDEC2',
                'mlkem768x25519plus.native.0rtt.MENC2', 'PRIV123', 'PUB456'))

        lab.CERT = os.path.join(tmp, 'cert.pem')
        with open(lab.CERT, 'w', encoding='utf-8') as f:
            f.write(FIXTURE_PEM)
        pin = lab.cert_pin()
        expect('cert_pin 64hex', len(pin) == 64 and all(c in '0123456789abcdef' for c in pin),
               True)

        cases = [
            ('pass', 100.0, 100.0, 0.05, 0.01, 'PASS'),
            ('regression', 90.0, 100.0, 0.05, 0.01, 'REGRESSION'),
            ('in-tol', 96.0, 100.0, 0.05, 0.01, 'PASS'),
            ('improvement', 106.0, 100.0, 0.05, 0.01, 'IMPROVEMENT'),
            ('per-topo tol', 92.0, 100.0, 0.10, 0.01, 'PASS'),
            ('inconclusive', 100.0, 100.0, 0.05, 0.16, 'INCONCLUSIVE'),
        ]
        for name, med, base, tol, disp, want in cases:
            expect(f'verdict {name}', verdict_for(med, base, tol, disp), want)

        doc = baseline_doc([{'topo': 'vmess-tcp', 'throughput_mbps_median': 321.0,
                             'throughput_Bps_rounds': [1e8, 2e8], 'dispersion': 0.5,
                             'alloc_mb': {'srv': None, 'cli': None}}],
                           0.05, 'self-check')
        bp = os.path.join(tmp, 'baseline.json')
        write_json(bp, doc)
        expect('baseline roundtrip',
               load_baseline(bp)['topologies']['vmess-tcp']['throughput_mbps_median'],
               321.0)
        expect('baseline missing → None',
               load_baseline(os.path.join(tmp, 'nope.json')), None)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    failed = [(n, d) for n, ok, d in checks if not ok]
    for name, ok, _ in checks:
        print(f'  {"ok  " if ok else "FAIL"} {name}')
    print(f'perf-gate self-check: {len(checks) - len(failed)}/{len(checks)} passed')
    return 0 if not failed else 1


def main():
    ap = argparse.ArgumentParser(
        description='perf-gate 编排层（gdtm3 MVP）：loopback 吞吐 vs 基线 JSON')
    ap.add_argument('--xray', help='被测二进制路径（release xray）')
    ap.add_argument('--baseline', help='基线 JSON 路径（缺失 = 校准记录模式）')
    ap.add_argument('--out', help='产物目录（results/ logs/ summary.md / baseline-proposal.json）')
    ap.add_argument('--topos', default='', help='逗号分隔拓扑；空 = 默认四拓扑')
    ap.add_argument('--rounds', type=int, default=5, help='每窗传输轮数（默认 5）')
    ap.add_argument('--tol', type=float, default=0.05,
                    help='回归阈值 |ratio-1|（默认 0.05；基线 per-topo tol 优先）')
    ap.add_argument('--calibration', action='store_true',
                    help='校准记录模式：不出判罚，只写数与基线提案')
    ap.add_argument('--keep-work', action='store_true', help='保留 scratch 目录（排障）')
    ap.add_argument('--self-check', action='store_true',
                    help='离线自检：拓扑/密钥解析、判级分支、基线读写')
    args = ap.parse_args()

    if args.self_check:
        sys.exit(self_check())
    if not (args.xray and args.baseline and args.out):
        fail('--xray/--baseline/--out 均必填（--self-check 除外）')
    if args.rounds < 1:
        fail(f'--rounds 必须 ≥1（得到 {args.rounds}）')
    if not 0 < args.tol < 1:
        fail(f'--tol 必须在 (0,1) 开区间（得到 {args.tol}）')
    try:
        topos = parse_topos(args.topos)
    except ValueError as e:
        fail(str(e))

    out_dir = os.path.abspath(args.out)
    res_dir = os.path.join(out_dir, 'results')
    log_dir = os.path.join(out_dir, 'logs')
    os.makedirs(res_dir, exist_ok=True)
    os.makedirs(log_dir, exist_ok=True)

    work = os.environ.get('XRAY_PERF_GATE_WORK') or tempfile.mkdtemp(
        prefix='perf-gate-work-')
    # harness 的 curl 硬编码 -o NUL；POSIX 上挂 /dev/null，免每轮 200MB 落盘进测量窗
    nul_link = None
    nul_path = os.path.join(os.getcwd(), 'NUL')
    if os.name == 'posix' and not os.path.lexists(nul_path):
        try:
            os.symlink('/dev/null', nul_path)
            nul_link = nul_path
        except OSError as e:
            print(f'perf-gate WARN: NUL→/dev/null 挂接失败（{e}），'
                  f'每轮下载将落盘 {nul_path}', file=sys.stderr)

    started = lab.utc_now()
    try:
        prepare_work(args.xray, work)
        base = None if args.calibration else load_baseline(args.baseline)
        mode = 'compare' if base else 'calibrate'
        per_topo = measure_all(args.xray, topos, args.rounds, args.tol,
                               (base or {}).get('topologies', {}), mode)
        verdicts = {r['verdict'] for r in per_topo}
        rc = 1 if 'REGRESSION' in verdicts else (2 if 'ERROR' in verdicts else 0)
        doc = {
            'schema': RESULTS_SCHEMA, 'mode': mode,
            'started_utc': started, 'ended_utc': lab.utc_now(),
            'xray_sha': repo_sha(), 'xray': args.xray,
            'rounds': args.rounds, 'tol': args.tol,
            'baseline_path': args.baseline, 'baseline_found': base is not None,
            'regression': 'REGRESSION' in verdicts,
            'topologies': per_topo,
        }
        write_json(os.path.join(res_dir, 'results.json'), doc)
        if mode == 'calibrate' or 'IMPROVEMENT' in verdicts:
            write_json(os.path.join(out_dir, 'baseline-proposal.json'),
                       baseline_doc([r for r in per_topo if r['verdict'] != 'ERROR'],
                                    args.tol, f'{mode} run {started}'))
        write_summary(os.path.join(out_dir, 'summary.md'), doc, rc)
    finally:
        for name in sorted(os.listdir(work)):
            if name.endswith('.log'):
                shutil.copy2(os.path.join(work, name), os.path.join(log_dir, name))
        if nul_link:
            os.remove(nul_link)
        if args.keep_work:
            print(f'perf-gate: scratch 保留于 {work}')
        else:
            shutil.rmtree(work, ignore_errors=True)
    sys.exit(rc)


if __name__ == '__main__':
    main()
