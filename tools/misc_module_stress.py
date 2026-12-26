#!/usr/bin/env python3
"""Long data stress for dokodemo-door inbound and blackhole outbound.

Usage: XRAY_BIN=<xray.exe> python tools/misc_module_stress.py <dokodemo|blackhole> <duration_secs> <out_dir>

bd nak77：errors 只计数不分类，16/618987 无法归因（连接重置？端口压力？）。
每轮异常按「类型 + 首行消息」归类进 summary.json 的 error_counts，前 100 条
带时间戳的全消息落 out_dir/errors.log 供复跑对照；server.log（xray warning 级）
保留服务端视角，两侧对得上才能定「统计口径」还是「真根因」。
"""
import collections
import json
import os
import pathlib
import socket
import subprocess
import sys
import threading
import time

import psutil

ROOT = pathlib.Path(__file__).resolve().parent
# 默认取仓库本地构建产物；跨 worktree 用 XRAY_BIN 指定
XRAY = pathlib.Path(os.environ.get("XRAY_BIN", ROOT.parent / "target/release/xray.exe"))

# errors.log 只留前 N 条全消息（0.0026% 量级的错误样本足够定性，洪水不落盘）
ERROR_LOG_CAP = 100


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def main():
    mode = sys.argv[1]
    duration = int(sys.argv[2]) if len(sys.argv) > 2 else 360
    out = pathlib.Path(sys.argv[3]) if len(sys.argv) > 3 else ROOT / f"{mode}-stress"
    out.mkdir(parents=True, exist_ok=True)
    if mode not in ("dokodemo", "blackhole"):
        raise SystemExit("mode must be dokodemo or blackhole")

    echo_srv = socket.socket()
    echo_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    echo_srv.bind(("127.0.0.1", 0))
    echo_port = echo_srv.getsockname()[1]
    echo_srv.listen(64)

    def echo_accept():
        while True:
            try:
                c, _ = echo_srv.accept()
            except OSError:
                return

            def handle(c=c):
                try:
                    while True:
                        d = c.recv(65536)
                        if not d:
                            break
                        c.sendall(d)
                except OSError:
                    pass
                finally:
                    c.close()

            threading.Thread(target=handle, daemon=True).start()

    threading.Thread(target=echo_accept, daemon=True).start()

    port = free_port()
    if mode == "dokodemo":
        cfg = {
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "tag": "dkd-in", "listen": "127.0.0.1", "port": port, "protocol": "dokodemo-door",
                "settings": {"address": "127.0.0.1", "port": echo_port, "network": "tcp"},
            }],
            "outbounds": [{"protocol": "freedom", "tag": "direct",
                           "settings": {"firewall": [{"action": "allow", "ip": ["127.0.0.1"]}]}}],
        }
    else:
        cfg = {
            "log": {"loglevel": "warning"},
            "inbounds": [{"tag": "socks-in", "listen": "127.0.0.1", "port": port, "protocol": "socks",
                          "settings": {"udp": False}}],
            "outbounds": [{"protocol": "blackhole", "tag": "blackhole"}],
        }
    cfg_path = out / "server.json"
    cfg_path.write_text(json.dumps(cfg))
    slog = open(out / "server.log", "w")
    elog = open(out / "errors.log", "w")
    p = subprocess.Popen([str(XRAY), "run", "-c", str(cfg_path)], stdout=slog, stderr=slog)
    time.sleep(2)
    if p.poll() is not None:
        print("startup failed", p.poll())
        print((out / "server.log").read_text()[-2000:])
        sys.exit(1)

    start = time.time()
    end = start + duration
    stop = threading.Event()
    lock = threading.Lock()
    total_bytes = 0
    ok = 0
    errors = 0
    error_counts = collections.Counter()
    logged = 0
    latencies = []
    payload = bytes((i * 7) % 251 for i in range(16384))

    def recv_exact(s, n):
        buf = bytearray()
        while len(buf) < n:
            d = s.recv(n - len(buf))
            if not d:
                raise EOFError("eof")
            buf.extend(d)
        return bytes(buf)

    def socks_connect(s):
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            raise RuntimeError("greet")
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + echo_port.to_bytes(2, "big"))
        r = s.recv(10)
        if len(r) < 2 or r[1] != 0:
            raise RuntimeError(f"connect {r!r}")

    def worker():
        nonlocal total_bytes, ok, errors, logged
        while not stop.is_set():
            s = None
            try:
                s = socket.create_connection(("127.0.0.1", port), timeout=15)
                s.settimeout(30)
                if mode == "blackhole":
                    socks_connect(s)
                    t0 = time.perf_counter()
                    # blackhole 接受后直接丢弃/关闭；发送或读取报连接关闭均属预期
                    try:
                        s.sendall(payload)
                    except OSError:
                        pass
                    try:
                        while s.recv(4096):
                            pass
                    except OSError:
                        pass
                    dt = time.perf_counter() - t0
                    with lock:
                        ok += 1
                        latencies.append(dt)
                else:
                    while not stop.is_set():
                        t0 = time.perf_counter()
                        s.sendall(payload)
                        got = recv_exact(s, len(payload))
                        if got != payload:
                            raise RuntimeError("mismatch")
                        dt = time.perf_counter() - t0
                        with lock:
                            total_bytes += len(payload)
                            ok += 1
                            latencies.append(dt)
            except Exception as e:
                with lock:
                    errors += 1
                    # bd nak77：类型 + 首行消息归类（10048 端口耗尽 / refused / 超时一目了然）
                    msg = str(e).splitlines()[0][:120] if str(e) else repr(e)
                    key = f"{type(e).__name__}: {msg}"
                    error_counts[key] += 1
                    if logged < ERROR_LOG_CAP:
                        elog.write(f"{time.time() - start:.3f}s {key}\n")
                        elog.flush()
                        logged += 1
                time.sleep(0.2)
            finally:
                if s:
                    try:
                        s.close()
                    except OSError:
                        pass

    threads = [threading.Thread(target=worker, daemon=True) for _ in range(4)]
    for t in threads:
        t.start()

    proc = psutil.Process(p.pid)
    samples = []
    last_bytes = 0
    last_t = start
    with open(out / "samples.csv", "w") as f:
        f.write("t,elapsed_s,window_mb_s,rss_mb,total_mb\n")
        while time.time() < end:
            time.sleep(10)
            now = time.time()
            with lock:
                b = total_bytes
            win = (b - last_bytes) / (now - last_t) / (1024 * 1024) if now > last_t else 0
            last_bytes, last_t = b, now
            rss = proc.memory_info().rss / (1024 * 1024)
            samples.append((now - start, b / (1024 * 1024), win, rss))
            f.write(f"{now:.3f},{now - start:.1f},{win:.4f},{rss:.2f},{b / (1024 * 1024):.2f}\n")
            f.flush()

    stop.set()
    for t in threads:
        t.join(timeout=5)
    elapsed = time.time() - start
    with lock:
        tb, oks, errs = total_bytes, ok, errors
        lats = sorted(latencies)
    rss_vals = [s[3] for s in samples[3:]] or [0]

    def slope(vals):
        n = len(vals)
        if n < 2:
            return 0.0
        xs = list(range(n)); mx = sum(xs) / n; my = sum(vals) / n
        den = sum((x - mx) ** 2 for x in xs)
        return sum((x - mx) * (y - my) for x, y in zip(xs, vals)) / den if den else 0.0

    p50 = lats[len(lats) // 2] * 1000 if lats else 0
    p95 = lats[int(len(lats) * 0.95)] * 1000 if lats else 0
    summary = {
        "mode": mode, "duration_s": round(elapsed, 1),
        "ok_ops": oks, "errors": errs,
        "error_counts": dict(error_counts),
        "total_mb": round(tb / (1024 * 1024), 2),
        "avg_mb_s": round(tb / elapsed / (1024 * 1024), 4),
        "op_p50_ms": round(p50, 2), "op_p95_ms": round(p95, 2),
        "rss_first_mb": round(samples[3][3], 2) if len(samples) > 3 else None,
        "rss_last_mb": round(samples[-1][3], 2) if samples else None,
        "rss_peak_mb": round(max(rss_vals), 2),
        "rss_slope_mb_per_min": round(slope(rss_vals) * 6, 2),
        "samples": len(samples),
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary, indent=2))
    p.terminate()
    try:
        p.wait(timeout=3)
    except Exception:
        p.kill()
    elog.close()
    slog.close()
    echo_srv.close()


if __name__ == "__main__":
    main()
