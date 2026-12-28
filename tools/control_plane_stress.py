#!/usr/bin/env python3
"""Control-plane / non-benchmark-focus module stress (bd mb8nk).

Modes (real config load + real traffic or API load, 5min-class):
  router      socks -> routing(200 rules) -> freedom -> echo
  dnsapp      socks -> IPIfNonMatch + dns app (fake UDP DNS) -> freedom -> echo
              every CONNECT uses a fresh random domain => one app-dns query per conn
  dispatcher  socks + sniffing(destOverride http); HTTP GET Host:127.0.0.1 per op
              sniffer rewrites target -> localdns literal -> freedom -> echo
  observatory observatory app probing local HTTP 204 target every 1s (+light traffic)
  policy      policy levels connIdle=2/uplinkOnly=1/downlinkOnly=1 + short-conn storm
  stats       stats + api(StatsService) + policy.system counters; data plane +
              gRPC QueryStats poll every 500ms over one h2 connection
  proxyman    api(HandlerService); gRPC ListInbounds/ListOutbounds poll every 500ms

reverse is NOT here: reuse reports/2026-12-24-risk-test/reverse_stress.py (360s, bd
mb8nk notes already reference it).

Usage: XRAY_BIN=<xray.exe> python tools/control_plane_stress.py <mode> <duration_secs> <out_dir>

Outputs per run: server.json server.log errors.log samples.csv summary.json
samples.csv is also written as metrics.csv in check_stress_leak.py format
(scenario=__proc__ load phase, __drain__ post-load phase) so the existing leak
gate judges it unchanged.
"""
import collections
import json
import os
import pathlib
import random
import socket
import struct
import subprocess
import sys
import threading
import time

import psutil

ROOT = pathlib.Path(__file__).resolve().parent
XRAY = pathlib.Path(os.environ.get("XRAY_BIN", ROOT.parent / "target/release/xray.exe"))
ERROR_LOG_CAP = 100
SAMPLE_INTERVAL = 10
DRAIN_SECS = 60
GRPC_POLL_MS = 500


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


# ---------- shared servers ----------

def start_echo_server():
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(64)
    port = srv.getsockname()[1]

    def accept_loop():
        while True:
            try:
                c, _ = srv.accept()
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

    threading.Thread(target=accept_loop, daemon=True).start()
    return port, srv


def start_http204_server(counter):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)
    port = srv.getsockname()[1]
    resp = b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"

    def accept_loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            counter["probes"] += 1

            def handle(c=c):
                try:
                    c.recv(4096)
                    c.sendall(resp)
                except OSError:
                    pass
                finally:
                    c.close()

            threading.Thread(target=handle, daemon=True).start()

    threading.Thread(target=accept_loop, daemon=True).start()
    return port, srv


def start_fake_dns_server(counter):
    """UDP DNS responder: every query gets A 127.0.0.1."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]

    def serve():
        while True:
            try:
                data, addr = srv.recvfrom(4096)
            except OSError:
                return
            if len(data) < 12:
                continue
            counter["queries"] += 1
            qid = data[:2]
            # echo the question section: starts after 12-byte header
            qend = 12
            while qend < len(data) and data[qend] != 0:
                qend += 1 + data[qend]
            qend += 5  # root label + qtype/qclass
            question = data[12:qend]
            answer = (
                b"\xc0\x0c" + b"\x00\x01\x00\x01"  # ptr to name, A, IN
                + struct.pack(">IH", 60, 4) + socket.inet_aton("127.0.0.1")
            )
            header = qid + struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0)
            srv.sendto(header + question + answer, addr)

    threading.Thread(target=serve, daemon=True).start()
    return port, srv


# ---------- gRPC over raw h2 (prior knowledge) ----------

class GrpcClient:
    def __init__(self, port, stats):
        import h2.config
        import h2.connection

        self.sock = socket.create_connection(("127.0.0.1", port), timeout=10)
        self.sock.settimeout(10)
        self.conn = h2.connection.H2Connection(
            config=h2.config.H2Configuration(client_side=True, header_encoding="utf-8"))
        self.conn.initiate_connection()
        self.sock.sendall(self.conn.data_to_send())
        self.next_stream = 3
        self.stats = stats

    def call(self, path: str, body: bytes = b"") -> bool:
        sid = self.next_stream
        self.next_stream += 2
        try:
            self.conn.send_headers(sid, [
                (":method", "POST"), (":scheme", "http"),
                (":authority", "127.0.0.1"), (":path", path),
                ("content-type", "application/grpc"), ("te", "trailers"),
            ])
            frame = b"\x00" + struct.pack(">I", len(body)) + body
            self.conn.send_data(sid, frame, end_stream=True)
            self.sock.sendall(self.conn.data_to_send())
            deadline = time.time() + 10
            status = None
            ended = False
            while not ended and time.time() < deadline:
                data = self.sock.recv(65536)
                if not data:
                    raise EOFError("h2 closed")
                for ev in self.conn.receive_data(data):
                    name = type(ev).__name__
                    if name in ("TrailersReceived", "ResponseReceived"):
                        for k, v in ev.headers:
                            if k == "grpc-status":
                                status = v
                    if name == "DataReceived":
                        self.conn.acknowledge_received_data(
                            ev.flow_controlled_length, ev.stream_id)
                    if name == "StreamEnded" and ev.stream_id == sid:
                        ended = True
                self.sock.sendall(self.conn.data_to_send())
            if not ended:
                raise RuntimeError("stream did not end within 10s")
            if status is None:
                raise RuntimeError("no grpc-status")
            ok = status == "0"
            if ok:
                self.stats["grpc_ok"] += 1
            else:
                self.stats["grpc_err"] += 1
                self.stats.setdefault("grpc_statuses", collections.Counter())
                self.stats["grpc_statuses"][f"status={status} {path.rsplit('/', 1)[-1]}"] += 1
            return ok
        except Exception as e:
            self.stats["grpc_err"] += 1
            msg = str(e).splitlines()[0][:100] if str(e) else repr(e)
            self.stats.setdefault("grpc_statuses", collections.Counter())
            self.stats["grpc_statuses"][f"{type(e).__name__}: {msg}"] += 1
            try:
                self.sock.close()
            except OSError:
                pass
            raise


# ---------- config builders ----------

def routing_rules_big(n):
    rules = []
    for i in range(n):
        rules.append({"type": "field",
                      "domain": [f"rule{i}.match.example"],
                      "outboundTag": "direct"})
    rules.append({"type": "field", "ip": ["10.0.0.0/8"], "outboundTag": "blackhole"})
    return rules


def build_cfg(mode, echo_port, extras):
    port = free_port()
    freedom = {"protocol": "freedom", "tag": "direct"}
    base = {
        "log": {"loglevel": "warning"},
        "inbounds": [{"tag": "socks-in", "listen": "127.0.0.1", "port": port,
                      "protocol": "socks", "settings": {"udp": False}}],
        "outbounds": [freedom],
    }
    if mode == "router":
        base["routing"] = {"domainStrategy": "AsIs", "rules": routing_rules_big(200)}
        base["outbounds"].append({"protocol": "blackhole", "tag": "blackhole"})
    elif mode == "dnsapp":
        # DNS 分流链路（Go 标准玩法）：dokodemo UDP 53 -> routing(port 53, udp)
        # -> dns outbound -> app dns (cache + upstream) -> fake UDP DNS。
        base["dns"] = {"servers": [f"127.0.0.1:{extras['dns_port']}"],
                       "disableCache": False, "queryStrategy": "UseIPv4"}
        base["routing"] = {"domainStrategy": "AsIs", "rules": [
            {"type": "field", "port": 53, "network": "udp", "outboundTag": "dns-out"}]}
        base["outbounds"].insert(0, {"protocol": "dns", "tag": "dns-out"})
        base["inbounds"] = [{
            "tag": "dns-in", "listen": "127.0.0.1", "port": port,
            "protocol": "dokodemo-door",
            "settings": {"address": "127.0.0.1", "port": 53, "network": "udp"}}]
    elif mode == "dispatcher":
        base["inbounds"][0]["sniffing"] = {"enabled": True,
                                           "destOverride": ["http", "tls"],
                                           "routeOnly": False}
    elif mode == "observatory":
        base["observatory"] = {
            "subjectSelector": ["direct"],
            "probeUrl": f"http://127.0.0.1:{extras['http_port']}/204",
            "probeInterval": "1s",
        }
    elif mode == "policy":
        base["policy"] = {"levels": {"0": {"handshake": 4, "connIdle": 2,
                                           "uplinkOnly": 1, "downlinkOnly": 1}}}
    elif mode in ("stats", "proxyman"):
        api_port = free_port()
        services = (["StatsService"] if mode == "stats" else ["HandlerService"])
        base["stats"] = {}
        base["api"] = {"tag": "api", "services": services}
        base["routing"] = {"domainStrategy": "AsIs", "rules": [
            {"type": "field", "inboundTag": ["api-in"], "outboundTag": "api"}]}
        base["inbounds"].append({
            "tag": "api-in", "listen": "127.0.0.1", "port": api_port,
            "protocol": "dokodemo-door", "settings": {"address": "127.0.0.1"}})
        if mode == "stats":
            base["policy"] = {"system": {
                "statsInboundUplink": True, "statsInboundDownlink": True,
                "statsOutboundUplink": True, "statsOutboundDownlink": True}}
        extras["api_port"] = api_port
    return port, base


# ---------- data-plane load ----------

def recv_exact(s, n):
    buf = bytearray()
    while len(buf) < n:
        d = s.recv(n - len(buf))
        if not d:
            raise EOFError("eof")
        buf.extend(d)
    return bytes(buf)


def socks_connect(s, port, host="127.0.0.1"):
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        raise RuntimeError("greet")
    if host == "127.0.0.1":
        req = b"\x05\x01\x00\x01" + socket.inet_aton(host) + port.to_bytes(2, "big")
    else:
        hb = host.encode()
        req = (b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + port.to_bytes(2, "big"))
    s.sendall(req)
    r = s.recv(64)
    if len(r) < 2 or r[1] != 0:
        raise RuntimeError(f"connect reply {r[:8]!r}")


class LoadStats:
    def __init__(self, elog):
        self.lock = threading.Lock()
        self.bytes = 0
        self.ok = 0
        self.errors = 0
        self.error_counts = collections.Counter()
        self.lats = []
        self.elog = elog
        self.logged = 0
        self.t0 = time.time()


def data_worker(stop, port, echo_port, payload, stats, delay_ms, host="127.0.0.1",
                http_op=False):
    while not stop.is_set():
        s = None
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=15)
            s.settimeout(30)
            socks_connect(s, echo_port, host)
            while not stop.is_set():
                t0 = time.perf_counter()
                # echo 是裸回显：发出什么（含 HTTP 头）就校验什么
                sent = (b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                        b"Content-Length: " + str(len(payload)).encode() +
                        b"\r\n\r\n") + payload if http_op else payload
                s.sendall(sent)
                got = recv_exact(s, len(sent))
                if got != sent:
                    raise RuntimeError("payload mismatch")
                dt = time.perf_counter() - t0
                with stats.lock:
                    stats.bytes += len(payload)
                    stats.ok += 1
                    stats.lats.append(dt)
                time.sleep(delay_ms / 1000.0)
        except Exception as e:
            with stats.lock:
                stats.errors += 1
                msg = str(e).splitlines()[0][:120] if str(e) else repr(e)
                key = f"{type(e).__name__}: {msg}"
                stats.error_counts[key] += 1
                if stats.logged < ERROR_LOG_CAP:
                    stats.elog.write(f"{time.time() - stats.t0:.3f}s {key}\n")
                    stats.elog.flush()
                    stats.logged += 1
            time.sleep(0.2)
        finally:
            if s:
                try:
                    s.close()
                except OSError:
                    pass


def dns_query_worker(stop, port, stats, delay_ms):
    """UDP DNS 查询洪水：随机域名 A 查询 -> 等应答 -> 校验 127.0.0.1。"""
    q = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    q.settimeout(5)
    while not stop.is_set():
        name = f"{random.randint(1, 2**31)}.stress.test"
        labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
        pkt = struct.pack(">HHHHHH", random.randint(0, 0xFFFF), 0x0100, 1, 0, 0, 0) \
            + labels + b"\x00" + b"\x00\x01\x00\x01"
        try:
            t0 = time.perf_counter()
            q.sendto(pkt, ("127.0.0.1", port))
            resp, _ = q.recvfrom(4096)
            if len(resp) < len(pkt) or b"\x7f\x00\x00\x01" not in resp:
                raise RuntimeError("bad answer")
            dt = time.perf_counter() - t0
            with stats.lock:
                stats.ok += 1
                stats.lats.append(dt)
            time.sleep(delay_ms / 1000.0)
        except Exception as e:
            with stats.lock:
                stats.errors += 1
                msg = str(e).splitlines()[0][:120] if str(e) else repr(e)
                key = f"{type(e).__name__}: {msg}"
                stats.error_counts[key] += 1
                if stats.logged < ERROR_LOG_CAP:
                    stats.elog.write(f"{time.time() - stats.t0:.3f}s {key}\n")
                    stats.elog.flush()
                    stats.logged += 1
            time.sleep(0.2)


# ---------- main ----------

def main():
    mode = sys.argv[1]
    duration = int(sys.argv[2]) if len(sys.argv) > 2 else 300
    out = pathlib.Path(sys.argv[3]) if len(sys.argv) > 3 else ROOT / f"cps-{mode}"
    out.mkdir(parents=True, exist_ok=True)

    echo_port, echo_srv = start_echo_server()
    extras = {}
    dns_srv = http_srv = None
    probe_counter = {"probes": 0}
    dns_counter = {"queries": 0}
    if mode == "dnsapp":
        extras["dns_port"], dns_srv = start_fake_dns_server(dns_counter)
    if mode == "observatory":
        extras["http_port"], http_srv = start_http204_server(probe_counter)

    port, cfg = build_cfg(mode, echo_port, extras)
    cfg_path = out / "server.json"
    cfg_path.write_text(json.dumps(cfg, indent=2))
    slog = open(out / "server.log", "w")
    elog = open(out / "errors.log", "w")
    p = subprocess.Popen([str(XRAY), "run", "-c", str(cfg_path)],
                         stdout=slog, stderr=slog)
    time.sleep(2)
    if p.poll() is not None:
        print("startup failed rc=", p.poll())
        print((out / "server.log").read_text()[-2000:])
        sys.exit(1)
    proc = psutil.Process(p.pid)

    payload = bytes((i * 7) % 251 for i in range(16384))
    stats = LoadStats(elog)
    grpc_stats = {"grpc_ok": 0, "grpc_err": 0, "grpc_statuses": collections.Counter()}
    stop = threading.Event()

    threads = []
    if mode == "dnsapp":
        threads = [threading.Thread(target=dns_query_worker, daemon=True, args=(
            stop, port, stats, 25)) for _ in range(4)]
    elif mode == "observatory":
        threads.append(threading.Thread(target=data_worker, daemon=True, args=(
            stop, port, echo_port, payload, stats, 900)))
    elif mode == "proxyman":
        threads.append(threading.Thread(target=data_worker, daemon=True, args=(
            stop, port, echo_port, payload, stats, 400)))
    elif mode == "dnsapp":
        for _ in range(4):
            threads.append(threading.Thread(target=data_worker, daemon=True, args=(
                stop, port, echo_port, payload, stats, 200,
                f"{random.randint(1, 2**31)}.stress.test")))
    elif mode == "dispatcher":
        for _ in range(4):
            threads.append(threading.Thread(target=data_worker, daemon=True, args=(
                stop, port, echo_port, payload, stats, 150, "127.0.0.1", True)))
    else:
        for _ in range(4):
            threads.append(threading.Thread(target=data_worker, daemon=True, args=(
                stop, port, echo_port, payload, stats, 150)))

    grpc_thread = None
    if mode == "stats":
        def grpc_loop():
            paths = ["/xray.app.stats.command.StatsService/QueryStats"]
            while not stop.is_set():
                try:
                    gc = GrpcClient(extras["api_port"], grpc_stats)
                    while not stop.is_set():
                        gc.call(paths[0])
                        time.sleep(GRPC_POLL_MS / 1000.0)
                except Exception:
                    pass  # counted in grpc_stats; reconnect on next outer loop
                time.sleep(0.5)
        grpc_thread = threading.Thread(target=grpc_loop, daemon=True)
        grpc_thread.start()
    elif mode == "proxyman":
        def grpc_loop():
            paths = ["/xray.app.proxyman.command.HandlerService/ListInbounds",
                     "/xray.app.proxyman.command.HandlerService/ListOutbounds"]
            k = 0
            while not stop.is_set():
                try:
                    gc = GrpcClient(extras["api_port"], grpc_stats)
                    while not stop.is_set():
                        gc.call(paths[k % 2])
                        k += 1
                        time.sleep(GRPC_POLL_MS / 1000.0)
                except Exception:
                    pass
                time.sleep(0.5)
        grpc_thread = threading.Thread(target=grpc_loop, daemon=True)
        grpc_thread.start()

    for t in threads:
        t.start()

    start = time.time()
    end = start + duration
    samples = []
    last_bytes = 0
    last_t = start
    with open(out / "samples.csv", "w") as fcsv, \
         open(out / "metrics.csv", "w") as fm:
        fcsv.write("t,elapsed_s,window_mb_s,rss_mb,total_mb,handles\n")
        fm.write("scenario,ts,rss_mb,fd_count\n")
        drain_until = end + DRAIN_SECS
        while time.time() < drain_until:
            time.sleep(SAMPLE_INTERVAL)
            now = time.time()
            phase = "__drain__" if now > end else "__proc__"
            with stats.lock:
                b = stats.bytes
            rss = proc.memory_info().rss / (1024 * 1024)
            handles = proc.num_handles()
            samples.append((now - start, rss, phase))
            if phase == "__proc__":
                win = (b - last_bytes) / (now - last_t) / (1024 * 1024) if now > last_t else 0
                last_bytes, last_t = b, now
                fcsv.write(f"{now:.3f},{now - start:.1f},{win:.4f},{rss:.2f},"
                           f"{b / (1024 * 1024):.2f},{handles}\n")
            fm.write(f"{phase},{int(now):d},{rss:.2f},{handles}\n")
            fcsv.flush()
            fm.flush()

    stop.set()
    for t in threads:
        t.join(timeout=8)
    if grpc_thread:
        grpc_thread.join(timeout=8)
    elapsed = time.time() - start
    with stats.lock:
        tb, oks, errs = stats.bytes, stats.ok, stats.errors
        lats = sorted(stats.lats)
        err_counts = dict(stats.error_counts)
    rss_load = [r for t, r, ph in samples if ph == "__proc__"]
    rss_drain = [r for t, r, ph in samples if ph == "__drain__"]

    def slope(vals):
        n = len(vals)
        if n < 2:
            return 0.0
        xs = list(range(n))
        mx, my = sum(xs) / n, sum(vals) / n
        den = sum((x - mx) ** 2 for x in xs)
        return sum((x - mx) * (y - my) for x, y in zip(xs, vals)) / den if den else 0.0

    p50 = lats[len(lats) // 2] * 1000 if lats else 0
    p95 = lats[int(len(lats) * 0.95)] * 1000 if lats else 0
    load_elapsed = max(duration, 1)
    summary = {
        "mode": mode, "duration_s": round(elapsed, 1),
        "ok_ops": oks, "errors": errs, "error_counts": err_counts,
        "total_mb": round(tb / (1024 * 1024), 2),
        "avg_mb_s": round(tb / load_elapsed / (1024 * 1024), 4),
        "op_p50_ms": round(p50, 2), "op_p95_ms": round(p95, 2),
        "rss_first_mb": round(rss_load[0], 2) if rss_load else None,
        "rss_last_mb": round(rss_load[-1], 2) if rss_load else None,
        "rss_peak_mb": round(max(rss_load), 2) if rss_load else None,
        "rss_slope_mb_per_min": round(slope(rss_load) * 6, 2),
        "rss_drain_last_mb": round(rss_drain[-1], 2) if rss_drain else None,
        "grpc_ok": grpc_stats["grpc_ok"], "grpc_err": grpc_stats["grpc_err"],
        "grpc_statuses": {k: v for k, v in grpc_stats["grpc_statuses"].items()},
        "dns_queries_served": dns_counter["queries"],
        "http_probes_served": probe_counter["probes"],
        "samples": len(samples), "xray_bin": str(XRAY),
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
    if dns_srv:
        dns_srv.close()
    if http_srv:
        http_srv.close()


if __name__ == "__main__":
    main()
