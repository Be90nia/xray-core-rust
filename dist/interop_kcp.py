"""本地双向互操作: mKCP 传输层 (vmess+kcp).

风格与 dist/interop_matrix.py 一致: 单文件, Windows 本机; R<->R 对照 + R->G + G->R
三个方向 = 3 测. 验收口径与 run_full32 / interop_matrix 一致: socks5h curl
https://www.youtube.com/ body>5000B 且含 YouTube marker.

mKCP 是 UDP 传输, 跑在 server/client 进程的 UDP socket 上; socks5h TCP 经
vless/vmess+kcp outbound 整流到 UDP, 再经 inbound 解包. Go/Rust 均用 alterId=0.

证书非必需（明文 UDP）, 此处仍生成 RSA 证书便于将来扩展 mKCP+TLS 子用例.
"""
import subprocess, time, os, json, base64, hashlib

RUST = 'dist/xray.exe'
GO = 'D:/Project/Xray-core/target/xray-go.exe'
UUID = 'b831381d-6324-4d53-ad4f-8cda48b30811'
WORK = 'D:/tmp/interop_kcp'
os.makedirs(WORK, exist_ok=True)
CERT = os.path.join(WORK, 'cert.pem')
KEY = os.path.join(WORK, 'key.pem')

OPENSSL_CNF = """[req]
distinguished_name = dn
x509_extensions = v3_req
prompt = no
[dn]
CN = localhost
[v3_req]
subjectAltName = DNS:localhost,IP:127.0.0.1
"""


def gen_cert():
    cnf = CERT + '.cnf'
    with open(cnf, 'w') as f:
        f.write(OPENSSL_CNF)
    r = subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                        '-keyout', KEY, '-out', CERT, '-days', '2', '-config', cnf],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError('openssl 证书生成失败: ' + r.stderr.strip()[:300])
    with open(CERT) as f:
        der = base64.b64decode(''.join(l for l in f.read().splitlines() if '-----' not in l))
    return hashlib.sha256(der).hexdigest()


PIN = gen_cert()


def kcp_stream():
    # Go KCPConfig 字段: mtu/tti/uplinkCapacity/downlinkCapacity/cwndMultiplier/maxSendingWindow/header/seed.
    # 默认 mtu=1350 (以太网典型值), tti=50ms (Go/Rust 均 10~1000 内), bandwidth=5MB/s.
    return {"network": "kcp", "kcpSettings": {"mtu": 1350, "tti": 50,
                                              "uplinkCapacity": 5, "downlinkCapacity": 5}}


def build(idx, server_bin, client_bin):
    """返回 (P_server, S_client_socks, server_inbound, client_outbound)."""
    P = 18500 + idx * 2
    S = P + 1
    # vmess+kcp: alterId=0 (AEAD), security="auto" 兼容 Go/Rust
    si = {"port": P, "listen": "127.0.0.1", "protocol": "vmess",
          "settings": {"clients": [{"id": UUID, "alterId": 0}]},
          "streamSettings": kcp_stream()}
    co = {"protocol": "vmess", "settings": {"vnext": [
        {"address": "127.0.0.1", "port": P,
         "users": [{"id": UUID, "alterId": 0, "security": "auto"}]}]},
          "streamSettings": kcp_stream()}
    return P, S, si, co


def stop_process(proc):
    """只清理本脚本启动的进程句柄（Windows 按 PID 树 taskkill，不按映像名全局杀）。"""
    if proc is None or proc.poll() is not None:
        return
    if os.name == 'nt':
        subprocess.run(['taskkill', '/PID', str(proc.pid), '/T', '/F'],
                       capture_output=True, timeout=5)
    else:
        proc.kill()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def run_one(idx, server_bin, client_bin, tag):
    P, S, si, co = build(idx, server_bin, client_bin)
    scfg = {"log": {"loglevel": "warning"}, "inbounds": [si],
            "outbounds": [{"protocol": "freedom",
                           "settings": {"finalRules": [{"action": "allow"}]}}]}
    ccfg = {"log": {"loglevel": "warning"},
            "inbounds": [{"listen": "127.0.0.1", "port": S, "protocol": "socks",
                          "settings": {"udp": True}}],
            "outbounds": [co]}
    scp = os.path.join(WORK, f's{idx}.json')
    ccp = os.path.join(WORK, f'c{idx}.json')
    with open(scp, 'w') as f:
        f.write(json.dumps(scfg))
    with open(ccp, 'w') as f:
        f.write(json.dumps(ccfg))
    ps = pc = None
    ps_log = pc_log = None
    try:
        ps_log = open(os.path.join(WORK, f's{idx}.log'), 'wb')
        ps = subprocess.Popen([server_bin, 'run', '-c', scp],
                              stdout=ps_log, stderr=subprocess.STDOUT)
        time.sleep(2.5)
        pc_log = open(os.path.join(WORK, f'c{idx}.log'), 'wb')
        pc = subprocess.Popen([client_bin, 'run', '-c', ccp],
                              stdout=pc_log, stderr=subprocess.STDOUT)
        bp = os.path.join(WORK, f'b{idx}.body')
        try:
            r = subprocess.run(['curl', '-sS', '--max-time', '20', '-x',
                                f'socks5h://127.0.0.1:{S}',
                                'https://www.youtube.com/', '-o', bp, '-w', 'HTTP:%{http_code}'],
                               capture_output=True, text=True, timeout=25)
            bs = os.path.getsize(bp) if os.path.exists(bp) else 0
            marker = b'YouTube' in open(bp, 'rb').read(200000) if bs else False
            flag = 'PASS' if (bs > 5000 and marker) else 'FAIL'
            err = r.stderr.strip()[:60]
        except Exception as e:
            flag, bs, err = 'FAIL', 0, str(e)[:60]
        if flag == 'FAIL':
            for lp in (os.path.join(WORK, f's{idx}.log'), os.path.join(WORK, f'c{idx}.log')):
                try:
                    tail = open(lp, 'rb').read()[-400:].decode(errors='replace').replace('\n', ' | ')
                    err += f' [{os.path.basename(lp)}:{tail[:200]}]'
                except Exception:
                    pass
    finally:
        stop_process(ps)
        stop_process(pc)
        if ps_log is not None:
            ps_log.close()
        if pc_log is not None:
            pc_log.close()
    print(f'[{flag}] #{idx:02d} {tag:14s} {"vmess/kcp":12s} HTTP body={bs:7d}B {err}', flush=True)
    return flag


if __name__ == '__main__':
    results = []
    idx = 1
    print('== A: Rust client -> Rust server (mock 对照, vmess+kcp 必通) ==', flush=True)
    results.append(run_one(idx, RUST, RUST, 'Rust->Rust'))
    idx += 1
    print('== B: Rust client -> Go server ==', flush=True)
    results.append(run_one(idx, GO, RUST, 'Rust->Go'))
    idx += 1
    print('== C: Go client -> Rust server ==', flush=True)
    results.append(run_one(idx, RUST, GO, 'Go->Rust'))

    ok = results.count('PASS')
    print(f'\n=== 互操作 mKCP: {ok}/{len(results)} PASS ===')
