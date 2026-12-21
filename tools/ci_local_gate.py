#!/usr/bin/env python
"""Local CI-parity gate runner (qx5xc ⑤ / tools/ci_local_gate).

One command running the gates CI runs, same caliber, same order:

  fmt     per-workspace-member `cargo fmt -p <member> -- --check`.
          Plain `cargo fmt --all` is NOT CI caliber: it reaches into the
          workspace-excluded crates/udf-frame path dep and goes permanently
          red (docs/ops/udf-frame-pin.md step 4). CI and this script loop
          members instead.
  clippy  cargo clippy -jN --workspace --all-targets -- -D warnings
  doc     cargo doc -jN --workspace --no-deps
  test    cargo test -jN [-p <crates...>] [-- --skip <flaky patterns>]
          (enabled by --test or an explicit -p with --test; scoped -p omits
          --all-targets, the workspace-wide run keeps it)

--quick: fmt + clippy only, restricted to changed crates (git diff vs HEAD +
untracked; override with -p). Unmappable files (root docs, .github, tests/)
fall back to the full workspace so nothing escapes the gate.

--skip-flaky: appends libtest `--skip` for the known wall-clock-sensitive
cargo tests. Workflow-/class-level flakes have no cargo test name to filter;
they are listed in FLAKY for reporting only.

btls build env (CLAUDE.md §1) is injected with setdefault — an explicitly
exported value always wins. CARGO_INCREMENTAL=0 is likewise defaulted
(nightly-2026-05-28 ICE on xray-core lib tests when incremental is on).

--self-test: zero-compilation checks only (argument parsing, package-name
extraction from a synthetic diff, flake-list sanity incl. a source read for
the listener_factory pattern); exits before any cargo invocation.

Exit codes: 0 all green, 1 a gate failed, 2 usage/setup error.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Machine-level build prerequisites; defaults follow CLAUDE.md §1 verbatim.
BTLS_ENV = {
    "BORING_BSSL_ASSUME_PATCHED": "1",
    "BORING_BSSL_SOURCE_PATH": "D:/Project/Xray-core-rust/target/boringssl-patched",
    "PROTOC": "D:/Project/tools/bin/protoc.exe",
    "LIBCLANG_PATH": "D:\\Program Files\\llvm\\bin",
    "CARGO_INCREMENTAL": "0",
}

# Known wall-clock-sensitive flakes. scope=cargo-test entries carry a libtest
# --skip substring and are applied by --skip-flaky; other scopes are advisory.
FLAKY = [
    {
        "pattern": "listener_factory",
        "scope": "cargo-test",
        "reason": "hysteria quinn 回环墙钟门（quinn_adapter roundtrip 族）；"
                  "后台进程 timer 节流下偶发超时（bd gpw69 族）",
    },
    {
        "pattern": None,
        "scope": "workflow",
        "reason": "macOS interop：Interop (os) macos runner 级 cancelled/steps=0"
                  "（bd ieybd）；本地无对应 cargo 测试名，不参与 --skip 过滤",
    },
    {
        "pattern": None,
        "scope": "test-class",
        "reason": "PID 复用 temp dir：temp_dir()+process::id() 命名类测试在 OS "
                  "复用 PID 时撞残留目录，无法按名过滤；症状=File exists",
    },
]


def default_jobs() -> int:
    return max(1, (os.cpu_count() or 2) // 2)


def inject_env() -> None:
    for k, v in BTLS_ENV.items():
        os.environ.setdefault(k, v)


def workspace_members() -> dict[str, str]:
    """Package name -> manifest dir (forward slashes), workspace members only."""
    out = subprocess.run(
        ["cargo", "metadata", "--no-deps", "--format-version", "1"],
        cwd=REPO, capture_output=True, text=True, check=False,
    )
    if out.returncode != 0:
        sys.stderr.write(out.stderr)
        raise SystemExit(2)
    meta = json.loads(out.stdout)
    return {
        p["name"]: os.path.abspath(p["manifest_path"]).replace("\\", "/").rsplit("/", 1)[0]
        for p in meta["packages"]
    }


def packages_from_changes(
    changed: list[str], members: dict[str, str]
) -> set[str]:
    """Map changed file paths to package names; unmappable files select all."""
    hits: set[str] = set()
    unmapped = False
    for f in changed:
        norm = f.replace("\\", "/")
        for name, d in members.items():
            if norm.startswith(d + "/"):
                hits.add(name)
                break
        else:
            unmapped = True
    if unmapped or not hits:
        return set(members)
    return hits


def changed_files(base: str | None) -> list[str]:
    def git(*args: str) -> list[str]:
        out = subprocess.run(
            ["git", "-C", REPO, *args], capture_output=True, text=True, check=False
        )
        if out.returncode != 0:
            sys.stderr.write(out.stderr)
            raise SystemExit(2)
        return [l for l in out.stdout.splitlines() if l]

    files = git("diff", "--name-only", *( [base, "HEAD"] if base else ["HEAD"] ))
    files += git("ls-files", "--others", "--exclude-standard")
    return sorted(set(files))


def run(cmd: list[str], desc: str) -> bool:
    print(f"\n=== [{desc}] $ {' '.join(cmd)}")
    sys.stdout.flush()
    return subprocess.call(cmd, cwd=REPO) == 0


def gate_fmt(pkgs: list[str], members: dict[str, str]) -> bool:
    scope = pkgs or sorted(members)
    ok = True
    for name in scope:
        if name not in members:
            print(f"fmt: 未知包 {name}（不在 workspace 成员里）")
            return False
        ok = run(["cargo", "fmt", "-p", name, "--", "--check"],
                 f"fmt {name}") and ok
        if not ok:
            break
    return ok


def gate_clippy(jobs: int, pkgs: list[str]) -> bool:
    cmd = ["cargo", "clippy", "-j", str(jobs)]
    if pkgs:
        for p in pkgs:
            cmd += ["-p", p]
    else:
        cmd += ["--workspace"]
    cmd += ["--all-targets", "--", "-D", "warnings"]
    return run(cmd, "clippy")


def gate_doc(jobs: int) -> bool:
    return run(["cargo", "doc", "-j", str(jobs), "--workspace", "--no-deps"], "doc")


def gate_test(jobs: int, pkgs: list[str], skip_flaky: bool) -> bool:
    cmd = ["cargo", "test", "-j", str(jobs)]
    if pkgs:
        for p in pkgs:
            cmd += ["-p", p]
    else:
        cmd += ["--workspace", "--all-targets"]
    if skip_flaky:
        cmd += ["--", *[f"--skip={f['pattern']}" for f in FLAKY if f["scope"] == "cargo-test"]]
    return run(cmd, "test")


def self_test() -> int:
    failures: list[str] = []

    def check(label: str, cond: bool) -> None:
        print(("PASS " if cond else "FAIL ") + label)
        if not cond:
            failures.append(label)

    p = build_parser()
    a = p.parse_args(["--quick", "-p", "xray-app-router"])
    check("parse --quick -p", a.quick and a.pkgs == ["xray-app-router"] and not a.test)
    a = p.parse_args([])
    check("parse 默认门", not a.quick and not a.test and not a.skip_flaky
          and a.pkgs == [] and a.base is None)
    a = p.parse_args(["--test", "--skip-flaky", "--base", "origin/master"])
    check("parse --test --skip-flaky --base",
          a.test and a.skip_flaky and a.base == "origin/master")

    members = {"xray-app-router": "crates/xray-app-router", "xray-core": "crates/xray-core"}
    check("提取单 crate", packages_from_changes(
        ["crates/xray-app-router/src/condition.rs"], members) == {"xray-app-router"})
    check("提取双 crate", packages_from_changes(
        ["crates/xray-core/src/a.rs", "crates/xray-app-router/src/b.rs"], members)
        == {"xray-app-router", "xray-core"})
    check("提取 Windows 反斜杠", packages_from_changes(
        ["crates\\xray-core\\tests\\x.rs"], members) == {"xray-core"})
    check("不可映射回退全量", packages_from_changes(["README.md"], members) == set(members))
    check("空清单回退全量", packages_from_changes([], members) == set(members))

    ct = [f for f in FLAKY if f["scope"] == "cargo-test"]
    advisory = [f for f in FLAKY if f["scope"] != "cargo-test"]
    check("flake 清单非空且含 cargo-test 项", len(FLAKY) >= 3 and ct)
    check("cargo-test 项 pattern 非空", all(f["pattern"] for f in ct))
    check("advisory 项有 reason", all(f["reason"] for f in advisory))
    pats = [f["pattern"] for f in FLAKY if f["pattern"]]
    check("pattern 无重复", len(pats) == len(set(pats)))
    src = os.path.join(REPO, "crates/xray-transport-hysteria/src/quinn_adapter.rs")
    with open(src, encoding="utf-8") as fh:
        body = fh.read()
    check("listener_factory 是真实测试族", "fn listener_factory" in body
          and any(f["pattern"] == "listener_factory" for f in ct))

    print(f"\nself-test: {'PASS' if not failures else 'FAIL'}"
          f"（{len(failures)} 项失败）")
    return 0 if not failures else 1


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="本地一把跑 CI 同口径门（fmt/clippy/doc/test）")
    ap.add_argument("--quick", action="store_true",
                    help="只跑 fmt+clippy，范围限改动 crate（git diff；-p 覆盖）")
    ap.add_argument("-p", "--package", action="append", dest="pkgs", default=[],
                    help="限定包（可重复）；fmt/clippy/test 共用")
    ap.add_argument("--test", action="store_true",
                    help="加跑 test 门（默认只有 fmt+clippy+doc）")
    ap.add_argument("--skip-flaky", action="store_true",
                    help="test 门追加已知墙钟敏感 flake 的 --skip")
    ap.add_argument("--base", metavar="REF",
                    help="--quick 的 diff 基线（默认 HEAD 工作树+未跟踪）")
    ap.add_argument("--self-test", action="store_true",
                    help="零编译自检（参数解析/包名提取/flake 清单）后退出")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.self_test:
        return self_test()

    inject_env()
    jobs = default_jobs()
    members = workspace_members()
    gates = ["fmt", "clippy"] + ([] if args.quick else ["doc"]) + (
        ["test"] if (args.test or (args.quick and args.skip_flaky)) else [])

    pkgs = args.pkgs
    if args.quick and not pkgs:
        pkgs = sorted(packages_from_changes(changed_files(args.base), members))
        print(f"--quick 改动包：{pkgs or '(全量)'}")

    results = []
    for gate in gates:
        ok = {
            "fmt": lambda: gate_fmt(pkgs, members),
            "clippy": lambda: gate_clippy(jobs, pkgs),
            "doc": lambda: gate_doc(jobs),
            "test": lambda: gate_test(jobs, pkgs, args.skip_flaky),
        }[gate]()
        results.append((gate, ok))
        if not ok:
            break

    print("\n=== 结果 ===")
    for g, ok in results:
        print(f"  {g:6s} {'GREEN' if ok else 'RED'}")
    if not all(ok for _, ok in results):
        print(f"（后续门未跑：{[g for g in gates[len(results):]]}）")
        return 1
    print(f"全绿（{len(results)} 门，-j{jobs}）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
