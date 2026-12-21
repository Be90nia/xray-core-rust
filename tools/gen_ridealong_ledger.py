"""Regenerate ride-along ledger from bd (sugjv carrier rebuild, 2026-12-22).

Original reports/issue-734-design-critique/ride-along-ledger.md was lost in the
2026-12-08 disk incident; bd remains the single source of truth for pointer
tickets, so the ledger is regenerated from a full bd export.

Usage: python tools/gen_ridealong_ledger.py [bd-list-json-file]
  Reads `bd list --all --json` output (pass a file path to replay, else stdin).
Writes (main repo, reports/ is not git-tracked):
  D:/Project/Xray-core-rust/reports/issue-734-design-critique/ride-along-ledger.md
  D:/Project/Xray-core-rust/reports/issue-734-design-critique/ride-along-ledger.jsonl
"""
import json
import sys

OUT_DIR = r"D:/Project/Xray-core-rust/reports/issue-734-design-critique"


def anchor_of(t):
    md = t.get("metadata", {})
    a = md.get("anchor") or md.get("ride_along_anchor")
    if a:
        return f"GH #{a}" if isinstance(a, int) else str(a)
    for l in t.get("labels", []):
        if l.startswith("anchor-"):
            return "GH #" + l[len("anchor-"):]
    if "design-anchor" in t.get("labels", []):
        return "design-anchor"
    return "(none)"


def state_of(t):
    md = t.get("metadata", {})
    s = md.get("state")
    if s:
        return s
    for l in t.get("labels", []):
        if l.startswith("state-"):
            return l[len("state-"):]
    return "(none)"


def main():
    src = open(sys.argv[1], encoding="utf-8") if len(sys.argv) > 1 else sys.stdin
    ts = json.load(src)
    gh = [t for t in ts if (t.get("external_ref") or "").startswith("gh-")]
    gh.sort(key=lambda t: t.get("metadata", {}).get("gh_number") or 0)
    rows = [
        {
            "bd_id": t["id"],
            "gh": t.get("metadata", {}).get("gh_number"),
            "title": t["title"],
            "anchor": anchor_of(t),
            "state": state_of(t),
            "priority": t.get("priority"),
            "status": t.get("status"),
        }
        for t in gh
    ]
    header = (
        "2026-12-22 从 bd 重生，原件 12-08 磁盘事故丢失。"
        "口径：bd 全量导出中 external_ref=gh-* 的 %d 张指针票（open+closed），"
        "锚点取 metadata.anchor / ride_along_anchor（退 labels anchor-*），"
        "state 取 metadata.state（退 labels state-*）。"
        "权威源 = bd（工作状态）与 GH issue（讨论证据），本表只是快照。" % len(rows)
    )
    md = "# Ride-along Ledger（bd 指针票快照）\n\n> " + header + "\n\n"
    md += "| 票号 | 标题 | 锚点 | state | 优先级 |\n|---|---|---|---|---|\n"
    for r in rows:
        title = (r["title"] or "").replace("|", "\\|")
        md += "| %s | %s | %s | %s | P%s |\n" % (
            r["bd_id"], title, r["anchor"], r["state"], r["priority"])
    with open(OUT_DIR + "/ride-along-ledger.md", "w", encoding="utf-8", newline="\n") as f:
        f.write(md)
    with open(OUT_DIR + "/ride-along-ledger.jsonl", "w", encoding="utf-8", newline="\n") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    print("rows:", len(rows), "open:", sum(1 for r in rows if r["status"] == "open"))
    anchors = {}
    for r in rows:
        anchors[r["anchor"]] = anchors.get(r["anchor"], 0) + 1
    print("anchors:", dict(sorted(anchors.items())))
    print("md bytes:", len(md.encode("utf-8")))


if __name__ == "__main__":
    main()
