"""CLI: ci-fork-guard scan [path] [--json] [--html out] [--fail-on high] [--changed file ...]"""
import argparse, json, subprocess, sys
from pathlib import Path
from .auditor import scan, SEVERITY_ORDER
from .report import render_html

def _changed_from_git(root: Path, base: str) -> list[str]:
    try:
        out = subprocess.run(["git", "-C", str(root), "diff", "--name-only", f"{base}...HEAD"],
                             capture_output=True, text=True, timeout=20)
        return [l.strip() for l in out.stdout.splitlines() if l.strip()]
    except Exception:
        return []

def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="ci-fork-guard",
        description="Audit your repo for fork-PR CI/preview secret-theft patterns. Read-only; never runs code.")
    p.add_argument("path", nargs="?", default=".", help="repo root to scan (default: .)")
    p.add_argument("--json", action="store_true", help="JSON output")
    p.add_argument("--html", metavar="FILE", help="write black+gold dashboard HTML report")
    p.add_argument("--fail-on", default="high", choices=list(SEVERITY_ORDER),
                   help="exit 1 if a finding at/above this severity exists (default: high)")
    p.add_argument("--changed", nargs="*", default=None,
                   help="PR changed files to check (install/build-script risk)")
    p.add_argument("--diff-base", metavar="REF", help="git base ref; changed files taken from git diff")
    a = p.parse_args(argv)
    root = Path(a.path)
    if not root.exists():
        print(f"error: path not found: {root}", file=sys.stderr); return 2
    changed = a.changed
    if a.diff_base:
        changed = _changed_from_git(root, a.diff_base)
    result = scan(root, changed)
    if a.html:
        Path(a.html).write_text(render_html(result), encoding="utf-8")
    if a.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"\n🛡️  CI FORK GUARD  ·  risk {result['risk_score']}/100 ({result['risk_level']})"
              f"  ·  {len(result['workflows_scanned'])} workflow(s)\n")
        icons = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢", "info": "🔵"}
        for x in result["findings"]:
            print(f"{icons[x['severity']]} [{x['severity'].upper()}] {x['rule']} {x['file']}:{x['line']}")
            print(f"   {x['title']}\n   > {x['evidence']}\n   Fix: {x['fix']}\n")
        if not result["findings"]:
            print("✅ No fork-CI secret-theft patterns found.\n")
        if a.html:
            print(f"📄 Dashboard report: {a.html}")
    worst = max((SEVERITY_ORDER[x["severity"]] for x in result["findings"]), default=-1)
    return 1 if worst >= SEVERITY_ORDER[a.fail_on] else 0

if __name__ == "__main__":
    raise SystemExit(main())
