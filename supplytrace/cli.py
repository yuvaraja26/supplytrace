"""Command-line interface.

  supplytrace scan pypi:requests==2.32.3 --html report.html
  supplytrace scan ./some-package-dir --sarif out.sarif
  supplytrace scan-reqs requirements.txt --fail-on suspicious
  supplytrace serve                      # web console on http://127.0.0.1:8787

Exit codes (CI gating): 0 clean, 1 suspicious, 2 malicious, 3 error.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

from . import __version__, report
from .scanner import scan

COL = {"MALICIOUS": "\033[1;31m", "SUSPICIOUS": "\033[1;33m", "CLEAN": "\033[1;32m"}
RESET = "\033[0m"


def _print(r):
    c = COL[r.verdict] if sys.stdout.isatty() else ""
    rs = RESET if c else ""
    print(f"\n{c}[{r.verdict}]{rs} {r.package} {r.version}  risk={r.risk_score}/100  ({r.duration_s}s)")
    for why in r.reasoning:
        print(f"   - {why}")
    for f in r.findings:
        if f.severity in ("info",):
            continue
        loc = f"{f.file}:{f.line}" if f.line else f.file
        print(f"   {f.severity.upper():8} {f.rule_id:12} {f.title}  [{loc}]")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="supplytrace", description="Evidence-gated malicious package detection")
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("scan", "scan-reqs"):
        p = sub.add_parser(name)
        p.add_argument("targets", nargs="+")
        p.add_argument("--no-dynamic", action="store_true", help="static analysis only")
        p.add_argument("--json"), p.add_argument("--sarif"), p.add_argument("--html")
        p.add_argument("--fail-on", choices=["malicious", "suspicious"], default="malicious")
    sv = sub.add_parser("serve", help="launch the web console")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8787)
    sv.add_argument("--workers", type=int, default=2)
    sv.add_argument("--db", help="history database (default ~/.supplytrace/history.db)")
    a = ap.parse_args(argv)
    if a.cmd == "serve":
        from .web import serve
        serve(a.host, a.port, a.workers, a.db)
        return 0

    targets = a.targets
    if a.cmd == "scan-reqs":
        targets = []
        for f in a.targets:
            for line in Path(f).read_text().splitlines():
                line = line.split("#")[0].strip()
                m = re.match(r"^([A-Za-z0-9._-]+)\s*(==\s*([^\s;]+))?", line)
                if m and not line.startswith("-"):
                    targets.append(f"pypi:{m.group(1)}" + (f"=={m.group(3)}" if m.group(3) else ""))

    results = []
    for t in targets:
        try:
            r = scan(t, dynamic=not a.no_dynamic)
            results.append(r)
            _print(r)
        except Exception as ex:
            print(f"[ERROR] {t}: {type(ex).__name__}: {ex}", file=sys.stderr)
    if a.json:
        Path(a.json).write_text(report.to_json(results))
    if a.sarif:
        Path(a.sarif).write_text(report.to_sarif(results))
    if a.html:
        Path(a.html).write_text(report.to_html(results))
    if not results:
        return 3
    if any(r.verdict == "MALICIOUS" for r in results):
        return 2
    if a.fail_on == "suspicious" and any(r.verdict == "SUSPICIOUS" for r in results):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
