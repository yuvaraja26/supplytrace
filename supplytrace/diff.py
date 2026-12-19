"""Release diffing: what did version B add compared to version A?

Most damaging real-world PyPI/npm incidents were *compromised updates* of
trusted packages (account takeover, malicious maintainer). Diffing behaviour
and code between releases surfaces exactly what the new version introduced.
"""
from __future__ import annotations

import difflib
from pathlib import Path

from .models import ScanResult
from .scanner import scan

TEXT_EXT = {".py", ".pyi", ".toml", ".cfg", ".txt", ".json", ".yaml", ".yml", ".ini", ".sh", ".in"}
MAX_DIFF_LINES = 600


def _snapshot(root: Path) -> dict[str, str]:
    out = {}
    for p in sorted(root.rglob("*")):
        if p.is_file() and (p.suffix in TEXT_EXT or p.name in ("setup.py", "PKG-INFO")) and p.stat().st_size < 400_000:
            out[str(p.relative_to(root))] = p.read_text(errors="replace")
        if len(out) > 1500:
            break
    return out


def diff_results(a: ScanResult, b: ScanResult, src_a: dict, src_b: dict) -> dict:
    key = lambda f: (f.rule_id, f.title, f.file)   # line numbers shift between releases
    ka, kb = {key(f) for f in a.findings}, {key(f) for f in b.findings}
    new = [f.to_dict() for f in b.findings if key(f) not in ka and f.severity != "info"]
    gone = [f.to_dict() for f in a.findings if key(f) not in kb and f.severity != "info"]
    fa, fb = a.hashes.get("files", {}), b.hashes.get("files", {})
    added = sorted(set(fb) - set(fa))
    removed = sorted(set(fa) - set(fb))
    modified = sorted(p for p in set(fa) & set(fb) if fa[p] != fb[p])

    patches, budget = [], MAX_DIFF_LINES
    for path in modified + added:
        if path not in src_b or budget <= 0:
            continue
        d = list(difflib.unified_diff(src_a.get(path, "").splitlines(), src_b[path].splitlines(),
                                      f"a/{path}", f"b/{path}", lineterm="", n=3))
        if d:
            flagged = any(f["file"] == path for f in new)
            patches.append({"file": path, "status": "added" if path in added else "modified",
                            "flagged": flagged, "lines": d[:budget], "truncated": len(d) > budget})
            budget -= len(d)
    patches.sort(key=lambda p: (not p["flagged"], p["file"]))

    new_iocs = {t: sorted(set(b.iocs.get(t, [])) - set(a.iocs.get(t, []))) for t in ("domains", "ips", "urls")}
    tech_a = {t for f in a.findings for t in f.attack}
    new_tech = sorted({t for f in b.findings for t in f.attack} - tech_a)
    order = {"CLEAN": 0, "SUSPICIOUS": 1, "MALICIOUS": 2}
    delta = order[b.verdict] - order[a.verdict]
    if delta > 0 and b.verdict == "MALICIOUS":
        assessment = (f"COMPROMISED RELEASE: {b.package} {b.version} introduces proven malicious behaviour "
                      f"that {a.version} did not have. Treat as a supply-chain compromise; pin to {a.version}.")
    elif delta > 0:
        assessment = f"Risk increased from {a.verdict} to {b.verdict}. Review the new behaviour before upgrading."
    elif delta < 0:
        assessment = f"Risk decreased from {a.verdict} to {b.verdict}."
    elif new:
        assessment = f"Same verdict ({b.verdict}), but {len(new)} new signal(s) appeared. Review recommended."
    else:
        assessment = "No new risky behaviour introduced between these releases."
    return {"assessment": assessment, "verdict_change": [a.verdict, b.verdict],
            "risk_change": [a.risk_score, b.risk_score], "new_findings": new, "resolved_findings": gone,
            "files": {"added": added, "removed": removed, "modified": modified},
            "patches": patches, "new_iocs": new_iocs, "new_techniques": new_tech}


def scan_diff(target_a: str, target_b: str, dynamic: bool = True, progress=None) -> dict:
    step = progress or (lambda s: None)
    src_a, src_b = {}, {}
    step("scanning A")
    a = scan(target_a, dynamic, on_tree=lambda root: src_a.update(_snapshot(root)))
    step("scanning B")
    b = scan(target_b, dynamic, on_tree=lambda root: src_b.update(_snapshot(root)))
    step("diffing")
    return {"a": a.to_dict(), "b": b.to_dict(), "diff": diff_results(a, b, src_a, src_b)}
