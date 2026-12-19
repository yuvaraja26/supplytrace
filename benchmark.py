"""Reproducible evaluation: runs SupplyTrace over the labelled corpus and
prints precision / recall per layer (static-only vs. full pipeline).

    python tests/build_corpus.py && python benchmark.py
"""
from __future__ import annotations

import json
import time
from pathlib import Path

from supplytrace.scanner import scan

CORPUS = Path(__file__).parent / "tests" / "corpus"
LABEL = {"malicious": True, "benign": False}
HELDOUT_LABEL = {"numpyy": True, "openai-tools-pro": True, "httpx-retry": False}


def samples():
    for kind in ("malicious", "benign"):
        for d in sorted((CORPUS / kind).iterdir()):
            yield d, LABEL[kind], kind
    for d in sorted((CORPUS / "heldout").iterdir()):
        yield d, HELDOUT_LABEL[d.name], "heldout"


def metrics(rows, flagged_if):
    tp = sum(1 for r in rows if r["mal"] and flagged_if(r))
    fp = sum(1 for r in rows if not r["mal"] and flagged_if(r))
    fn = sum(1 for r in rows if r["mal"] and not flagged_if(r))
    prec = tp / (tp + fp) if tp + fp else 1.0
    rec = tp / (tp + fn) if tp + fn else 1.0
    return tp, fp, fn, prec, rec


def main():
    rows = []
    t0 = time.time()
    for d, mal, kind in samples():
        full = scan(str(d), dynamic=True)
        stat = scan(str(d), dynamic=False)
        rows.append({"name": d.name, "set": kind, "mal": mal, "full": full.verdict,
                     "static": stat.verdict, "risk": full.risk_score})
    print(f"\n{'sample':24}{'set':10}{'truth':11}{'static-only':13}{'full pipeline':14}risk")
    for r in rows:
        print(f"{r['name']:24}{r['set']:10}{'malicious' if r['mal'] else 'benign':11}{r['static']:13}{r['full']:14}{r['risk']}")
    print("\nlayer / rule                         TP  FP  FN  precision  recall")
    for label, fn in [
        ("static-only  (SUSPICIOUS+)", lambda r: r["static"] != "CLEAN"),
        ("full         (SUSPICIOUS+)", lambda r: r["full"] != "CLEAN"),
        ("full         (MALICIOUS = proven)", lambda r: r["full"] == "MALICIOUS"),
    ]:
        tp, fp, fneg, p, rc = metrics(rows, fn)
        print(f"{label:36}{tp:3} {fp:3} {fneg:3}   {p:8.0%} {rc:7.0%}")
    print(f"\n{len(rows)} samples in {time.time() - t0:.1f}s")
    Path("benchmark_results.json").write_text(json.dumps(rows, indent=2))


if __name__ == "__main__":
    main()
