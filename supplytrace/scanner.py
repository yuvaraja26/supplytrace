"""Orchestrates: acquire -> metadata checks -> static -> detonation -> verdict."""
from __future__ import annotations

import hashlib
import re
import time
from pathlib import Path

from . import intel, typosquat
from .fetch import resolve_target
from .models import Finding, ScanResult
from .sandbox import detonate
from .static_analyzer import analyze_tree
from .verdict import decide, dynamic_findings


def scan(target: str, dynamic: bool = True, progress=None, on_tree=None) -> ScanResult:
    t0 = time.time()
    step = progress or (lambda stage: None)
    step("fetching")
    root, name, version, tmp = resolve_target(target)
    try:
        res = ScanResult(package=name, version=version or "?")
        ts = typosquat.check(name) if name else None
        if ts:
            res.findings.append(Finding(
                "ST-META-001", f"Possible typosquat of '{ts['target']}'", "medium", "metadata",
                evidence=f"'{name}' vs '{ts['target']}' ({ts['technique']})",
                attack=["T1195.001", "T1036"], confidence=0.5))
        step("static")
        static, n = analyze_tree(root)
        res.findings.extend(static)
        res.files_scanned = n
        if dynamic:
            step("sandbox")
            events, meta = detonate(root)
            res.sandbox = {k: v for k, v in meta.items()}
            res.dynamic_trace = [e for e in events if e.get("kind") not in ("phase.start",)]
            res.findings.extend(dynamic_findings(events, meta))
            errs = [e.get("data", "") for e in events if e.get("kind") == "phase.error"
                    and ("ImportError" in e.get("data", "") or "ModuleNotFound" in e.get("data", ""))]
            if errs:
                res.reasoning.append("Sandbox note: package code hit a missing dependency during detonation "
                                     f"({errs[0][:120]}); runtime evidence may be incomplete.")
            if not meta["netns"]:
                res.reasoning.append("Note: kernel network namespace unavailable; audit-hook isolation only.")
        step("verdict")
        decide(res)
        _enrich(res, root, target, tmp)
        if on_tree:
            on_tree(root)
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        res.findings.sort(key=lambda f: (order[f.severity], f.stage != "dynamic"))
        res.duration_s = round(time.time() - t0, 2)
        return res
    finally:
        if tmp:
            tmp.cleanup()


def _sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _enrich(res: ScanResult, root: Path, target: str, tmp) -> None:
    """Source context, file hashes, IOCs, attack chain, YARA - needs the extracted tree."""
    # normalise "path:line" locations coming from the sandbox
    for f in res.findings:
        m = re.fullmatch(r"(.+?):(\d+)", f.file or "")
        if m and not f.line:
            f.file, f.line = m.group(1), int(m.group(2))
        src = root / f.file if f.file and "::" not in f.file else None
        if src and f.line and src.is_file():
            try:
                lines = src.read_text(errors="replace").splitlines()
                lo, hi = max(1, f.line - 4), min(len(lines), f.line + 4)
                f.context = [[n, lines[n - 1][:240]] for n in range(lo, hi + 1)]
            except OSError:
                pass
        elif "::stage2@L" in (f.file or ""):
            base, _, ln = f.file.partition("::stage2@L")
            stage2 = next((x for x in res.findings if x.rule_id == "ST-OBF-004" and x.file == base
                           and str(x.line) == ln), None)
            if stage2:
                lines = stage2.evidence.splitlines()
                lo, hi = max(1, f.line - 4), min(len(lines), f.line + 4)
                f.context = [[n, lines[n - 1][:240]] for n in range(lo, hi + 1)]
    uniq, seen = [], set()
    for f in res.findings:
        k = (f.rule_id, f.file, f.line)
        if k not in seen:
            seen.add(k)
            uniq.append(f)
    res.findings = uniq
    files = {}
    for p in sorted(root.rglob("*")):
        if p.is_file() and len(files) < 3000 and ".git" not in p.parts:
            files[str(p.relative_to(root))] = _sha256(p)
    res.hashes = {"files": files}
    archive = None
    if target.startswith("pypi:") and tmp:
        archive = next((p for p in Path(tmp.name).iterdir() if p.is_file()), None)
    elif Path(target).is_file():
        archive = Path(target)
    if archive:
        res.hashes["archive"] = _sha256(archive)
        res.hashes["archive_name"] = archive.name
    res.iocs = intel.extract_iocs(res)
    res.chain = intel.build_chain(res)
    res.yara = intel.gen_yara(res)
