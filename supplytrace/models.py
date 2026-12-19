"""Shared data structures."""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any


@dataclass
class Finding:
    rule_id: str              # e.g. ST-TAINT-001
    title: str
    severity: str             # info | low | medium | high | critical
    stage: str                # static | dynamic | metadata
    file: str = ""
    line: int = 0
    evidence: str = ""
    attack: list[str] = field(default_factory=list)   # MITRE ATT&CK IDs
    confidence: float = 0.5  # 0..1, how sure this single signal is
    install_time: bool = False  # does it run at pip install / import time?
    context: list = field(default_factory=list)  # [[lineno, source line], ...] around the hit

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanResult:
    package: str
    version: str
    verdict: str = "CLEAN"        # CLEAN | SUSPICIOUS | MALICIOUS
    risk_score: int = 0           # 0..100
    reasoning: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    dynamic_trace: list[dict] = field(default_factory=list)
    sandbox: dict = field(default_factory=dict)
    files_scanned: int = 0
    duration_s: float = 0.0
    hashes: dict = field(default_factory=dict)     # {"archive": sha256, "files": {path: sha256}}
    iocs: dict = field(default_factory=dict)       # domains / ips / urls extracted from evidence
    chain: list = field(default_factory=list)      # ordered attack-chain steps
    yara: str = ""                                 # auto-generated detection rule

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["findings"] = [f.to_dict() for f in self.findings]
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "ScanResult":
        d = dict(d)
        d["findings"] = [Finding(**f) for f in d.get("findings", [])]
        known = set(cls.__dataclass_fields__)
        return cls(**{k: v for k, v in d.items() if k in known})
