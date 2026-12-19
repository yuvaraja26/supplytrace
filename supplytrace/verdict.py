"""Evidence correlation and the three-tier verdict.

MALICIOUS  - only with *runtime proof*: a honeytoken left the sandbox, a
             download-and-execute / reverse-shell command was spawned, or a
             shell profile / autostart entry was written by package code.
SUSPICIOUS - strong static evidence (complete taint chain, obfuscated loader,
             dropper strings) that the sandbox could not confirm - e.g. a
             time-bomb. Needs human review; never auto-blocked as "malicious".
CLEAN      - everything else (low/medium/info signals are reported as context).
"""
from __future__ import annotations

import re

from .models import Finding, ScanResult
from .static_analyzer import SHELL_IOC_RE

SEV_W = {"info": 0.05, "low": 0.15, "medium": 0.35, "high": 0.7, "critical": 0.9}


def dynamic_findings(events: list[dict], meta: dict) -> list[Finding]:
    out: list[Finding] = []
    host, user = meta.get("host_canary", "\0"), meta.get("user_canary", "\0")
    seen = set()

    def add(f: Finding):
        k = (f.rule_id, f.evidence[:80])
        if k not in seen:
            seen.add(k)
            out.append(f)

    for e in events:
        kind, data, org = e.get("kind", ""), e.get("data") or "", e.get("origin") or ""
        phase = e.get("phase", "")
        where = org or f"{phase} phase"
        toks = e.get("honeytokens") or []
        if toks and (kind.startswith("net.") or kind == "proc.spawn"):
            dest = e.get("dest") or (data.split()[1] if kind == "net.http" and " " in data else data[:80])
            add(Finding("ST-DYN-001", "PROVEN credential exfiltration (honeytokens observed leaving)",
                        "critical", "dynamic", where.split(":")[0], int(where.split(":")[1]) if ":" in where else 0,
                        f"[{kind}] canaries {toks} -> {dest} :: {data[:300]}",
                        ["T1552.001", "T1041", "T1195.001"], 0.99, True))
        elif kind == "proc.spawn":
            ioc = bool(SHELL_IOC_RE.search(data))
            add(Finding("ST-DYN-002" if ioc else "ST-DYN-008",
                        "PROVEN download-and-execute / shell payload at install-import" if ioc
                        else "Package spawned a process at install/import (blocked)",
                        "critical" if ioc else "medium", "dynamic", where, 0, data[:400],
                        ["T1059.004", "T1105"] if ioc else ["T1059"], 0.97 if ioc else 0.4, True))
        elif kind == "file.write" and re.search(r"(bashrc|zshrc|profile|cron|LaunchAgents|Startup|systemd)", data, re.I):
            add(Finding("ST-DYN-003", "PROVEN persistence: package code modified shell profile/autostart",
                        "critical", "dynamic", where, 0, data, ["T1546.004", "T1053.003"], 0.97, True))
        elif kind in ("file.read", "file.enum") and org:
            add(Finding("ST-DYN-004", "Package code accessed planted credential files",
                        "high", "dynamic", where, 0, data.split("/home/")[-1] if "/home/" in data else data,
                        ["T1552.001"], 0.6, True))
        elif kind in ("net.payload", "net.http", "net.udp") and (host in data or user in data):
            add(Finding("ST-DYN-006", "Host-fingerprint beacon (honey hostname/username transmitted)",
                        "high", "dynamic", where, 0, data[:300], ["T1082", "T1041"], 0.8, True))
        elif kind == "net.dns.reassembled":
            pass  # reassembled events always carry honeytokens -> handled above
        elif kind == "code.dynamic":
            sev = "high" if re.search(r"(urlopen|requests\.|socket|subprocess|os\.system|environ|\.ssh|\.aws)", data) else "low"
            add(Finding("ST-DYN-007", "Runtime-decoded code executed by package", sev, "dynamic", where, 0,
                        data[:400], ["T1027", "T1140"], 0.75 if sev == "high" else 0.2, True))
        elif kind == "net.listen":
            add(Finding("ST-DYN-009", "Opened a listening socket at install/import (bind shell?)", "high",
                        "dynamic", where, 0, data, ["T1571"], 0.6, True))
        elif kind in ("net.connect", "net.dns", "net.tls") and phase in ("install", "import"):
            add(Finding("ST-DYN-005", "Outbound network attempt during install/import", "low", "dynamic",
                        where, 0, f"[{kind}] {data[:120]}", ["T1105"], 0.25, True))
    return out


def decide(result: ScanResult) -> None:
    f = result.findings
    proven = [x for x in f if x.rule_id in ("ST-DYN-001", "ST-DYN-002", "ST-DYN-003")]
    strong_static = [x for x in f if x.stage == "static" and x.severity in ("high", "critical") and x.confidence >= 0.6]
    strong_dyn = [x for x in f if x.stage == "dynamic" and x.severity in ("high", "critical")]
    typo = [x for x in f if x.rule_id == "ST-META-001"]

    p_clean = 1.0
    for x in f:
        p_clean *= 1 - SEV_W[x.severity] * x.confidence
    score = round((1 - p_clean) * 100)

    if proven:
        result.verdict = "MALICIOUS"
        score = max(score, 95)
        result.reasoning.append(f"Runtime proof from the sandbox: {', '.join(sorted({x.title for x in proven}))}.")
    elif strong_static or strong_dyn or (typo and any(x.severity == "medium" for x in f if x is not typo[0])):
        result.verdict = "SUSPICIOUS"
        score = min(max(score, 55), 89)
        result.reasoning.append("Strong indicators found but NOT confirmed at runtime "
                                "(possible time-bomb, environment check or unexercised code path). Review required.")
    else:
        result.verdict = "CLEAN"
        score = min(score, 30)
        result.reasoning.append("No high-severity static chain and no malicious runtime behaviour observed.")
    if typo:
        result.reasoning.append(f"Name resembles a popular package: {typo[0].evidence}.")
    result.risk_score = score
