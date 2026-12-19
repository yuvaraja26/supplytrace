"""JSON, SARIF 2.1.0 (GitHub code scanning) and a self-contained HTML report."""
from __future__ import annotations

import html
import json

from . import __version__
from .models import ScanResult

ATTACK_NAMES = {
    "T1195.001": "Supply Chain Compromise: Software Dependencies", "T1552.001": "Credentials In Files",
    "T1552": "Unsecured Credentials", "T1041": "Exfiltration Over C2 Channel",
    "T1567": "Exfiltration Over Web Service", "T1071.001": "Web Protocols", "T1027": "Obfuscated Files",
    "T1140": "Deobfuscate/Decode", "T1059.006": "Python", "T1059.004": "Unix Shell", "T1059": "Command Interpreter",
    "T1105": "Ingress Tool Transfer", "T1546.004": "Unix Shell Configuration Modification",
    "T1053.003": "Cron", "T1082": "System Information Discovery", "T1555": "Credentials from Password Stores",
    "T1036": "Masquerading", "T1571": "Non-Standard Port",
}
SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def to_json(results: list[ScanResult]) -> str:
    return json.dumps({"tool": "SupplyTrace", "version": __version__,
                       "results": [r.to_dict() for r in results]}, indent=2, default=str)


def to_sarif(results: list[ScanResult]) -> str:
    rules, out = {}, []
    for r in results:
        for f in r.findings:
            rules.setdefault(f.rule_id, {"id": f.rule_id, "shortDescription": {"text": f.title},
                                         "properties": {"tags": ["security", "supply-chain"] + f.attack}})
            out.append({
                "ruleId": f.rule_id, "level": SARIF_LEVEL[f.severity],
                "message": {"text": f"[{r.package} {r.version} -> {r.verdict}] {f.title}: {f.evidence[:500]}"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": f"{r.package}/{f.file or 'package'}"},
                                                    "region": {"startLine": max(f.line, 1)}}}],
                "properties": {"confidence": f.confidence, "stage": f.stage, "verdict": r.verdict},
            })
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "SupplyTrace", "version": __version__,
                                      "informationUri": "https://github.com/yuvaraja26/supplytrace", "rules": list(rules.values())}},
                  "results": out}]}, indent=2)


def to_html(results: list[ScanResult]) -> str:
    e = html.escape
    color = {"MALICIOUS": "#ff4d5e", "SUSPICIOUS": "#ffb020", "CLEAN": "#2fd18b"}
    sevc = {"critical": "#ff4d5e", "high": "#ff7a45", "medium": "#ffb020", "low": "#6aa3ff", "info": "#8b93a7"}
    cards = []
    for r in results:
        rows = "".join(
            f"<tr><td><span class='sev' style='background:{sevc[f.severity]}'>{f.severity}</span></td>"
            f"<td><b>{e(f.title)}</b><div class='rid'>{f.rule_id} · {f.stage}"
            f"{' · install/import-time' if f.install_time else ''} · conf {f.confidence:.2f}</div>"
            f"<pre>{e(f.evidence[:600])}</pre></td>"
            f"<td class='loc'>{e(f.file)}{':' + str(f.line) if f.line else ''}</td>"
            f"<td>{'<br>'.join(f'<span class=tag title=\"{e(ATTACK_NAMES.get(a, a))}\">{a}</span>' for a in f.attack)}</td></tr>"
            for f in r.findings)
        trace = "".join(
            f"<div class='ev'><span class='k'>{e(t.get('kind',''))}</span> <span class='o'>{e(str(t.get('origin') or t.get('phase','')))}</span>"
            f"{' <span class=hit>CANARY ' + e(','.join(t['honeytokens'])) + '</span>' if t.get('honeytokens') else ''}"
            f"<code>{e((t.get('data') or '')[:220])}</code></div>"
            for t in r.dynamic_trace if t.get("kind") not in ("phase.end",))
        cards.append(f"""
<section class="card">
  <div class="head">
    <div><h2>{e(r.package)} <small>{e(r.version)}</small></h2>
      <div class="meta">{r.files_scanned} files · {r.duration_s}s</div></div>
    <div class="verdict" style="border-color:{color[r.verdict]};color:{color[r.verdict]}">{r.verdict}<span>risk {r.risk_score}/100</span></div>
  </div>
  <ul class="why">{''.join(f'<li>{e(x)}</li>' for x in r.reasoning)}</ul>
  {'<table><tr><th>Severity</th><th>Finding &amp; evidence</th><th>Location</th><th>ATT&amp;CK</th></tr>' + rows + '</table>' if rows else '<p class="none">No findings.</p>'}
  {'<details><summary>Sandbox trace (' + str(len(r.dynamic_trace)) + ' events)</summary><div class="trace">' + trace + '</div></details>' if trace else ''}
</section>""")
    summary = {v: sum(1 for r in results if r.verdict == v) for v in ("MALICIOUS", "SUSPICIOUS", "CLEAN")}
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SupplyTrace report</title><style>
:root{{--bg:#0b0e14;--panel:#121722;--line:#1f2633;--text:#e6e9ef;--mute:#8b93a7}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 ui-sans-serif,system-ui,Segoe UI,Roboto,sans-serif}}
header{{padding:28px 32px;border-bottom:1px solid var(--line);display:flex;justify-content:space-between;align-items:end;flex-wrap:wrap;gap:16px}}
h1{{margin:0;font-size:22px;letter-spacing:.3px}} h1 b{{color:#2fd18b}} .sub{{color:var(--mute)}}
.pills span{{display:inline-block;margin-left:8px;padding:4px 12px;border-radius:99px;background:var(--panel);border:1px solid var(--line)}}
main{{padding:24px 32px;max-width:1200px;margin:auto}}
.card{{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:20px;margin-bottom:20px}}
.head{{display:flex;justify-content:space-between;align-items:center;gap:12px}} h2{{margin:0;font-size:18px}} h2 small{{color:var(--mute);font-weight:400}}
.meta{{color:var(--mute);font-size:12px}}
.verdict{{border:2px solid;border-radius:10px;padding:6px 14px;font-weight:800;letter-spacing:1px;text-align:center}}
.verdict span{{display:block;font-size:11px;font-weight:500;letter-spacing:0;color:var(--mute)}}
.why{{color:#c6cbd6;margin:12px 0}} table{{width:100%;border-collapse:collapse;margin-top:8px}}
th{{text-align:left;color:var(--mute);font-weight:500;font-size:12px;border-bottom:1px solid var(--line);padding:6px}}
td{{vertical-align:top;border-bottom:1px solid var(--line);padding:10px 6px}}
.sev{{color:#0b0e14;font-weight:700;font-size:11px;padding:2px 8px;border-radius:6px;text-transform:uppercase}}
.rid{{color:var(--mute);font-size:12px}} pre{{white-space:pre-wrap;word-break:break-all;background:#0b0e14;border:1px solid var(--line);border-radius:8px;padding:8px;margin:6px 0 0;font-size:12px;color:#b9c2d4;max-height:160px;overflow:auto}}
.loc{{font-family:ui-monospace,monospace;font-size:12px;color:#9fb3ff}} .tag{{font-family:ui-monospace,monospace;font-size:11px;background:#1b2231;padding:1px 6px;border-radius:5px;cursor:help}}
details{{margin-top:12px}} summary{{cursor:pointer;color:#9fb3ff}} .trace{{max-height:320px;overflow:auto;margin-top:8px;font-family:ui-monospace,monospace;font-size:12px}}
.ev{{padding:4px 0;border-bottom:1px dashed var(--line)}} .k{{color:#ffb020}} .o{{color:var(--mute)}} .hit{{background:#ff4d5e;color:#000;padding:0 6px;border-radius:4px;font-weight:700}}
.ev code{{display:block;color:#b9c2d4;word-break:break-all}} .none{{color:var(--mute)}}
</style></head><body>
<header><div><h1>Supply<b>Trace</b> report</h1><div class="sub">Evidence-gated malicious package detection · v{__version__}</div></div>
<div class="pills"><span style="color:#ff4d5e">{summary['MALICIOUS']} malicious</span><span style="color:#ffb020">{summary['SUSPICIOUS']} suspicious</span><span style="color:#2fd18b">{summary['CLEAN']} clean</span></div></header>
<main>{''.join(cards)}</main></body></html>"""
