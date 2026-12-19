"""Threat-intel outputs: IOC extraction, STIX 2.1 bundles, CSV, YARA rules and
an ordered attack-chain reconstruction from sandbox evidence."""
from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
import uuid
from datetime import datetime, timezone

from . import __version__
from .models import ScanResult

URL_RE = re.compile(r"https?://[^\s'\"<>()\\]+", re.I)
HOME_RE = re.compile(r"/tmp/st-sbx-[^/]+/home")
SANDBOX_PKG_RE = re.compile(r"/tmp/st-sbx-[^/]+/pkg/")
CODE_TOKENS = ["os.environ", "b64decode", "b32decode", "zlib.decompress", "marshal.loads", "exec(", "eval(",
               "gethostbyname", "socket.create_connection", "sendall", "subprocess.Popen", "os.system",
               "/dev/tcp", "urlopen", "requests.post", ".aws/credentials", ".ssh/id_rsa", ".git-credentials",
               ".pypirc", ".npmrc", ".bashrc", "crontab", "getpass.getuser", "socket.gethostname", "bytes.fromhex"]


def _clean(s: str) -> str:
    return SANDBOX_PKG_RE.sub("", HOME_RE.sub("~", s or ""))


def _is_ip(h: str) -> bool:
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


def _c2_domain(h: str) -> str:
    """Collapse DNS-tunnel query names (hex/b32 chunks, sequence numbers) to the C2 zone."""
    labels = h.split(".")
    keep = []
    for lab in reversed(labels):
        if (len(lab) >= 16 and re.fullmatch(r"[0-9a-z]+", lab) and re.search(r"\d", lab)) or lab.isdigit():
            break
        keep.append(lab)
    return ".".join(reversed(keep)) if len(keep) >= 2 else h


def _local(h: str) -> bool:
    return h in ("localhost", "") or h.startswith("127.")


# ------------------------------------------------------------------ IOCs
def extract_iocs(r: ScanResult) -> dict:
    domains, ips, urls = set(), set(), set()

    def host(h):
        h = str(h).strip().strip("[]").lower().rstrip(".")
        if not h or _local(h):
            return
        (ips if _is_ip(h) else domains).add(h if _is_ip(h) else _c2_domain(h))

    for e in r.dynamic_trace:
        k, d = e.get("kind", ""), e.get("data") or ""
        if k == "net.dns":
            host(d)
        elif k == "net.connect":
            host(d.rsplit(":", 1)[0])
        elif k == "net.udp" and isinstance(e.get("dest"), list):
            host(e["dest"][0])
        elif k == "net.http":
            parts = d.split()
            if len(parts) > 1 and parts[1].startswith("http"):
                urls.add(parts[1])
        elif k == "net.payload":
            m = re.match(r"^[A-Z]+ (\S+) HTTP", d)
            h = re.search(r"\r?\nHost:\s*([^\s]+)", d, re.I) or re.search(r"Host:\s*(\S+)", d, re.I)
            if m and h:
                dest = e.get("dest") or []
                scheme = "https" if len(dest) > 1 and dest[1] == 443 else "http"
                urls.add(f"{scheme}://{h.group(1)}{m.group(1)}")
        elif k == "proc.spawn":
            urls.update(URL_RE.findall(d))
    for f in r.findings:
        if f.rule_id in ("ST-NET-001", "ST-PROC-001", "ST-OBF-004"):
            urls.update(u.rstrip(".,;") for u in URL_RE.findall(f.evidence))
    for u in list(urls):
        m = re.match(r"https?://([^/:?#]+)", u)
        if m:
            host(m.group(1))
    # strip query strings (they carry per-run canary values) and drop prefix duplicates
    urls = {u.split("?")[0].split("#")[0] for u in urls}
    urls = {u for u in urls if not _local(re.sub(r"^https?://([^/:?#]+).*", r"\1", u))}
    return {"domains": sorted(domains), "ips": sorted(ips), "urls": sorted(urls)[:50],
            "archive_sha256": r.hashes.get("archive", ""),
            "malicious_context": r.verdict != "CLEAN"}


# ------------------------------------------------------------------ chain
def build_chain(r: ScanResult) -> list[dict]:
    steps: list[dict] = []
    seen = set()

    def add(stage, label, detail="", canaries=None, origin=""):
        key = (stage, label)
        if key in seen:
            return
        seen.add(key)
        steps.append({"stage": stage, "label": label, "detail": _clean(detail)[:220],
                      "canaries": canaries or [], "origin": origin or ""})

    relevant = [e for e in r.dynamic_trace if e.get("origin") or e.get("honeytokens")
                or e.get("kind") in ("proc.spawn", "net.dns.reassembled")]
    if relevant:
        ph = next((e.get("phase") for e in relevant if e.get("phase") in ("install", "import")), "import")
        add("trigger", "pip install runs setup.py" if ph == "install" else "import executes package code",
            next((e.get("origin", "") for e in relevant if e.get("origin")), ""))
    for e in relevant:
        k, d, o, toks = e.get("kind", ""), e.get("data") or "", e.get("origin") or "", e.get("honeytokens") or []
        if k in ("file.read", "file.enum"):
            add("access", f"Reads {_clean(d)}", d, origin=o)
        elif k == "code.dynamic":
            add("execute", "Decodes and executes hidden stage-2 code", d, origin=o)
        elif k == "proc.spawn":
            cmd = re.findall(r"'([^']{3,})'", d)
            add("execute", "Spawns shell command (blocked)", cmd[-1] if cmd else d, origin=o)
        elif k == "file.write":
            add("persist", f"Writes {_clean(d)}", d, origin=o)
        elif k == "net.dns.reassembled":
            add("exfil", f"DNS-tunnels secrets across {e.get('queries', '?')} lookups", d, toks, o)
        elif k in ("net.payload", "net.http", "net.udp") and toks:
            dest = e.get("dest")
            tgt = dest[0] if isinstance(dest, list) and dest else (re.search(r"Host:\s*(\S+)", d) or [None, "remote host"])[1]
            add("exfil", f"Sends {len(toks)} stolen secret(s) to {tgt}", d, toks, o)
        elif k == "net.dns" and o:
            add("c2", f"Contacts {d}", d, origin=o)
    if not relevant:
        for f in r.findings:
            if f.stage == "static" and f.severity in ("high", "critical"):
                add("static", f.title, f.evidence, origin=f"{f.file}:{f.line}")
    return steps[:8]


# ------------------------------------------------------------------ YARA
def _yesc(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")[:120]


def gen_yara(r: ScanResult) -> str:
    if r.verdict == "CLEAN":
        return ""
    iocs = r.iocs or extract_iocs(r)
    ioc_strings = list(dict.fromkeys(iocs.get("domains", []) + iocs.get("ips", [])))[:10]
    code: list[str] = []
    blobs: list[str] = []
    for f in r.findings:
        if f.severity not in ("high", "critical"):
            continue
        text = " ".join(t for _, t in f.context) + " " + (f.evidence if f.stage == "static" else "")
        code += [t for t in CODE_TOKENS if t in text]
        blobs += [b[:40] for b in re.findall(r"[A-Za-z0-9+/]{60,}={0,2}", text)]
    code = list(dict.fromkeys(code))[:10]
    blobs = list(dict.fromkeys(blobs))[:2]
    if not (ioc_strings or code or blobs):
        return ""
    name = re.sub(r"\W", "_", f"SupplyTrace_{r.package}_{r.version}")
    lines = [f"rule {name}", "{", "    meta:",
             f'        description = "{_yesc(r.verdict.lower() + " PyPI package " + r.package + " " + r.version)}"',
             f'        author = "SupplyTrace {__version__} (auto-generated)"',
             f'        date = "{datetime.now(timezone.utc):%Y-%m-%d}"',
             f'        verdict = "{r.verdict}"']
    if r.hashes.get("archive"):
        lines.append(f'        sha256 = "{r.hashes["archive"]}"')
    techs = sorted({a for f in r.findings for a in f.attack})
    if techs:
        lines.append(f'        mitre_attack = "{", ".join(techs)}"')
    lines.append("    strings:")
    for i, s in enumerate(ioc_strings, 1):
        lines.append(f'        $ioc{i} = "{_yesc(s)}" ascii wide nocase')
    for i, s in enumerate(blobs, 1):
        lines.append(f'        $blob{i} = "{_yesc(s)}" ascii')
    for i, s in enumerate(code, 1):
        lines.append(f'        $code{i} = "{_yesc(s)}" ascii')
    cond = []
    if ioc_strings:
        cond.append("any of ($ioc*)")
    if blobs:
        cond.append("any of ($blob*)")
    if code:
        cond.append(f"{min(2, len(code))} of ($code*)" if not (ioc_strings or blobs) else
                    f"({min(2, len(code))} of ($code*) and filesize < 2MB)")
    lines += ["    condition:", "        " + " or ".join(cond), "}"]
    return "\n".join(lines) + "\n"


# ------------------------------------------------------------------ STIX / CSV
def to_stix(results: list[ScanResult]) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    ident = {"type": "identity", "spec_version": "2.1", "id": f"identity--{uuid.uuid4()}",
             "created": now, "modified": now, "name": "SupplyTrace", "identity_class": "system"}
    objs = [ident]
    for r in results:
        if r.verdict == "CLEAN":
            continue
        iocs = r.iocs or extract_iocs(r)
        mal = {"type": "malware", "spec_version": "2.1", "id": f"malware--{uuid.uuid4()}", "created": now,
               "modified": now, "created_by_ref": ident["id"], "name": f"{r.package} {r.version}",
               "is_family": False, "malware_types": ["spyware" if any(f.rule_id == "ST-DYN-001" for f in r.findings) else "dropper"],
               "description": " ".join(r.reasoning)[:1000],
               "labels": [r.verdict.lower(), "supply-chain", "pypi"]}
        objs.append(mal)
        pats = [(f"[domain-name:value = '{d}']", d) for d in iocs["domains"]] + \
               [(f"[ipv4-addr:value = '{i}']", i) for i in iocs["ips"] if ":" not in i] + \
               [(f"[url:value = '{u.replace(chr(39), '%27')}']", u) for u in iocs["urls"][:20]]
        if r.hashes.get("archive"):
            pats.append((f"[file:hashes.'SHA-256' = '{r.hashes['archive']}']", "package archive"))
        for pat, label in pats:
            ind = {"type": "indicator", "spec_version": "2.1", "id": f"indicator--{uuid.uuid4()}",
                   "created": now, "modified": now, "created_by_ref": ident["id"],
                   "name": f"{label} ({r.package})", "pattern": pat, "pattern_type": "stix",
                   "valid_from": now, "indicator_types": ["malicious-activity"],
                   "confidence": 95 if r.verdict == "MALICIOUS" else 60}
            rel = {"type": "relationship", "spec_version": "2.1", "id": f"relationship--{uuid.uuid4()}",
                   "created": now, "modified": now, "relationship_type": "indicates",
                   "source_ref": ind["id"], "target_ref": mal["id"]}
            objs += [ind, rel]
    return json.dumps({"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objs}, indent=2)


def to_csv(results: list[ScanResult]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["package", "version", "verdict", "type", "value"])
    for r in results:
        iocs = r.iocs or extract_iocs(r)
        for t in ("domains", "ips", "urls"):
            for v in iocs.get(t, []):
                w.writerow([r.package, r.version, r.verdict, t[:-1], v])
        if r.hashes.get("archive"):
            w.writerow([r.package, r.version, r.verdict, "sha256", r.hashes["archive"]])
    return buf.getvalue()
