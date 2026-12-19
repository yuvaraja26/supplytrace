"""SupplyTrace web console - zero-dependency (stdlib only) local web app.

    supplytrace serve                 # http://127.0.0.1:8787
    supplytrace serve --port 9000 --workers 2 --db ./history.db

Binds to localhost by default: the console can make the machine download and
detonate packages, so it must not be exposed to a network without auth.
"""
from __future__ import annotations

import json
import re
import shutil
import tempfile
import threading
import time
import traceback
import uuid
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import __version__, intel, report
from .diff import scan_diff
from .models import ScanResult
from .sandbox import _netns_available
from .scanner import scan
from .store import History

UI = Path(__file__).with_name("webui") / "index.html"
CORPUS = Path(__file__).resolve().parent.parent / "tests" / "corpus"
SETS = ("malicious", "benign", "heldout", "versions")
MAX_UPLOAD = 80 << 20
ALLOWED = (".zip", ".whl", ".tar.gz", ".tgz")
SPEC_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*(==[A-Za-z0-9._+!-]+)?")
HELDOUT_MAL = {"numpyy", "openai-tools-pro"}


def truth_of(label: str) -> bool | None:
    m = re.search(r"\((malicious|benign|heldout)\)$", label)
    if not m:
        return None
    return m.group(1) == "malicious" or (m.group(1) == "heldout" and label.split(" ")[0] in HELDOUT_MAL)


class JobStore:
    def __init__(self, workers: int, db: Path | None):
        self.jobs: dict[str, dict] = {}
        self.lock = threading.Lock()
        self.pool = ThreadPoolExecutor(max_workers=workers)
        self.upload_dir = Path(tempfile.mkdtemp(prefix="st-uploads-"))
        self.history = History(db)
        for j in self.history.load():
            rd = j.pop("result_dict")
            j["result"] = (ScanResult.from_dict(rd) if j["kind"] == "scan" else rd) if rd else None
            self.jobs[j["id"]] = j

    def submit(self, kind: str, label: str, dynamic: bool, fn, batch: str | None = None,
               cleanup: Path | None = None) -> str:
        jid = uuid.uuid4().hex[:10]
        job = {"id": jid, "kind": kind, "label": label, "batch": batch, "dynamic": dynamic,
               "status": "queued", "stage": "queued", "created": time.time(), "result": None, "error": None}
        with self.lock:
            self.jobs[jid] = job
        self.pool.submit(self._run, job, fn, cleanup)
        return jid

    def _run(self, job: dict, fn, cleanup: Path | None):
        job["status"] = "running"
        try:
            job["result"] = fn(lambda s: job.__setitem__("stage", s))
            job["status"], job["stage"] = "done", "done"
        except Exception as e:
            job["status"], job["stage"], job["error"] = "error", "error", f"{type(e).__name__}: {e}"
            traceback.print_exc()
        finally:
            if cleanup:
                shutil.rmtree(cleanup, ignore_errors=True)
            if job["id"] in self.jobs:   # not deleted meanwhile
                self.history.save(job, self.result_dict(job))

    @staticmethod
    def result_dict(job: dict):
        r = job["result"]
        return r.to_dict() if isinstance(r, ScanResult) else r

    def summary(self, job: dict) -> dict:
        s = {k: job.get(k) for k in ("id", "kind", "label", "batch", "status", "stage", "created", "error", "dynamic")}
        r = job["result"]
        if isinstance(r, ScanResult):
            s |= {"package": r.package, "version": r.version, "verdict": r.verdict, "risk": r.risk_score,
                  "duration": r.duration_s, "truth": truth_of(job["label"])}
        elif isinstance(r, dict) and "diff" in r:
            a, b = r["a"], r["b"]
            s |= {"package": b["package"], "version": f"{a['version']} → {b['version']}",
                  "verdict": b["verdict"], "risk": b["risk_score"],
                  "duration": round(a["duration_s"] + b["duration_s"], 2)}
        return s

    def scan_results(self) -> list[ScanResult]:
        return [j["result"] for j in self.jobs.values() if isinstance(j["result"], ScanResult)]


def stats(store: JobStore) -> dict:
    rs = store.scan_results()
    verdicts = Counter(r.verdict for r in rs)
    tech = Counter(t for r in rs if r.verdict != "CLEAN" for t in {a for f in r.findings for a in f.attack})
    rules = Counter(f.rule_id for r in rs for f in r.findings if f.severity in ("high", "critical"))
    canaries = Counter(c for r in rs for e in r.dynamic_trace for c in (e.get("honeytokens") or []))
    iocs = []
    for j in sorted(store.jobs.values(), key=lambda j: j["created"], reverse=True):
        r = j["result"]
        if isinstance(r, ScanResult) and r.verdict != "CLEAN":
            for t in ("domains", "ips"):
                for v in r.iocs.get(t, []):
                    iocs.append({"value": v, "type": t[:-1], "package": r.package, "verdict": r.verdict, "job": j["id"]})
    seen, uniq = set(), []
    for i in iocs:
        if i["value"] not in seen:
            seen.add(i["value"])
            uniq.append(i)
    return {"total": len(rs), "verdicts": dict(verdicts), "techniques": tech.most_common(10),
            "rules": rules.most_common(8), "canaries": canaries.most_common(), "iocs": uniq[:20],
            "avg_duration": round(sum(r.duration_s for r in rs) / len(rs), 2) if rs else 0,
            "secrets_stolen": sum(canaries.values())}


def make_handler(store: JobStore):
    class H(BaseHTTPRequestHandler):
        server_version = f"SupplyTrace/{__version__}"

        def log_message(self, fmt, *args):
            pass

        def _send(self, code: int, body, ctype="application/json", extra=None):
            data = body if isinstance(body, bytes) else (
                body.encode() if isinstance(body, str) else json.dumps(body, default=str).encode())
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Cache-Control", "no-store")
            if ctype.startswith("text/html"):
                self.send_header("Content-Security-Policy",
                                 "default-src 'self'; style-src 'self' 'unsafe-inline'; "
                                 "script-src 'self' 'unsafe-inline'; img-src 'self' data:")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _json_body(self) -> dict:
            n = int(self.headers.get("Content-Length") or 0)
            return json.loads(self.rfile.read(min(n, 1 << 18)) or b"{}")

        def _same_origin(self) -> bool:
            origin = self.headers.get("Origin")
            return origin is None or urlparse(origin).netloc == self.headers.get("Host")

        def _target(self, spec: dict) -> tuple[str, str]:
            """Resolve {"sample": "set/name"} or {"pypi": "name==ver"} to a scan target."""
            if spec.get("sample"):
                kind, _, name = str(spec["sample"]).partition("/")
                p = (CORPUS / kind / name).resolve()
                if kind not in SETS or not p.is_relative_to(CORPUS.resolve()) or not p.is_dir():
                    raise ValueError("unknown sample")
                return str(p), f"{name} ({kind})"
            if spec.get("pypi"):
                s = str(spec["pypi"]).strip()
                if not SPEC_RE.fullmatch(s):
                    raise ValueError("invalid package spec (use name or name==version)")
                return f"pypi:{s}", f"pypi:{s}"
            raise ValueError("need sample or pypi")

        # ---------------------------------------------------------------- GET
        def do_GET(self):
            u = urlparse(self.path)
            path, qs = u.path, parse_qs(u.query)
            if path in ("/", "/index.html"):
                return self._send(200, UI.read_bytes(), "text/html; charset=utf-8")
            if path == "/api/health":
                return self._send(200, {"version": __version__, "netns": NETNS, "corpus": CORPUS.exists(),
                                        "db": str(store.history.path)})
            if path == "/api/stats":
                return self._send(200, stats(store))
            if path == "/api/samples":
                out = []
                for kind in SETS:
                    d = CORPUS / kind
                    if d.exists():
                        out += [{"name": p.name, "set": kind} for p in sorted(d.iterdir()) if p.is_dir()]
                return self._send(200, out)
            if path == "/api/jobs":
                q = (qs.get("q", [""])[0]).lower()
                v = qs.get("verdict", [""])[0]
                jobs = sorted(store.jobs.values(), key=lambda j: j["created"], reverse=True)
                out = [store.summary(j) for j in jobs]
                if q:
                    out = [s for s in out if q in (s.get("package") or s["label"]).lower() or q in s["label"].lower()]
                if v:
                    out = [s for s in out if s.get("verdict") == v]
                return self._send(200, out)
            m = re.fullmatch(r"/api/jobs/([0-9a-f]{10})(?:/(report\.json|report\.sarif|report\.html|iocs\.stix|iocs\.csv|rule\.yar))?", path)
            if m:
                job = store.jobs.get(m.group(1))
                if not job:
                    return self._send(404, {"error": "no such job"})
                fmt = m.group(2)
                if not fmt:
                    return self._send(200, store.summary(job) | {"result": store.result_dict(job)})
                r = job["result"]
                if r is None:
                    return self._send(409, {"error": "job not finished"})
                if isinstance(r, dict):   # diff job -> export side B
                    r = ScanResult.from_dict(r["b"])
                gen = {"report.json": (report.to_json, "application/json"),
                       "report.sarif": (report.to_sarif, "application/json"),
                       "report.html": (report.to_html, "text/html; charset=utf-8"),
                       "iocs.stix": (intel.to_stix, "application/json"),
                       "iocs.csv": (intel.to_csv, "text/csv"),
                       "rule.yar": (lambda rs: rs[0].yara or "// clean verdict: no rule generated\n", "text/plain")}[fmt]
                ext = {"iocs.stix": "stix.json", "rule.yar": "yar"}.get(fmt, fmt.split(".")[-1])
                name = re.sub(r"[^A-Za-z0-9._-]", "_", f"supplytrace-{r.package}-{r.version}.{ext}")
                return self._send(200, gen[0]([r]), gen[1], {"Content-Disposition": f'attachment; filename="{name}"'})
            return self._send(404, {"error": "not found"})

        # ---------------------------------------------------------------- DELETE
        def do_DELETE(self):
            if not self._same_origin():
                return self._send(403, {"error": "cross-origin request refused"})
            path = urlparse(self.path).path
            if path == "/api/jobs":
                with store.lock:
                    for jid in [j for j, v in store.jobs.items() if v["status"] in ("done", "error")]:
                        store.jobs.pop(jid)
                store.history.delete()
                return self._send(200, {"ok": True})
            m = re.fullmatch(r"/api/jobs/([0-9a-f]{10})", path)
            if m and m.group(1) in store.jobs:
                with store.lock:
                    store.jobs.pop(m.group(1))
                store.history.delete(m.group(1))
                return self._send(200, {"ok": True})
            return self._send(404, {"error": "not found"})

        # ---------------------------------------------------------------- POST
        def do_POST(self):
            if not self._same_origin():
                return self._send(403, {"error": "cross-origin request refused"})
            path = urlparse(self.path).path
            try:
                if path == "/api/scan":
                    b = self._json_body()
                    tgt, label = self._target(b)
                    dyn = bool(b.get("dynamic", True))
                    return self._send(202, {"id": store.submit("scan", label, dyn,
                                                                lambda p: scan(tgt, dyn, progress=p))})
                if path == "/api/diff":
                    b = self._json_body()
                    (ta, la), (tb, lb) = self._target(b.get("a") or {}), self._target(b.get("b") or {})
                    dyn = bool(b.get("dynamic", True))
                    return self._send(202, {"id": store.submit("diff", f"{la}  →  {lb}", dyn,
                                                                lambda p: scan_diff(ta, tb, dyn, p))})
                if path in ("/api/benchmark", "/api/batch"):
                    b = self._json_body() if path == "/api/batch" else {}
                    dyn = bool(b.get("dynamic", True))
                    batch = uuid.uuid4().hex[:8]
                    targets = []
                    if path == "/api/benchmark":
                        for kind in ("malicious", "benign", "heldout"):
                            for p in sorted((CORPUS / kind).iterdir()) if (CORPUS / kind).exists() else []:
                                targets.append((str(p), f"{p.name} ({kind})"))
                    else:
                        for line in str(b.get("requirements", "")).splitlines()[:100]:
                            line = line.split("#")[0].strip()
                            m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:==\s*([^\s;,]+))?", line)
                            if m and not line.startswith("-"):
                                spec = m.group(1) + (f"=={m.group(2)}" if m.group(2) else "")
                                if SPEC_RE.fullmatch(spec):
                                    targets.append((f"pypi:{spec}", f"pypi:{spec}"))
                        if not targets:
                            raise ValueError("no valid requirement lines found")
                    ids = [store.submit("scan", lab, dyn, (lambda t: lambda p: scan(t, dyn, progress=p))(t), batch)
                           for t, lab in targets]
                    return self._send(202, {"batch": batch, "ids": ids,
                                            "kind": "benchmark" if path == "/api/benchmark" else "requirements"})
                if path == "/api/upload":
                    name = Path(self.headers.get("X-Filename", "upload.zip")).name
                    name = re.sub(r"[^A-Za-z0-9._ -]", "_", name)[:120]
                    if not name.lower().endswith(ALLOWED):
                        raise ValueError(f"allowed: {', '.join(ALLOWED)}")
                    n = int(self.headers.get("Content-Length") or 0)
                    if n <= 0 or n > MAX_UPLOAD:
                        return self._send(413, {"error": "file too large (max 80 MB)"})
                    d = Path(tempfile.mkdtemp(dir=store.upload_dir))
                    f = d / name
                    with open(f, "wb") as fh:
                        remaining = n
                        while remaining:
                            chunk = self.rfile.read(min(remaining, 1 << 20))
                            if not chunk:
                                break
                            fh.write(chunk)
                            remaining -= len(chunk)
                    dyn = self.headers.get("X-Dynamic", "1") == "1"
                    return self._send(202, {"id": store.submit("scan", name, dyn,
                                                                lambda p: scan(str(f), dyn, progress=p), cleanup=d)})
            except (ValueError, json.JSONDecodeError) as e:
                return self._send(400, {"error": str(e)})
            return self._send(404, {"error": "not found"})

    return H


NETNS = False


def serve(host: str = "127.0.0.1", port: int = 8787, workers: int = 2, db: str | None = None):
    global NETNS
    NETNS = _netns_available()
    store = JobStore(workers, Path(db) if db else None)
    httpd = ThreadingHTTPServer((host, port), make_handler(store))
    print(f"SupplyTrace console  ->  http://{host}:{port}")
    print(f"  sandbox netns: {'yes' if NETNS else 'NO (audit-hook isolation only)'}   history: {store.history.path}")
    if host not in ("127.0.0.1", "localhost", "::1"):
        print("WARNING: console is reachable from the network and has no authentication.")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    finally:
        shutil.rmtree(store.upload_dir, ignore_errors=True)
