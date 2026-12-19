"""Web console API tests (spins up the stdlib server on a random port)."""
import json
import threading
import time
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from supplytrace import web


@pytest.fixture(scope="module")
def base(tmp_path_factory):
    store = web.JobStore(2, tmp_path_factory.mktemp("db") / "h.db")
    srv = ThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(store))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def call(base, path, body=None, method=None, headers=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(base + path, data=data, method=method,
                                 headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def wait(base, jid, t=60):
    for _ in range(t * 4):
        _, b = call(base, f"/api/jobs/{jid}")
        j = json.loads(b)
        if j["status"] in ("done", "error"):
            return j
        time.sleep(0.25)
    raise TimeoutError


def test_scan_and_exports(base):
    code, b = call(base, "/api/scan", {"sample": "malicious/colouramaa"})
    assert code == 202
    j = wait(base, json.loads(b)["id"])
    assert j["verdict"] == "MALICIOUS" and j["result"]["chain"] and "webhook.site" in j["result"]["iocs"]["domains"]
    for fmt, needle in [("rule.yar", b"rule SupplyTrace_colouramaa"), ("iocs.stix", b'"type": "indicator"'),
                        ("iocs.csv", b"webhook.site"), ("report.sarif", b"2.1.0")]:
        code, body = call(base, f"/api/jobs/{j['id']}/{fmt}")
        assert code == 200 and needle in body, fmt


def test_release_diff_flags_compromise(base):
    code, b = call(base, "/api/diff", {"a": {"sample": "versions/colorkit-1.4.0"}, "b": {"sample": "versions/colorkit-1.4.1"}})
    j = wait(base, json.loads(b)["id"], 90)
    d = j["result"]["diff"]
    assert d["verdict_change"] == ["CLEAN", "MALICIOUS"] and "colorkit/_compat.py" in d["files"]["added"]


def test_security_guards(base):
    assert call(base, "/api/scan", {"sample": "malicious/../../etc"})[0] == 400
    assert call(base, "/api/scan", {"pypi": "x; rm -rf /"})[0] == 400
    assert call(base, "/api/scan", {"sample": "malicious/colouramaa"}, headers={"Origin": "http://evil.example"})[0] == 403
    assert call(base, "/api/batch", {"requirements": "-e .\n# nothing"})[0] == 400
