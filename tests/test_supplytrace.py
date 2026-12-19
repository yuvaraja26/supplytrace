"""pytest suite:  python tests/build_corpus.py && pytest -q"""
from pathlib import Path

import pytest

from supplytrace import typosquat
from supplytrace.sandbox import canary_hits
from supplytrace.scanner import scan
from supplytrace.static_analyzer import analyze_file

C = Path(__file__).parent / "corpus"
MAL = ["reqeusts", "colouramaa", "pyyaml-helpers", "dotenv-loader", "setuptools-build-ext", "termcolour"]
BEN = sorted(p.name for p in (C / "benign").iterdir()) if (C / "benign").exists() else []


@pytest.mark.parametrize("name", MAL)
def test_detonated_malware_is_proven(name):
    r = scan(str(C / "malicious" / name))
    assert r.verdict == "MALICIOUS", r.reasoning


def test_time_bomb_is_suspicious_not_malicious():
    r = scan(str(C / "malicious" / "aws-cdk-utils"))
    assert r.verdict == "SUSPICIOUS"


@pytest.mark.parametrize("name", BEN)
def test_benign_never_flagged(name):
    assert scan(str(C / "benign" / name)).verdict == "CLEAN"


def test_static_evasion_caught_dynamically():
    assert scan(str(C / "heldout" / "numpyy"), dynamic=False).verdict == "CLEAN"   # static blind spot
    assert scan(str(C / "heldout" / "numpyy")).verdict == "MALICIOUS"              # sandbox proof


def test_canary_matching_survives_encodings():
    import base64
    tok = {"T": "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"}
    v = tok["T"]
    for blob in (v, v[::-1], base64.b64encode(v.encode()).decode(), v.encode().hex(),
                 base64.b32encode(v.encode()).decode(), "x=" + v.replace("_", "%5F")):
        assert canary_hits(blob, tok) == ["T"], blob


def test_typosquat():
    assert typosquat.check("reqeusts")["target"] == "requests"
    assert typosquat.check("requests") is None
    assert typosquat.check("python_dateutil") is None


def test_env_to_subprocess_env_kw_is_not_flagged(tmp_path):
    f = tmp_path / "m.py"
    f.write_text("import os, subprocess\nsubprocess.run(['ls'], env=os.environ.copy())\n")
    assert not [x for x in analyze_file(f, "m.py") if x.severity in ("high", "critical")]
