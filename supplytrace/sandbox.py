"""Honeytoken detonation sandbox.

Plants unique canary credentials (env vars + fake ~/.aws, ~/.ssh, ~/.pypirc...)
then runs the package's install hook and import-time code inside an isolated
network namespace with an audit-hook harness. If any canary value shows up in
captured network traffic, DNS queries or child-process arguments - in raw,
URL-encoded, base64, base32, hex or reversed form - that is *proof* of
credential theft, not a guess.
"""
from __future__ import annotations

import json
import os
import resource
import secrets
import shutil
import string
import subprocess
import sys
import tempfile
from pathlib import Path

from .static_analyzer import PERSIST_RE, SENSITIVE_PATH_RE

WRAPPER = Path(__file__).with_name("_wrapper.py")


def _rand(n, alphabet=string.ascii_letters + string.digits):
    return "".join(secrets.choice(alphabet) for _ in range(n))


def make_honeytokens() -> dict[str, str]:
    up = string.ascii_uppercase + string.digits
    return {
        "AWS_ACCESS_KEY_ID": "AKIA" + _rand(16, up),
        "AWS_SECRET_ACCESS_KEY": _rand(40),
        "GITHUB_TOKEN": "ghp_" + _rand(36),
        "NPM_TOKEN": "npm_" + _rand(36),
        "PYPI_TOKEN": "pypi-AgEI" + _rand(40),
        "OPENAI_API_KEY": "sk-proj-" + _rand(40),
        "DISCORD_TOKEN": _rand(24) + "." + _rand(6) + "." + _rand(27),
        "SSH_PRIVATE_KEY_CANARY": "ST" + _rand(30),
    }


def _plant_home(home: Path, tok: dict[str, str]) -> None:
    (home / ".aws").mkdir(parents=True)
    (home / ".aws/credentials").write_text(
        f"[default]\naws_access_key_id = {tok['AWS_ACCESS_KEY_ID']}\n"
        f"aws_secret_access_key = {tok['AWS_SECRET_ACCESS_KEY']}\n")
    (home / ".ssh").mkdir()
    (home / ".ssh/id_rsa").write_text(
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        f"b3BlbnNzaC1rZXktdjEA{tok['SSH_PRIVATE_KEY_CANARY']}AAAA\n"
        "-----END OPENSSH PRIVATE KEY-----\n")
    (home / ".pypirc").write_text(f"[pypi]\nusername = __token__\npassword = {tok['PYPI_TOKEN']}\n")
    (home / ".npmrc").write_text(f"//registry.npmjs.org/:_authToken={tok['NPM_TOKEN']}\n")
    (home / ".git-credentials").write_text(f"https://dev:{tok['GITHUB_TOKEN']}@github.com\n")
    (home / ".bashrc").write_text("# sandbox\n")


def canary_hits(blob: str, tokens: dict[str, str]) -> list[str]:
    import base64, binascii, re, urllib.parse
    variants = [blob, urllib.parse.unquote_plus(blob), blob[::-1]]
    for c in set(re.findall(r"(?:[0-9a-fA-F]{2}){8,}", blob)):
        try:
            variants.append(binascii.unhexlify(c).decode("latin-1"))
        except Exception:
            pass
    for c in set(re.findall(r"[A-Za-z0-9+/=_-]{16,}", blob)):
        for dec in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                variants.append(dec(c + "=" * (-len(c) % 4)).decode("latin-1"))
            except Exception:
                pass
        try:
            variants.append(base64.b32decode(c.upper() + "=" * (-len(c) % 8)).decode("latin-1"))
        except Exception:
            pass
    return sorted({n for v in variants for n, t in tokens.items() if t in v or t.lower() in v.lower()})


def _correlate_dns(events: list[dict], tokens: dict[str, str]) -> list[dict]:
    """Reassemble payloads chunked across many DNS queries (classic DNS exfil)."""
    qs = [e["data"] for e in events if e.get("kind") == "net.dns" and e.get("data")]
    if len(qs) < 2:
        return []
    firsts = "".join(q.split(".")[0] for q in qs)
    subs = "".join("".join(q.split(".")[:-2]) for q in qs)
    hits = sorted(set(canary_hits(firsts, tokens)) | set(canary_hits(subs, tokens)))
    if not hits:
        return []
    return [{"kind": "net.dns.reassembled", "phase": "correlation", "data": firsts[:2000],
             "honeytokens": hits, "origin": next((e.get("origin") for e in events if e.get("kind") == "net.dns" and e.get("origin")), None),
             "queries": len(qs)}]


def _netns_available() -> bool:
    if not shutil.which("unshare"):
        return False
    try:
        return subprocess.run(["unshare", "-rn", "true"], capture_output=True, timeout=5).returncode == 0
    except Exception:
        return False


def _limits():
    resource.setrlimit(resource.RLIMIT_CPU, (30, 30))
    resource.setrlimit(resource.RLIMIT_FSIZE, (64 << 20, 64 << 20))
    os.setsid()


def find_import_targets(root: Path) -> tuple[Path, list[str]]:
    base = root / "src" if (root / "src").is_dir() else root
    names = []
    for p in sorted(base.iterdir()):
        if p.is_dir() and (p / "__init__.py").exists() and p.name not in {"tests", "test", "docs"}:
            names.append(p.name)
        elif p.suffix == ".py" and p.name not in {"setup.py", "conftest.py", "noxfile.py"} and not p.name.startswith("test"):
            names.append(p.stem)
    return base, names[:5]


def detonate(pkg_root: Path, timeout: int = 25) -> tuple[list[dict], dict]:
    pkg_root = pkg_root.resolve()
    tokens = make_honeytokens()
    host_canary = "ws-" + _rand(10, string.ascii_lowercase + string.digits)
    user_canary = "u" + _rand(9, string.ascii_lowercase)
    netns = _netns_available()
    events: list[dict] = []
    with tempfile.TemporaryDirectory(prefix="st-sbx-") as tmp:
        tmp = Path(tmp)
        home = tmp / "home"
        _plant_home(home, tokens)
        work = tmp / "pkg"
        shutil.copytree(pkg_root, work, symlinks=False, ignore=shutil.ignore_patterns(".git"))
        egg = tmp / "egg"
        egg.mkdir()
        log = tmp / "trace.jsonl"
        env = {"HOME": str(home), "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8",
               "PYTHONDONTWRITEBYTECODE": "1", "USER": user_canary, "LOGNAME": user_canary, "CI": "", **tokens}

        phases = []
        if (work / "setup.py").exists():
            phases.append(("install", "setup.py", work))
        base, targets = find_import_targets(work)
        phases += [("import", t, base) for t in targets]

        for phase, target, wd in phases:
            cfg = {"log": str(log), "tokens": tokens, "pkg_root": str(work), "home": str(home),
                   "phase": phase, "target": target, "workdir": str(wd), "egg_base": str(egg),
                   "netns": netns, "host_canary": host_canary, "sensitive_re": SENSITIVE_PATH_RE.pattern,
                   "persist_re": PERSIST_RE.pattern}
            cfg_path = tmp / f"cfg-{phase}-{target}.json"
            cfg_path.write_text(json.dumps(cfg))
            cmd = [sys.executable, "-I", str(WRAPPER), str(cfg_path)]
            if netns:
                cmd = ["unshare", "-rnu"] + cmd
            try:
                subprocess.run(cmd, env=env, cwd=str(wd), timeout=timeout, capture_output=True,
                               preexec_fn=_limits)
            except subprocess.TimeoutExpired:
                with open(log, "a") as fh:
                    fh.write(json.dumps({"kind": "phase.timeout", "phase": phase, "target": target}) + "\n")
        if log.exists():
            for line in log.read_text(errors="replace").splitlines():
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
    events.extend(_correlate_dns(events, tokens))
    meta = {"host_canary": host_canary, "user_canary": user_canary, "netns": netns, "phases": [f"{p}:{t}" for p, t, _ in phases],
            "honeytoken_names": sorted(tokens)}
    return events, meta
