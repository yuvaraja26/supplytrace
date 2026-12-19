"""Safe acquisition of packages.

Never uses ``pip download``: pip builds sdist metadata by *executing setup.py
on the host*, which is exactly the attack surface we are analysing. Instead the
PyPI JSON API is queried and the archive is downloaded and extracted with
path-traversal protection.
"""
from __future__ import annotations

import ast
import json
import re
import tarfile
import tempfile
import tomllib
import urllib.request
import zipfile
from pathlib import Path

MAX_BYTES = 80 << 20


def _safe_extract(archive: Path, dest: Path) -> Path:
    dest = dest.resolve()
    if archive.suffix in (".whl", ".zip"):
        with zipfile.ZipFile(archive) as z:
            for m in z.namelist():
                if not (dest / m).resolve().is_relative_to(dest):
                    raise ValueError(f"path traversal in archive: {m}")
            z.extractall(dest)
    else:
        with tarfile.open(archive) as t:
            t.extractall(dest, filter="data")   # blocks traversal, links, devices
    entries = [p for p in dest.iterdir()]
    return entries[0] if len(entries) == 1 and entries[0].is_dir() else dest


def fetch_pypi(spec: str, workdir: Path) -> tuple[Path, str, str]:
    name, _, version = spec.partition("==")
    url = f"https://pypi.org/pypi/{name}/{version + '/' if version else ''}json"
    with urllib.request.urlopen(url, timeout=30) as r:
        info = json.load(r)
    version = info["info"]["version"]
    files = info["urls"]
    pick = next((f for f in files if f["packagetype"] == "sdist"), None) or \
        next((f for f in files if f["filename"].endswith("none-any.whl")), None) or (files[0] if files else None)
    if not pick:
        raise RuntimeError(f"no downloadable files for {name}=={version}")
    if pick["size"] > MAX_BYTES:
        raise RuntimeError("archive too large")
    archive = workdir / pick["filename"]
    with urllib.request.urlopen(pick["url"], timeout=60) as r, open(archive, "wb") as fh:
        fh.write(r.read(MAX_BYTES + 1))
    root = _safe_extract(archive, workdir / "src")
    return root, info["info"]["name"], version


def resolve_target(target: str) -> tuple[Path, str, str, tempfile.TemporaryDirectory | None]:
    if target.startswith("pypi:"):
        tmp = tempfile.TemporaryDirectory(prefix="st-fetch-")
        root, name, ver = fetch_pypi(target[5:], Path(tmp.name))
        return root, name, ver, tmp
    p = Path(target)
    if p.is_file() and (p.suffix in (".whl", ".zip") or p.name.endswith((".tar.gz", ".tgz"))):
        tmp = tempfile.TemporaryDirectory(prefix="st-fetch-")
        root = _safe_extract(p, Path(tmp.name))
        n, v = read_metadata(root)
        return root, n or p.name, v, tmp
    if p.is_dir():
        n, v = read_metadata(p)
        return p, n or p.name, v, None
    raise FileNotFoundError(target)


def read_metadata(root: Path) -> tuple[str, str]:
    """Name/version from PKG-INFO, pyproject.toml or setup.py - statically, never executed."""
    for pi in [root / "PKG-INFO", *root.glob("*.dist-info/METADATA")]:
        if pi.exists():
            t = pi.read_text(errors="replace")
            n = re.search(r"^Name:\s*(.+)$", t, re.M)
            v = re.search(r"^Version:\s*(.+)$", t, re.M)
            return (n.group(1).strip() if n else ""), (v.group(1).strip() if v else "")
    pp = root / "pyproject.toml"
    if pp.exists():
        try:
            proj = tomllib.loads(pp.read_text()).get("project", {})
            if proj.get("name"):
                return proj["name"], str(proj.get("version", ""))
        except Exception:
            pass
    sp = root / "setup.py"
    if sp.exists():
        try:
            for node in ast.walk(ast.parse(sp.read_text(errors="replace"))):
                if isinstance(node, ast.Call) and getattr(node.func, "id", getattr(node.func, "attr", "")) == "setup":
                    kw = {k.arg: k.value for k in node.keywords}
                    n = kw.get("name"); v = kw.get("version")
                    return (n.value if isinstance(n, ast.Constant) else ""), (v.value if isinstance(v, ast.Constant) else "")
        except SyntaxError:
            pass
    return "", ""
