"""Typosquatting / name-confusion detection against popular PyPI packages."""
from __future__ import annotations

import re

# Subset of the most-downloaded PyPI projects. Extend with the full
# top-5000 list (hugovk/top-pypi-packages) for production use.
POPULAR = """
boto3 botocore urllib3 requests setuptools certifi charset-normalizer idna
typing-extensions python-dateutil s3transfer packaging six aiobotocore numpy
pyyaml grpcio-status s3fs fsspec pip cryptography google-api-core pydantic
cffi attrs pycparser pandas importlib-metadata jmespath rsa pyasn1 click
zipp markupsafe jinja2 protobuf platformdirs wheel pytz colorama awscli
filelock virtualenv tomli pluggy pytest jsonschema pyjwt psutil sqlalchemy
werkzeug flask django fastapi uvicorn starlette httpx aiohttp yarl multidict
frozenlist scipy matplotlib pillow scikit-learn tensorflow torch keras
openai anthropic langchain transformers tokenizers huggingface-hub tqdm
beautifulsoup4 lxml selenium paramiko pycryptodome bcrypt redis pymongo
psycopg2 psycopg2-binary mysqlclient celery kombu gunicorn docker kubernetes
discord.py python-dotenv colorlog termcolor rich typer pygments decorator
websocket-client websockets tornado twisted scrapy opencv-python sympy
networkx seaborn plotly dash streamlit gradio pyinstaller black flake8
mypy isort pylint coverage tox nose mock pyopenssl azure-core
google-cloud-storage firebase-admin stripe twilio sendgrid slack-sdk
""".split()

_KEYBOARD = {
    c: set(n) for c, n in {
        "q": "wa", "w": "qes", "e": "wrd", "r": "etf", "t": "ryg", "y": "tuh",
        "u": "yij", "i": "uok", "o": "ipl", "p": "o", "a": "qsz", "s": "awdz",
        "d": "sefx", "f": "drgc", "g": "fthv", "h": "gyjb", "j": "hukn",
        "k": "jilm", "l": "kop", "z": "asx", "x": "zsdc", "c": "xdfv",
        "v": "cfgb", "b": "vghn", "n": "bhjm", "m": "njk",
    }.items()
}


def normalize(name: str) -> str:
    """PEP 503 normalization: case-fold and collapse -_. runs."""
    return re.sub(r"[-_.]+", "-", name).lower()


def damerau_levenshtein(a: str, b: str) -> int:
    d = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        d[i][0] = i
    for j in range(len(b) + 1):
        d[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[len(a)][len(b)]


def _keyboard_adjacent_sub(a: str, b: str) -> bool:
    if len(a) != len(b):
        return False
    diffs = [(x, y) for x, y in zip(a, b) if x != y]
    return len(diffs) == 1 and diffs[0][1] in _KEYBOARD.get(diffs[0][0], set())


def check(name: str) -> dict | None:
    """Return the popular package this name likely imitates, or None."""
    n = normalize(name)
    pop = {normalize(p) for p in POPULAR}
    if n in pop:
        return None
    stripped = n.replace("-", "")
    best = None
    for p in pop:
        if stripped == p.replace("-", ""):
            return {"target": p, "technique": "separator confusion", "distance": 0}
        # prefix/suffix combosquatting: requests-toolbelt-ish names are common
        # and legit, so only flag suspicious affixes.
        for affix in ("-py", "py-", "python-", "-python", "-lib", "-sdk", "-dev", "2", "3"):
            if n in (p + affix, affix + p) and len(p) >= 5:
                best = best or {"target": p, "technique": f"combosquat ('{affix}')", "distance": 0}
        if len(p) < 5:
            continue  # short names produce too many collisions -> FP risk
        dist = damerau_levenshtein(n, p)
        if dist == 1 or (dist == 2 and len(p) >= 9):
            tech = "keyboard-adjacent typo" if _keyboard_adjacent_sub(n, p) else "edit-distance typo"
            cand = {"target": p, "technique": tech, "distance": dist}
            if best is None or dist < best.get("distance", 99):
                best = cand
    return best
