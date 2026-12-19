"""Static analysis: AST source->sink taint tracking + obfuscation heuristics.

Design goal: precision over recall. A lone ``exec`` or ``os.environ`` read is
normal in legitimate libraries, so those are low-severity context only. The
high-severity rules need a *complete chain*: sensitive source -> transform ->
network/exec sink, ideally in code that runs at install or import time.
"""
from __future__ import annotations

import ast
import math
import re
from collections import Counter
from pathlib import Path

from .models import Finding

SENSITIVE_PATH_RE = re.compile(
    r"(\.ssh|id_rsa|id_ed25519|\.aws|credentials|\.npmrc|\.pypirc|\.netrc|"
    r"\.git-credentials|\.docker/config|\.kube/config|\.gnupg|Login Data|"
    r"Local State|Cookies|leveldb|discord|Telegram|wallet|\.bash_history|"
    r"/etc/shadow|/etc/passwd|\.config/gh|\.env\b)",
    re.I,
)
EXFIL_ENDPOINT_RE = re.compile(
    r"(discord(app)?\.com/api/webhooks|api\.telegram\.org/bot|pastebin\.com|"
    r"transfer\.sh|webhook\.site|ngrok(-free)?\.(io|app)|requestbin|pipedream\.net|"
    r"\.oast\.(fun|me|pro|live|site|online)|interact\.sh|burpcollaborator|"
    r"https?://\d{1,3}(\.\d{1,3}){3})",
    re.I,
)
SHELL_IOC_RE = re.compile(
    r"((curl|wget)\s[^|;]*(\|\s*(ba|z)?sh|-o\s|-O\s|>\s*/tmp)|(curl|wget)\s+-s\S*\s+https?://\d|"
    r"powershell[^\n]*(-enc|-e\s|iex|downloadstring|-w(indowstyle)?\s+hidden)|IEX\s*\(|"
    r"bash\s+-i|/dev/tcp/|\bnc\s+(-\w+\s+)*-e|mkfifo\s+/tmp|base64\s+-d\s*\|\s*(ba)?sh|certutil\s+-urlcache)",
    re.I,
)
PERSIST_RE = re.compile(
    r"(\.bashrc|\.zshrc|\.profile|crontab|/etc/cron|LaunchAgents|"
    r"Start Menu\\\\Programs\\\\Startup|CurrentVersion\\\\Run|systemd/system)",
    re.I,
)

ENV_BULK = {"os.environ.copy", "os.environ.items", "os.environ.values", "os.environ.keys"}
ENV_SINGLE = {"os.getenv", "os.environ.get"}
SECRET_KEY_RE = re.compile(r"(TOKEN|SECRET|PASSW|API_?KEY|AWS|CRED|AUTH|PRIVATE|SESSION|COOKIE|WEBHOOK)", re.I)
RECON_SOURCES = {"socket.gethostname", "getpass.getuser", "platform.node",
                 "platform.uname", "os.getlogin", "uuid.getnode"}
DECODERS = {"base64.b64decode", "base64.b32decode", "base64.a85decode",
            "base64.urlsafe_b64decode", "base64.decodebytes", "zlib.decompress",
            "bz2.decompress", "lzma.decompress", "marshal.loads", "codecs.decode",
            "bytes.fromhex", "binascii.unhexlify", "binascii.a2b_base64"}
NET_SINK_PREFIXES = ("urllib.request.", "requests.", "httpx.", "http.client.",
                     "aiohttp.", "smtplib.", "ftplib.", "urllib3.", "socket.create_connection",
                     "socket.gethostbyname", "socket.getaddrinfo", "dns.resolver.")
NET_METHODS = {"send", "sendall", "sendto", "post", "put", "urlopen", "sendmail",
               "storbinary", "request"}
EXEC_SINKS = {"exec", "eval", "compile", "builtins.exec", "builtins.eval"}
PROC_SINKS = {"os.system", "os.popen", "subprocess.run", "subprocess.call",
              "subprocess.Popen", "subprocess.check_output", "subprocess.check_call",
              "os.execv", "os.execve", "os.spawnl", "pty.spawn"}
FILE_READ = {"open", "io.open", "builtins.open", "codecs.open"}


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    return -sum(c / len(s) * math.log2(c / len(s)) for c in counts.values())


class _Analyzer(ast.NodeVisitor):
    def __init__(self, path: str, source: str, install_file: bool):
        self.path = path
        self.lines = source.splitlines()
        self.install_file = install_file      # setup.py => everything is install-time
        self.aliases: dict[str, str] = {}
        self.taint: dict[str, set[str]] = {}
        self.func_depth = 0
        self.func_stack: list[str] = []
        self.summaries: dict[str, set[str]] = {}   # function -> taint of its return value
        self.findings: list[Finding] = []
        self._seen: set[tuple] = set()

    # ---------- helpers ----------
    def snippet(self, node: ast.AST) -> str:
        ln = getattr(node, "lineno", 0)
        return self.lines[ln - 1].strip()[:200] if 0 < ln <= len(self.lines) else ""

    def install_time(self) -> bool:
        return self.install_file or (self.path.endswith("__init__.py") and self.func_depth == 0)

    def add(self, node, rule, title, sev, attack, conf, evidence=None):
        key = (rule, getattr(node, "lineno", 0))
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append(Finding(
            rule_id=rule, title=title, severity=sev, stage="static", file=self.path,
            line=getattr(node, "lineno", 0), evidence=evidence or self.snippet(node),
            attack=attack, confidence=conf, install_time=self.install_time()))

    def qualname(self, node) -> str:
        if isinstance(node, ast.Name):
            return self.aliases.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            base = self.qualname(node.value)
            return f"{base}.{node.attr}" if base else node.attr
        if isinstance(node, ast.Call):
            return self.qualname(node.func) + "()"
        return ""

    def const_strings(self, node) -> list[str]:
        return [n.value for n in ast.walk(node) if isinstance(n, ast.Constant) and isinstance(n.value, str)]

    def deobfuscate(self, node):
        """Statically unpack exec(b64decode("...")) style loaders and analyse stage 2."""
        import base64, binascii, bz2, lzma, zlib
        decoders = {"b64decode": base64.b64decode, "urlsafe_b64decode": base64.urlsafe_b64decode,
                    "b32decode": base64.b32decode, "decompress": None, "unhexlify": binascii.unhexlify,
                    "fromhex": bytes.fromhex}

        def ev(n, depth=0):
            if depth > 8:
                raise ValueError
            if isinstance(n, ast.Constant) and isinstance(n.value, (str, bytes)):
                return n.value if isinstance(n.value, bytes) else n.value.encode("latin-1")
            if isinstance(n, ast.Call) and n.args:
                inner = ev(n.args[0], depth + 1)
                name = self.qualname(n.func).split(".")[-1]
                if name == "decompress":
                    for fn in (zlib.decompress, bz2.decompress, lzma.decompress):
                        try:
                            return fn(inner)
                        except Exception:
                            pass
                    raise ValueError
                if name == "decode" or name == "encode":
                    return inner
                if name in decoders:
                    return decoders[name](inner.decode("latin-1") if name == "fromhex" else inner)
                if name in {"compile", "exec", "eval"}:
                    return inner
            raise ValueError

        try:
            payload = ev(node.args[0]).decode("utf-8", "replace")
            tree = ast.parse(payload)
        except Exception:
            return
        rel = f"{self.path}::stage2@L{node.lineno}"
        sub = _Analyzer(rel, payload, install_file=self.install_file)
        sub.func_depth = self.func_depth
        sub.visit(tree)
        self.findings.append(Finding(
            rule_id="ST-OBF-004", title="Obfuscated stage-2 payload recovered statically",
            severity="high", stage="static", file=self.path, line=node.lineno,
            evidence=payload.strip()[:400], attack=["T1027", "T1140"], confidence=0.85,
            install_time=self.install_time()))
        self.findings.extend(sub.findings)

    # ---------- taint ----------
    def source_label(self, node) -> str | None:
        q = self.qualname(node.func) if isinstance(node, ast.Call) else self.qualname(node)
        if isinstance(node, (ast.Attribute, ast.Name)) and q == "os.environ":
            return "secret:env-dump"          # whole environment = bulk harvesting
        if isinstance(node, ast.Subscript) and self.qualname(node.value) == "os.environ":
            key = node.slice.value if isinstance(node.slice, ast.Constant) else ""
            return "secret:env-var" if SECRET_KEY_RE.search(str(key)) else None
        if isinstance(node, ast.Call):
            if q in ENV_BULK:
                return "secret:env-dump"
            if q in ENV_SINGLE:
                key = node.args[0].value if node.args and isinstance(node.args[0], ast.Constant) else ""
                return "secret:env-var" if SECRET_KEY_RE.search(str(key)) else None
            if q in {"dict", "json.dumps", "str", "repr"} and node.args and self.qualname(node.args[0]) == "os.environ":
                return "secret:env-dump"
            if q in RECON_SOURCES:
                return "recon:host-fingerprint"
            if q in DECODERS or q.endswith(".fromhex"):
                return "decoded:payload"
            strs = " ".join(self.const_strings(node))
            reads_file = q in FILE_READ or q.split(".")[-1] in {"read_text", "read_bytes", "glob", "listdir", "walk"}
            if reads_file and SENSITIVE_PATH_RE.search(strs):
                return "secret:credential-file"
            if reads_file and node.args and any(l.startswith("secret:path") for l in self.expr_taint(node.args[0])):
                return "secret:credential-file"
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if SENSITIVE_PATH_RE.search(node.value):
                return "secret:path"
            if PERSIST_RE.search(node.value):
                return "persist:path"
        return None

    def expr_taint(self, node) -> set[str]:
        if node is None:
            return set()
        labels: set[str] = set()
        lab = self.source_label(node)
        if lab:
            labels.add(lab)
        if isinstance(node, ast.Name):
            labels |= self.taint.get(node.id, set())
        if isinstance(node, (ast.Lambda,)):
            return labels
        if isinstance(node, ast.Call):
            # method call on a tainted object (fh.read()) propagates; module
            # attribute chains (os.environ.get) are handled by source_label.
            if isinstance(node.func, ast.Attribute):
                recv = node.func.value
                if self.qualname(recv) != "os.environ":
                    labels |= self.expr_taint(recv)
            elif isinstance(node.func, ast.Name):
                labels |= self.summaries.get(node.func.id, set())
            for a in node.args:
                labels |= self.expr_taint(a)
            for k in node.keywords:
                labels |= self.expr_taint(k.value)
            return labels
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                labels |= self.expr_taint(child)
            elif isinstance(child, ast.keyword):
                labels |= self.expr_taint(child.value)
        return labels

    def assign(self, target, labels: set[str]):
        if isinstance(target, ast.Name):
            if labels:
                self.taint.setdefault(target.id, set()).update(labels)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self.assign(elt, labels)
        elif isinstance(target, (ast.Attribute, ast.Subscript)):
            base = target.value
            while isinstance(base, (ast.Attribute, ast.Subscript)):
                base = base.value
            if isinstance(base, ast.Name) and labels:
                self.taint.setdefault(base.id, set()).update(labels)

    # ---------- visitors ----------
    def visit_Import(self, node):
        for a in node.names:
            self.aliases[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        for a in node.names:
            self.aliases[a.asname or a.name] = f"{node.module}.{a.name}" if node.module else a.name
            if node.module == "os" and a.name == "environ":
                self.aliases[a.asname or a.name] = "os.environ"
        self.generic_visit(node)

    def _visit_func(self, node):
        self.func_depth += 1
        self.func_stack.append(node.name)
        for _ in range(2):  # second pass approximates a fixpoint for loops
            for stmt in node.body:
                self.visit(stmt)
        self.func_stack.pop()
        self.func_depth -= 1

    def visit_Return(self, node):
        if self.func_stack and node.value is not None:
            lab = self.expr_taint(node.value)
            if lab:
                self.summaries.setdefault(self.func_stack[-1], set()).update(lab)
        self.generic_visit(node)

    visit_FunctionDef = _visit_func
    visit_AsyncFunctionDef = _visit_func

    def visit_Assign(self, node):
        labels = self.expr_taint(node.value)
        for t in node.targets:
            self.assign(t, labels)
        self.generic_visit(node)

    def visit_AnnAssign(self, node):
        if node.value is not None:
            self.assign(node.target, self.expr_taint(node.value))
        self.generic_visit(node)

    def visit_AugAssign(self, node):
        self.assign(node.target, self.expr_taint(node.value))
        self.generic_visit(node)

    def visit_For(self, node):
        self.assign(node.target, self.expr_taint(node.iter))
        self.generic_visit(node)

    def visit_With(self, node):
        for item in node.items:
            if item.optional_vars is not None:
                self.assign(item.optional_vars, self.expr_taint(item.context_expr))
        self.generic_visit(node)

    visit_AsyncWith = visit_With

    def visit_Constant(self, node):
        if isinstance(node.value, str):
            s = node.value
            if EXFIL_ENDPOINT_RE.search(s):
                self.add(node, "ST-NET-001", "Hard-coded exfiltration-style endpoint", "medium",
                         ["T1567", "T1071.001"], 0.6, f"endpoint literal: {s[:120]}")
            if len(s) >= 200 and shannon_entropy(s) > 5.2 and " " not in s[:200]:
                self.add(node, "ST-OBF-002", "High-entropy encoded blob", "medium",
                         ["T1027"], 0.45, f"{len(s)} chars, entropy {shannon_entropy(s):.2f}")
        self.generic_visit(node)

    def visit_Call(self, node):
        q = self.qualname(node.func)
        method = q.split(".")[-1]
        arg_taint: set[str] = set()
        for a in node.args:
            arg_taint |= self.expr_taint(a)
        for k in node.keywords:
            if k.arg == "env":
                continue   # inheriting the environment in a child process is normal
            arg_taint |= self.expr_taint(k.value)
        strs = " ".join(self.const_strings(node))
        secrets = sorted(l for l in arg_taint if l.startswith("secret:") and l not in ("secret:path",))
        recon = sorted(l for l in arg_taint if l.startswith("recon:"))

        # Generic .send()/.post() on unknown objects only counts in install/import-time
        # code; elsewhere we require a known network library (precision over recall).
        is_net = q.startswith(NET_SINK_PREFIXES) or (method in NET_METHODS and q != method and self.install_time())
        strong = [l for l in secrets if l != "secret:env-var"]
        if is_net and secrets and (strong or self.install_time()):
            self.add(node, "ST-TAINT-001", "Harvested secrets flow into a network sink", "critical",
                     ["T1552.001", "T1041"], 0.85,
                     f"{', '.join(secrets)} -> {q}(): {self.snippet(node)}")
        elif is_net and secrets:
            # e.g. an SDK sending its own API key in an auth header: normal behaviour
            self.add(node, "ST-TAINT-004", "Named secret sent over network (typical SDK auth)", "info",
                     ["T1552"], 0.15, f"{', '.join(secrets)} -> {q}()")
        elif is_net and recon and self.install_time():
            self.add(node, "ST-TAINT-002", "Host fingerprint sent over network at install time", "high",
                     ["T1082", "T1041"], 0.7, f"{', '.join(recon)} -> {q}(): {self.snippet(node)}")
        elif is_net and self.install_time() and q.startswith(NET_SINK_PREFIXES):
            self.add(node, "ST-NET-002", "Network call during install/import", "low",
                     ["T1105"], 0.3)

        if q in EXEC_SINKS or method in {"exec", "eval"} and q.startswith("builtins"):
            if "decoded:payload" in arg_taint:
                self.add(node, "ST-OBF-001", "Execution of decoded/decompressed payload", "high",
                         ["T1027", "T1059.006"], 0.8)
                self.deobfuscate(node)
            elif node.args and not isinstance(node.args[0], ast.Constant):
                self.add(node, "ST-EXEC-001", "Dynamic code execution", "info", ["T1059.006"], 0.15)

        if q in PROC_SINKS or q.startswith("subprocess."):
            if SHELL_IOC_RE.search(strs):
                self.add(node, "ST-PROC-001", "Process spawns download/reverse-shell tooling", "high",
                         ["T1059.004", "T1105"], 0.75 if self.install_time() else 0.55, f"{q}: {strs[:160]}")
            if secrets and [l for l in secrets if l != "secret:env-var"]:
                it = self.install_time()
                self.add(node, "ST-TAINT-003", "Harvested secrets passed in a child-process command",
                         "high" if it else "medium", ["T1552.001", "T1059"], 0.7 if it else 0.4,
                         f"{', '.join(secrets)} -> {q}()")
            if "decoded:payload" in arg_taint:
                self.add(node, "ST-OBF-003", "Decoded payload handed to a shell", "high",
                         ["T1027", "T1059.004"], 0.8)

        src = self.source_label(node)
        if src == "secret:credential-file":
            self.add(node, "ST-CRED-001", "Reads credential / wallet / browser secret store", "medium",
                     ["T1552.001", "T1555"], 0.55)

        mode_w = any(isinstance(a, ast.Constant) and isinstance(a.value, str) and any(c in a.value for c in "wa+")
                     for a in node.args[1:2]) or any(k.arg == "mode" for k in node.keywords)
        if ((q in FILE_READ and mode_w) or method in {"write_text"}) and (
                PERSIST_RE.search(strs) or "persist:path" in arg_taint):
            self.add(node, "ST-PERSIST-001", "Touches shell profile / autostart location", "high",
                     ["T1546.004", "T1053.003"], 0.65)

        if q.endswith("setup") and self.install_file:
            for kw in node.keywords:
                if kw.arg == "cmdclass" and isinstance(kw.value, ast.Dict):
                    keys = [k.value for k in kw.value.keys if isinstance(k, ast.Constant)]
                    if set(keys) & {"install", "develop", "egg_info", "bdist_wheel", "build_py"}:
                        self.add(node, "ST-HOOK-001", "Custom install-time command hook", "info",
                                 ["T1195.001"], 0.2, f"cmdclass overrides: {keys}")
        self.generic_visit(node)


def analyze_file(path: Path, rel: str) -> list[Finding]:
    try:
        source = path.read_text(encoding="utf-8", errors="replace")
        tree = ast.parse(source, filename=rel)
    except (SyntaxError, ValueError):
        return []
    a = _Analyzer(rel, source, install_file=Path(rel).name == "setup.py")
    a.visit(tree)
    return a.findings


def analyze_tree(root: Path, max_files: int = 2000) -> tuple[list[Finding], int]:
    findings: list[Finding] = []
    count = 0
    skip = {"tests", "test", "docs", "examples", ".git", "node_modules", "__pycache__"}
    for p in sorted(root.rglob("*.py")):
        if any(part in skip for part in p.relative_to(root).parts[:-1]):
            continue
        count += 1
        if count > max_files:
            break
        findings.extend(analyze_file(p, str(p.relative_to(root))))
    return findings, count
