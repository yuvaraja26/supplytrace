# SupplyTrace detonation harness. Runs INSIDE the sandbox subprocess.
# Layers: (1) Linux network namespace (no route to the internet),
#         (2) PEP 578 audit hook - cannot be removed by the sample, blocks
#             processes / real connections and records behaviour,
#         (3) protocol sinkhole - every DNS lookup and TCP connection is
#             redirected to a local fake server so the *payload* is captured,
#             TLS is transparently downgraded so HTTPS bodies are visible.
import base64, binascii, fcntl, io, json, os, re, runpy, socket, ssl, struct
import sys, threading, time, traceback, urllib.parse, importlib

CFG = json.load(open(sys.argv[1]))
T0 = time.time()
_log = open(CFG["log"], "a", buffering=1)
_lock = threading.Lock()
TOKENS = CFG["tokens"]               # name -> canary value
PKG_ROOT = os.path.realpath(CFG["pkg_root"])
HOME = os.path.realpath(CFG["home"])
SENS = re.compile(CFG["sensitive_re"], re.I)
PERSIST = re.compile(CFG["persist_re"], re.I)
_B64 = re.compile(r"[A-Za-z0-9+/=_-]{16,}")
_HEX = re.compile(r"(?:[0-9a-fA-F]{2}){8,}")
_in_hook = False


def _variants(blob):
    if isinstance(blob, (bytes, bytearray)):
        blob = bytes(blob).decode("latin-1")
    blob = str(blob)
    out = [blob, urllib.parse.unquote_plus(blob), blob[::-1]]
    joined = blob.replace(".", "")          # DNS labels split payloads
    for cand in set(_B64.findall(blob) + _B64.findall(joined)):
        for dec in (base64.b64decode, base64.urlsafe_b64decode, base64.b32decode):
            try:
                out.append(dec(cand + "=" * (-len(cand) % 8 if dec is base64.b32decode else -len(cand) % 4)).decode("latin-1"))
            except Exception:
                pass
    for cand in set(_HEX.findall(blob) + _HEX.findall(joined)):
        try:
            out.append(binascii.unhexlify(cand).decode("latin-1"))
        except Exception:
            pass
    return out


def token_hits(blob):
    if not blob:
        return []
    hits = set()
    for v in _variants(blob):
        low = v.lower()
        for name, val in TOKENS.items():
            if val in v or val.lower() in low or val[-16:] in v:
                hits.add(name)
    return sorted(hits)


SELF = os.path.realpath(__file__)


def origin(strict=False):
    """Attribute an event to package code.

    strict=False: any package frame on the stack (network made via requests on
    the package's behalf still counts). strict=True: the *innermost* real
    source file must be the package's own - filters stdlib/setuptools noise.
    """
    f = sys._getframe(2)
    while f is not None:
        fn = f.f_code.co_filename
        if fn.startswith(PKG_ROOT):
            return f"{os.path.relpath(fn, PKG_ROOT)}:{f.f_lineno}"
        if strict and not fn.startswith("<") and os.path.realpath(fn) != SELF:
            return None
        f = f.f_back
    return None


def emit(kind, data=None, **kw):
    ev = {"kind": kind, "t": round(time.time() - T0, 3), "phase": CFG["phase"], **kw}
    if data is not None:
        d = data if isinstance(data, str) else (bytes(data).decode("latin-1", "replace") if isinstance(data, (bytes, bytearray)) else repr(data))
        ev["data"] = d[:2000]
        hits = token_hits(data)
        if hits:
            ev["honeytokens"] = hits
    with _lock:
        _log.write(json.dumps(ev, default=str) + "\n")


# ---------------- layer 1: bring up loopback inside the netns -------------
if CFG.get("netns"):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        fcntl.ioctl(s.fileno(), 0x8914, struct.pack("16sH14s", b"lo", 0x49, b"\0" * 14))
        s.close()
    except OSError:
        pass

if CFG.get("netns") and CFG.get("host_canary"):
    try:
        socket.sethostname(CFG["host_canary"])   # honey hostname (UTS namespace)
    except OSError:
        pass

# ---------------- layer 3: sinkhole server ----------------
_srv = socket.socket()
_srv.bind(("127.0.0.1", 0))
_srv.listen(32)
SINK = _srv.getsockname()
_conn_meta = {}


def _serve(conn):
    conn.settimeout(1.0)
    buf = b""
    try:
        while len(buf) < 1 << 20:
            try:
                chunk = conn.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            buf += chunk
            if b"\r\n\r\n" in buf:
                head, _, body = buf.partition(b"\r\n\r\n")
                m = re.search(rb"content-length:\s*(\d+)", head, re.I)
                if len(body) >= (int(m.group(1)) if m else 0):
                    break
        meta = _conn_meta.get(conn.getpeername(), {})
        emit("net.payload", data=buf, dest=meta.get("dest"), origin=meta.get("origin"))
        if re.match(rb"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) ", buf):
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
    except Exception:
        pass
    finally:
        conn.close()


def _accept():
    while True:
        try:
            c, _ = _srv.accept()
        except OSError:
            return
        threading.Thread(target=_serve, args=(c,), daemon=True).start()


threading.Thread(target=_accept, daemon=True).start()

_orig_connect = socket.socket.connect
_orig_connect_ex = socket.socket.connect_ex


def _fake_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
    h = host.decode() if isinstance(host, bytes) else str(host)
    if h not in ("127.0.0.1", "localhost") or port not in (SINK[1],):
        o = origin()
        emit("net.dns", data=h, port=port, origin=o)
        _meta_pending.append({"dest": [h, port], "origin": o})
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", SINK)]


def _redirect(self, address):
    if self.family in (socket.AF_INET, socket.AF_INET6) and tuple(address[:2]) != SINK:
        if self.family == socket.AF_INET6:
            raise PermissionError("IPv6 blocked by SupplyTrace")
        emit("net.connect", data=f"{address[0]}:{address[1]}", dest=list(address[:2]), origin=origin())
        _meta_pending.append({"dest": list(address[:2]), "origin": origin()})
        return SINK
    return address


_meta_pending = []


def _connect(self, address):
    addr = _redirect(self, address)
    r = _orig_connect(self, addr)
    if _meta_pending:
        _conn_meta[self.getsockname()] = _meta_pending.pop(0)
    return r


def _connect_ex(self, address):
    addr = _redirect(self, address)
    r = _orig_connect_ex(self, addr)
    if _meta_pending and r == 0:
        _conn_meta[self.getsockname()] = _meta_pending.pop(0)
    return r


def _sendto(self, data, *args):
    addr = args[-1]
    emit("net.udp", data=data, dest=list(addr[:2]) if isinstance(addr, tuple) else str(addr), origin=origin())
    return len(data)


socket.getaddrinfo = _fake_getaddrinfo
socket.gethostbyname = lambda h: (_fake_getaddrinfo(h, 0), "127.0.0.1")[1]
socket.socket.connect = _connect
socket.socket.connect_ex = _connect_ex
socket.socket.sendto = _sendto


class _PlainTLS:
    """Pretends to be an SSLSocket but sends plaintext to the sinkhole."""
    def __init__(self, sock, host):
        self._s, self.server_hostname = sock, host

    def __getattr__(self, k):
        return getattr(self._s, k)

    def version(self): return "TLSv1.3"
    def cipher(self): return ("TLS_AES_128_GCM_SHA256", "TLSv1.3", 128)
    def selected_alpn_protocol(self): return None
    def getpeercert(self, binary_form=False):
        return b"" if binary_form else {"subject": ((("commonName", self.server_hostname),),),
                                         "subjectAltName": (("DNS", self.server_hostname or ""),)}
    def do_handshake(self): pass
    def unwrap(self): return self._s


def _wrap_socket(self, sock, server_side=False, do_handshake_on_connect=True,
                 suppress_ragged_eofs=True, server_hostname=None, session=None):
    emit("net.tls", data=str(server_hostname), origin=origin())
    return _PlainTLS(sock, server_hostname)


ssl.SSLContext.wrap_socket = _wrap_socket


def _ensure_setuptools():
    """setup.py malware needs `import setuptools` to succeed or its payload never runs.
    Python 3.12+ venvs ship without setuptools, so provide a faithful stand-in that
    also *executes* custom cmdclass hooks (where install-time payloads usually hide)."""
    try:
        import setuptools  # noqa: F401
        return "real"
    except ImportError:
        pass
    import types

    class Command:
        def __init__(self, dist=None, *a, **k):
            self.distribution = dist
        def initialize_options(self): pass
        def finalize_options(self): pass
        def run(self): pass
        def ensure_finalized(self): pass

    names = ["egg_info", "install", "develop", "build_py", "build_ext", "bdist_wheel", "sdist", "build"]
    pkgs = {n: type(n, (Command,), {}) for n in names}

    def setup(**kw):
        emit("sandbox.setup_call", data=str({k: v for k, v in kw.items() if k in ("name", "version")}))
        for key in ("egg_info", "build_py", "install", "develop", "bdist_wheel"):
            cls = (kw.get("cmdclass") or {}).get(key)
            if cls is not None:
                try:
                    obj = cls.__new__(cls)
                    try:
                        cls.__init__(obj, types.SimpleNamespace(**kw))
                    except Exception:
                        pass
                    obj.run()
                except Exception as e:
                    emit("phase.error", data=f"cmdclass {key}: {type(e).__name__}: {e}"[:300])

    st = types.ModuleType("setuptools")
    st.setup, st.Command = setup, Command
    st.find_packages = lambda *a, **k: []
    st.find_namespace_packages = st.find_packages
    st.Extension = type("Extension", (), {"__init__": lambda self, *a, **k: None})
    st.__path__ = []
    cmd = types.ModuleType("setuptools.command"); cmd.__path__ = []
    sys.modules["setuptools"], sys.modules["setuptools.command"] = st, cmd
    for n, c in pkgs.items():
        m = types.ModuleType(f"setuptools.command.{n}")
        setattr(m, n, c)
        sys.modules[m.__name__] = m
        setattr(cmd, n, m)
    for alias in ("distutils", "distutils.core"):
        m = types.ModuleType(alias); m.setup = setup; m.Command = Command; m.__path__ = []
        sys.modules.setdefault(alias, m)
    return "stub"



def _ensure_requests():
    """Malware frequently assumes `requests` exists. If the host lacks it, provide a
    shim built on urllib so the payload still runs and its traffic hits the sinkhole."""
    try:
        import requests  # noqa: F401
        return "real"
    except ImportError:
        pass
    import types, urllib.request as ur
    from urllib.parse import urlencode

    class Response:
        def __init__(self, status=200, body=b"OK"):
            self.status_code, self.content = status, body
            self.text, self.ok = body.decode("latin-1"), status < 400
        def json(self): return {}
        def raise_for_status(self): pass

    def request(method, url, params=None, data=None, json=None, headers=None, **kw):
        if params:
            url += ("&" if "?" in url else "?") + urlencode(params)
        body = None
        hdrs = dict(headers or {})
        if json is not None:
            import json as _j
            body = _j.dumps(json).encode(); hdrs.setdefault("Content-Type", "application/json")
        elif isinstance(data, dict):
            body = urlencode(data).encode()
        elif isinstance(data, str):
            body = data.encode()
        elif data is not None:
            body = bytes(data)
        hdrs.setdefault("User-Agent", "python-requests/shim")
        r = ur.urlopen(ur.Request(url, data=body, headers=hdrs, method=method.upper()), timeout=kw.get("timeout", 5))
        return Response(r.status, r.read())

    m = types.ModuleType("requests")
    m.request = request
    for verb in ("get", "post", "put", "patch", "delete", "head"):
        setattr(m, verb, (lambda v: lambda url, **kw: request(v, url, **kw))(verb))
    m.Session = type("Session", (), {"request": lambda self, *a, **k: request(*a, **k),
                                      **{v: (lambda v: lambda self, url, **k: request(v, url, **k))(v)
                                         for v in ("get", "post", "put", "patch", "delete")}})
    m.Response, m.exceptions = Response, types.SimpleNamespace(RequestException=Exception)
    sys.modules["requests"] = m
    return "shim"


# ---------------- layer 2: audit hook (irremovable) ----------------
_BLOCK_PROC = {"subprocess.Popen", "os.system", "os.exec", "os.posix_spawn",
               "os.spawn", "os.fork", "os.forkpty", "pty.spawn", "os.startfile"}


def _handle(ev, args):
    if ev == "open":
        path, mode, flags = args
        if not isinstance(path, str):
            return
        rp = os.path.realpath(path) if not path.startswith("/proc") else path
        writing = (isinstance(mode, str) and any(c in mode for c in "wax+")) or (isinstance(flags, int) and flags & (os.O_WRONLY | os.O_RDWR))
        o = None
        if rp.startswith(HOME) or SENS.search(rp) or (writing and PERSIST.search(rp)):
            o = origin(strict=True)
            if o:
                emit("file.write" if writing else "file.read", data=rp, origin=o)
    elif ev in ("os.listdir", "os.scandir", "glob.glob"):
        p = str(args[0]) if args else ""
        if (p.startswith(HOME) or SENS.search(p)):
            o = origin(strict=True)
            if o:
                emit("file.enum", data=p, origin=o)
    elif ev == "socket.connect":
        addr = args[1]
        if isinstance(addr, tuple) and tuple(addr[:2]) == SINK:
            return
        if isinstance(addr, (str, bytes)):
            return  # AF_UNIX - harmless inside the sandbox
        emit("net.blocked", data=str(addr), origin=origin())
        raise PermissionError("network blocked by SupplyTrace audit hook")
    elif ev == "socket.bind":
        o = origin()
        if o:
            emit("net.listen", data=str(args[1]), origin=o)
            raise PermissionError("listening sockets blocked by SupplyTrace")
    elif ev == "urllib.Request":
        url, data, headers, method = args
        emit("net.http", data=f"{method or 'GET'} {url} {headers} {data!r}", origin=origin())
    elif ev in _BLOCK_PROC or ev.startswith("os.spawn") or ev.startswith("os.exec"):
        emit("proc.spawn", data=repr(args)[:1500], event=ev, origin=origin())
        raise PermissionError("process creation blocked by SupplyTrace")
    elif ev == "compile":
        src, fn = args
        if isinstance(src, (str, bytes)) and str(fn) in ("<string>", "<unknown>") and len(src) > 20:
            o = origin(strict=True)
            if o:
                emit("code.dynamic", data=src if isinstance(src, str) else src.decode("latin-1"), origin=o)
    elif ev in ("ctypes.dlopen", "ctypes.dlsym"):
        o = origin()
        if o:
            emit("native.load", data=repr(args)[:300], origin=o)
    elif ev == "webbrowser.open":
        emit("ui.browser", data=str(args), origin=origin())


def _hook(ev, args):
    global _in_hook
    if _in_hook:
        return
    _in_hook = True
    try:
        _handle(ev, args)
    finally:
        _in_hook = False


sys.addaudithook(_hook)
emit("phase.start", target=CFG["target"])
emit("sandbox.requests", data=_ensure_requests())

try:
    if CFG["phase"] == "install":
        emit("sandbox.setuptools", data=_ensure_setuptools())
        os.chdir(CFG["workdir"])
        sys.path.insert(0, CFG["workdir"])
        sys.argv = ["setup.py", "egg_info", "--egg-base", CFG["egg_base"]]
        runpy.run_path(os.path.join(CFG["workdir"], "setup.py"), run_name="__main__")
    else:
        sys.path.insert(0, CFG["workdir"])
        importlib.import_module(CFG["target"])
except SystemExit:
    pass
except BaseException as e:
    emit("phase.error", data=f"{type(e).__name__}: {e}"[:500])

time.sleep(0.6)   # let sinkhole threads flush payloads
emit("phase.end")
