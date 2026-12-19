<div align="center">

<img src="docs/banner.svg" alt="SupplyTrace: catches malicious PyPI packages, with runtime proof" width="100%">

<br>

[![CI](https://github.com/yuvaraja26/supplytrace/actions/workflows/ci.yml/badge.svg)](https://github.com/yuvaraja26/supplytrace/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%20|%203.12%20|%203.13-3776AB?logo=python&logoColor=white)
![Platform](https://img.shields.io/badge/platform-Linux-FCC624?logo=linux&logoColor=black)
![Dependencies](https://img.shields.io/badge/runtime%20deps-0-27d796)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK%20mapped-ff4d5e)
![SARIF](https://img.shields.io/badge/output-SARIF%20·%20STIX%202.1%20·%20YARA-5aa2ff)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

**Static taint analysis finds what a package _could_ do. A honeytoken sandbox proves what it _actually_ does.**<br>
SupplyTrace only calls a package **MALICIOUS** when it has runtime proof.

[Demo](#-demo) · [How it works](#-how-it-works) · [Results](#-results) · [Quick start](#-quick-start) · [Web console](#-web-console) · [CLI & CI](#-cli--ci) · [Limits](#-honest-limits)

</div>

---

## ✨ Highlights

<table>
<tr>
<td width="50%" valign="top">

### 🍯 Honeytoken detonation sandbox
Plants **unique fake credentials** (AWS keys, GitHub/PyPI/npm/OpenAI tokens, SSH key, honey hostname/username), then runs the package's install hook and import-time code. If a canary leaves the sandbox in **any encoding** (raw, URL, base64, base32, hex, reversed, or split across DNS queries), the theft is **proven**.

</td>
<td width="50%" valign="top">

### 🔬 AST taint analysis
Tracks **source → transform → sink** chains (env dumps, credential files → network, process, exec) with interprocedural summaries and **static deobfuscation** of `exec(base64.b64decode(...))` loaders. Calibrated to zero static false positives across 143 real libraries.

</td>
</tr>
<tr>
<td valign="top">

### 🔀 Release diffing
Compares two versions of a package and shows exactly what the new release introduced: verdict change, new behaviour, new IOCs, new ATT&CK techniques and a **code diff with the flagged files first**. Catches **compromised updates** of trusted packages.

</td>
<td valign="top">

### 🛰️ Threat-intel ready
Every malicious verdict produces **STIX 2.1** indicators, an IOC CSV, an **auto-generated YARA rule**, SARIF for GitHub code scanning, an **attack-chain graph** and a full MITRE ATT&CK mapping.

</td>
</tr>
</table>

---

## 🎬 Demo

<div align="center">
<img src="docs/demo.gif" alt="SupplyTrace web console demo" width="92%">
<br><sub>Detonating a base64 loader that steals AWS keys over HTTPS → release diff of a compromised update → one-click benchmark</sub>
</div>

<br>

```console
$ supplytrace scan tests/corpus/malicious/reqeusts
[MALICIOUS] reqeusts 2.31.1  risk=100/100  (1.6s)
   - Runtime proof from the sandbox: PROVEN credential exfiltration (honeytokens observed leaving).
   - Name resembles a popular package: 'reqeusts' vs 'requests' (edit-distance typo).
   CRITICAL ST-DYN-001   PROVEN credential exfiltration (honeytokens observed leaving)  [setup.py:9]
   CRITICAL ST-TAINT-001 Harvested secrets flow into a network sink  [setup.py:8]
   MEDIUM   ST-META-001  Possible typosquat of 'requests'
```

---

## 🎯 Why this problem

Supply-chain attacks hit package registries constantly: typosquats, install-hook credential stealers, base64 loaders, DNS exfiltration, hijacked maintainer accounts (MITRE ATT&CK **T1195.001**). A single `pip install` runs arbitrary code with the developer's, or the CI runner's, credentials.

Pattern-matching scanners fail in two directions:

| Problem | Why it happens | SupplyTrace's answer |
|---|---|---|
| **False positives** | Legit libraries use `exec`, `base64`, `os.environ`, `subprocess` all the time | High severity requires a *complete* taint chain; MALICIOUS requires *runtime proof* |
| **False negatives** | `getattr(importlib.import_module("o"+"s"), "en"+"viron")` defeats regex rules | The sandbox doesn't care how code is written, only what leaves the machine |

---

## 🧠 How it works

```mermaid
flowchart LR
  A["📦 Package<br/>PyPI · sdist · wheel · dir"] --> B["🛡️ Safe fetch<br/>JSON API, never pip-built<br/>traversal-safe extract"]
  B --> C["🔤 Metadata<br/>typosquat · combosquat"]
  B --> D["🔬 Static engine<br/>AST taint · summaries<br/>stage-2 deobfuscation"]
  B --> E
  subgraph E["🍯 Honeytoken detonation sandbox"]
    direction TB
    E1["Linux user + net + UTS namespaces"] --> E2["PEP 578 audit hook<br/>irremovable · frame attribution"]
    E2 --> E3["Protocol sinkhole<br/>fake DNS · TLS downgrade"]
    E3 --> E4["Canary matcher<br/>6 encodings · DNS reassembly"]
  end
  C & D & E --> F{"⚖️ Evidence gate"}
  F -->|runtime proof| M["🔴 MALICIOUS"]
  F -->|strong static, unconfirmed| S["🟡 SUSPICIOUS"]
  F -->|neither| K["🟢 CLEAN"]
  M & S & K --> O["📤 Console · SARIF · STIX · YARA · CI exit codes"]
```

<details>
<summary><b>Sandbox layers in detail</b></summary>

| Layer | Mechanism | Purpose |
|---|---|---|
| Kernel isolation | `unshare -rnu`: user, network and UTS namespaces, CPU and file-size rlimits | No route to the internet even if Python-level controls are bypassed |
| Audit hook | `sys.addaudithook` (PEP 578), which can't be removed once installed | Blocks process creation, listeners and real connections; records file access and dynamic `compile()` with **stack attribution** to package frames |
| Sinkhole | Fake `getaddrinfo`, connect redirection, TLS downgrade shim | Captures full plaintext payloads, including HTTPS bodies sent via `requests` / `urllib` |
| Dependency shims | Stand-ins for `setuptools` (runs custom `cmdclass` hooks) and `requests` | Python 3.12+ venvs ship without setuptools, so without this `setup.py` payloads would crash before running |
| Honeytokens | Unique per-run fake credentials, honey hostname and username | Any canary in traffic, DNS or child-process args = proof |

</details>

<details>
<summary><b>Verdict rules</b></summary>

| Verdict | Requires | Action |
|---|---|---|
| 🔴 **MALICIOUS** | Canary exfiltration, a download-and-execute spawn, or a shell-profile/autostart write, all observed at runtime | Block. Evidence attached. |
| 🟡 **SUSPICIOUS** | Strong static chain the sandbox couldn't confirm (time-bombs, environment checks, unexercised paths) | Human review, never auto-labelled malicious |
| 🟢 **CLEAN** | Neither | Low and medium signals are still reported as context |

</details>

---

## 📊 Results

### Labelled corpus
17 samples: 7 malicious simulations, 7 deliberately tricky benign packages (network at install, `exec` codegen, base64 assets, credential *parsing*, opt-in telemetry), and 3 **held-out** samples written *after* rule tuning.

| Layer | TP | FP | FN | Precision | Recall |
|---|:-:|:-:|:-:|:-:|:-:|
| Static only (SUSPICIOUS+) | 8 | 0 | 1 | **100%** | 89% |
| Full pipeline (SUSPICIOUS+) | 9 | 0 | 0 | **100%** | **100%** |
| Full pipeline, proven MALICIOUS | 8 | 0 | 1\* | **100%** | 89% |

<sub>\* The dormant time-bomb (`aws-cdk-utils`) is correctly held at <b>SUSPICIOUS</b>: static analysis found the chain, and the sandbox honestly couldn't trigger it.</sub>

> **Why two layers matter:** the held-out `numpyy` hides `os.environ` and `http.client` behind `importlib`/`getattr` string-building. Static analysis is blind to it, but the sandbox recovered the stolen canaries from a **reversed** payload.

### Real-world false-positive calibration
Static engine run over **143 installed libraries / 7,316 files** (pip, pytest, pandas, matplotlib, mypy, click, werkzeug, scikit-learn…):

| | Libraries marked SUSPICIOUS by static analysis |
|---|:-:|
| First version | 17 |
| After calibration | **0** |

Root causes were concrete and fixed in code: `env=os.environ.copy()` passed to subprocesses, Windows `powershell` clipboard helpers, and over-broad `.send()` matching in mypy's IPC.

---

## 🚀 Quick start

```bash
git clone https://github.com/yuvaraja26/supplytrace && cd supplytrace
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"          # Linux, Python 3.11+

python tests/build_corpus.py     # generate the defanged evaluation corpus
python -m pytest -q              # 21 tests
python benchmark.py              # precision / recall table
supplytrace serve                # web console → http://127.0.0.1:8787
```

> On Ubuntu 23.10+ / Kali, if the console shows *"audit hook only"*, enable unprivileged namespaces for full kernel isolation:<br>
> `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`

---

## 🖥️ Web console

| Dashboard | Scan view | Release diff |
|:-:|:-:|:-:|
| <img src="docs/dashboard.png" width="300"> | <img src="docs/scan-view.png" width="300"> | <img src="docs/release-diff.png" width="300"> |

| Feature | What it does |
|---|---|
| **Threat dashboard** | Verdict distribution, top ATT&CK techniques, intercepted credentials, live IOC feed, most-triggered rules |
| **Five ways to analyse** | Upload an archive · scan from PyPI · bulk-scan a `requirements.txt` · diff two releases · built-in demo lab |
| **Attack-chain graph** | Trigger → credential access → stage-2 execution → C2 → exfiltration, reconstructed from evidence |
| **Source viewer** | Offending lines with the hit highlighted, including statically decoded stage-2 payloads |
| **Threat intel** | IOC table, STIX 2.1 and CSV export, auto-generated YARA rule, SHA-256 file inventory |
| **Sandbox timeline** | Every attributed file, network, process and dynamic-code event, with canary hits highlighted |
| **Benchmark & dependency reports** | Live precision/recall over the corpus; worst-first risk report for bulk scans |
| **Persistent history** | SQLite-backed search, verdict filters and delete; survives restarts |
| **Quality of life** | Notifications when scans finish, shareable `#/job/<id>` links, shortcuts: `/` search · `j`/`k` navigate · `Esc` dashboard |

Zero dependencies (stdlib `http.server`), works offline. Hardened: localhost-only by default, CSRF origin checks, CSP and `X-Frame-Options`, path and spec validation, 80 MB upload cap, and every package-controlled string is escaped, because everything a scanned package outputs is attacker-controlled.

---

## ⌨️ CLI & CI

```bash
supplytrace scan pypi:somepackage==1.2.3 --html report.html --sarif out.sarif
supplytrace scan ./package.tar.gz --json out.json
supplytrace scan-reqs requirements.txt --fail-on suspicious    # CI gate
supplytrace serve --port 8787 --db ./history.db
```

| Exit code | Meaning |
|:-:|---|
| `0` | Clean |
| `1` | Suspicious (with `--fail-on suspicious`) |
| `2` | Malicious |
| `3` | Error |

A ready-to-use GitHub Actions dependency gate that uploads SARIF to code scanning is in [`.github/workflows/supplytrace.yml`](.github/workflows/supplytrace.yml).

---

## 🗂️ Project structure

```text
supplytrace/
├── static_analyzer.py   AST taint engine, deobfuscation, calibrated rules
├── sandbox.py           honeytokens, namespaces, phases, DNS reassembly
├── _wrapper.py          in-sandbox harness: audit hook + sinkhole + TLS shim + dependency shims
├── verdict.py           evidence correlation, 3-tier verdict, risk score
├── intel.py             IOCs, STIX 2.1, CSV, YARA generation, attack-chain reconstruction
├── diff.py              release diffing: behaviour, IOCs, techniques, unified code diff
├── typosquat.py         Damerau-Levenshtein, keyboard adjacency, combosquats
├── fetch.py             safe PyPI acquisition (never executes setup.py on the host)
├── report.py            JSON · SARIF 2.1.0 · HTML
├── store.py             SQLite scan history
├── web.py               console server: job queue + REST API
├── webui/index.html     single-page dashboard
└── cli.py               CLI + CI exit codes
tests/
├── build_corpus.py      defanged attack simulations, tricky benign and held-out samples
├── test_supplytrace.py  detection, encoding and false-positive tests
└── test_web.py          API, export, diff and security-guard tests
benchmark.py             precision / recall per layer
```

---

## ⚠️ Honest limits

- **No detector can promise zero false positives.** The design guarantee is narrower and checkable: every MALICIOUS verdict is backed by reproducible runtime evidence. The corpus is small, so read the numbers as a demonstration, not a guarantee.
- **Evasion is possible**: time-bombs, CI/sandbox detection, payloads that need a real network response. These land in SUSPICIOUS or are missed.
- **Native code**: C extensions and raw syscalls bypass Python audit hooks (the network namespace still contains them). Production use should add gVisor or Firecracker, seccomp, or eBPF tracing.
- **Missing dependencies**: payloads importing libraries other than the shimmed ones crash in the sandbox if those aren't installed. The report flags this instead of silently passing.
- **Python only** for now.

## 🛣️ Roadmap

- [ ] npm `postinstall` support
- [ ] eBPF syscall tracing for native-code payloads
- [ ] Anti-evasion: clock skew, fake CI environments, plausible stage-2 sinkhole responses
- [ ] Continuous monitoring of newly published PyPI releases
- [ ] Top-5000 typosquat reference list

---

## 🔒 Safety of the test corpus

The malicious samples are **defanged simulations** of public attack patterns. They target only RFC 5737 documentation IPs and reserved domains, contain no real payloads, and only ever see SupplyTrace's fake canary credentials inside the sandbox. The corpus is generated by `tests/build_corpus.py` and is not committed.

## 📄 License

[MIT](LICENSE)

<div align="center">
<br>

**Built by [Yuvaraja S](https://github.com/yuvaraja26)**<br>
<sub>B.Tech Computer Engineering (Cybersecurity) · Karunya Institute of Technology and Sciences</sub>

<sub>If this project is useful or interesting, a ⭐ helps others find it.</sub>

</div>
