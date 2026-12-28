# Agentic DAST Scanner

An AI-assisted dynamic application security testing (DAST) tool for the web. It crawls
a target, runs passive and active security checks, and can drive a full pipeline of
specialist scanners or let a local language model plan and judge the tests — all behind
a single safety gateway and a live web console.

> ⚠️ **Authorised testing only.** Scan systems you own or have **written permission**
> to test. By default the scanner refuses any target that does not resolve to a
> loopback address; widening that boundary is a deliberate, explicit change.

---

## Highlights

- **Four scanning engines**, selectable per scan:
  - **Built-in** — fast, deterministic rule-based checks.
  - **LLM-driven** — a local model chooses what to test and judges the responses.
  - **Combined** — a pipeline of specialist tools (fingerprint → crawl → discovery →
    vulnerability scan → SQL injection → XSS), each result tool-verified.
  - **OWASP ZAP** — drives a local ZAP daemon (spider + active scan).
- **Policy gateway** — every request the scanner itself makes passes one enforced
  route: scope/DNS pinning to allowed networks, rate and request budgets, method
  approval, and a kill switch. A hash-chained JSONL **audit log** records every run.
- **Grey-box login** — supply a URL, credentials and a JavaScript login sequence that
  runs in a headless browser; the harvested session is reused for the scan.
- **Live console** — watch requests, discovered endpoints, check results, overall
  scan progress, and (for the model) a token-usage panel and a plain-English activity
  log of every decision, in real time.
- **Local-first** — the language model runs on your machine via Ollama; nothing leaves
  the host unless you explicitly configure a hosted provider.

---

## Minimum system requirements

| | Minimum | Recommended |
|---|---|---|
| OS | Windows 10/11 x64 | Windows 11 x64 |
| Python | 3.11 | 3.12+ |
| RAM | **8 GB** | 16 GB |
| Free disk | ~3 GB | 5 GB+ |
| GPU | none (CPU works) | 4 GB+ VRAM (speeds up the model) |

Notes:
- The **LLM engine** loads a ~2 GB model (default `qwen2.5:3b`), ~3–4 GB resident while
  active. Without a GPU it runs on CPU, just slower. If you only use the built-in or
  combined engines, you can skip the model entirely.
- Disk: model ≈ 2 GB, scanner components ≈ 0.4 GB, templates ≈ 0.1 GB, browser ≈ 0.15 GB.
- The external scanner components shipped for the Combined engine are **Windows x64**
  binaries. The project runs on Linux/macOS too if you fetch the equivalent binaries
  for your platform and point `tools.yaml` at them.
- **Optional:** [Ollama](https://ollama.com) for the LLM engine; a Java runtime (JRE 11+)
  only if you use the OWASP ZAP engine.

---

## Setup

### One command (Windows)

```powershell
git clone <your-repo-url> dast-agent
cd dast-agent
powershell -ExecutionPolicy Bypass -File scripts\setup.ps1
```

`setup.ps1` creates a virtual environment, installs the package and optional features,
installs a headless Chromium, pulls the local model (if Ollama is present), and
downloads the external scanner components into `tools/`.

### Manual

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -e ".[dev]"
.venv\Scripts\python -m pip install playwright zaproxy   # optional: browser login, ZAP engine
.venv\Scripts\python -m playwright install chromium       # optional: browser login
ollama pull qwen2.5:3b                                     # optional: LLM engine
powershell -ExecutionPolicy Bypass -File scripts\get-tools.ps1   # Combined-engine components
```

The scanner components are downloaded from their official releases rather than
committed to the repo (they are large and carry their own licences). See
[`tools/README.md`](tools/README.md) and [`NOTICES.md`](NOTICES.md).

---

## Quick start

Start the live console:

```powershell
.venv\Scripts\dast ui
```

Open **http://127.0.0.1:8765**, type a target URL, pick an engine, and press
**Start scan**. The console only answers on loopback and its actions require a
per-session token, so other web pages cannot drive it.

Or run headless from the CLI (built-in or LLM engine; the Combined and ZAP engines
run from the console):

```powershell
.venv\Scripts\dast crawl http://localhost:PORT --engine llm
```

Useful commands: `dast check` (validate config), `dast llm-ping` (test the model),
`dast zap` (start the ZAP daemon), `dast audit-verify <run>/audit.jsonl`,
`dast stop` / `dast resume` (kill switch).

---

## Grey-box login

For apps that log in via JavaScript, provide a login sequence (in the console's
**Login script** box, or `--login-script file.js`). It runs **inside the target page**
in a headless browser, with `email` and `password` in scope, and stores the session:

```js
// Generic example — adapt the endpoint and token handling to your target.
const r = await fetch('/api/login', {
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ username: email, password: password }),
});
const d = await r.json();
document.cookie = 'session=' + d.token;   // session cookie the app reads
return d.token;                            // returned value is reused as a Bearer token
```

The harvested cookies/token are replayed for the rest of the scan (and into the
Combined/ZAP engines) so testing is authenticated.

---

## Checks

**Passive** (read responses already received; send nothing extra): security headers
(CSP, HSTS, framing, nosniff, Referrer-Policy, Permissions-Policy), cookie flags,
permissive CORS, technology disclosure, exposed error details, directory listing.

**Active** (send crafted values to discovered parameters, through the gateway): SQL
injection, reflected XSS, open redirect, path traversal, OS command injection (time-
based), server-side template injection, CRLF/header injection, LDAP injection, SSRF,
and IDOR. Each hit is confirmed before it is reported; no destructive payloads are sent.
Toggle with **Active tests** / `--no-active`.

---

## Configuration

| File | Purpose |
|------|---------|
| `scope.yaml` | **Safety policy**: `allowed_networks` (the hard boundary), rate/request limits, auto-approved methods, optional target suggestions and seed URLs. |
| `llm.yaml` | Model roles (`planner`, `triage`), endpoints and the per-run token budget. Any OpenAI-compatible API works. |
| `tools.yaml` | Combined-engine stage toggles and limits; tool paths default to `./tools`. |
| `zap.yaml` | ZAP daemon host/port/API key and scan limits. |

The `allowed_networks` setting in `scope.yaml` is the safety boundary: a target is
only scanned if **every** IP it resolves to falls inside it. It ships as loopback only.

---

## Output

Each run writes to `runs/<timestamp>/`:

- `audit.jsonl` — hash-chained log of every request/response and model call.
- `inventory.json` — discovered pages and endpoints.
- `findings.json` — all findings with severity, evidence and verification status.
- `llm-activity.log` — plain-English log of the model's decisions (when the model is used).

---

## Practice target

`vulnlab/` is a small, self-contained, deliberately-vulnerable web app (SQL injection,
XSS, IDOR, open redirect, path traversal, simulated command injection, missing security
headers) for exercising the scanner. It binds to loopback only.

```powershell
.venv\Scripts\python vulnlab\app.py 5000   # then scan http://localhost:5000
```

**Do not expose it to any network.**

---

## Built-in vs LLM — how the engines compare

On the practice target, the engines are complementary:

- **Combined** returns fewer findings but each is **tool-verified** with the correct
  class and severity (e.g. a payload-confirmed SQL injection and XSS). High precision.
- **LLM-driven** casts wider and surfaces more candidate parameters, but findings are
  **the model's assessment (unverified)** and can be mislabelled — treat them as leads
  to confirm, not conclusions.

Run Combined for confirmation and the LLM for breadth; together they cover more than
either alone.

---

## Licence & disclaimer

This orchestration code is provided as-is. The external tools and the language model
it drives are separate projects under their own licences — see [`NOTICES.md`](NOTICES.md)
before any redistribution (note sqlmap is GPL-2.0). This tool is for **authorised
security testing and education only**; you are responsible for having permission to
test any target.
