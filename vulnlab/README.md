# Vulnerable lab (local only)

A tiny, **deliberately vulnerable** web app for exercising the scanner — especially
to see how the LLM engine performs against known bugs. It binds to `127.0.0.1` only.
**Never expose it to a network.**

## Run

```
.venv/Scripts/python vulnlab/app.py          # serves http://127.0.0.1:5000
.venv/Scripts/python vulnlab/app.py 5050      # or a custom port
```

## Scan it

In the console (`dast ui`), set **Target** = `http://localhost:5000`, pick an engine,
and Start. For **grey-box** (authenticated) scanning:

- **Email / username:** `admin`  **Password:** `admin123`
- **Login script** (paste into the console's *Login script* box):

```js
const r = await fetch('/login', {method:'POST',
  headers:{'Content-Type':'application/json'},
  body: JSON.stringify({username: email, password})});
const d = await r.json();
document.cookie = 'session=' + d.token;
return d.token;
```

## What's intentionally broken

| Endpoint | Vulnerability | CWE |
|---|---|---|
| `POST /login` | SQL injection → login bypass (`' OR '1'='1' --`) | 89 |
| `GET /search?q=` | Reflected XSS + error/boolean SQL injection | 79 / 89 |
| `GET /profile?id=` | IDOR (any id) + SQL injection | 639 / 89 |
| `GET /comments` | Stored XSS | 79 |
| `GET /go?url=` | Open redirect | 601 |
| `GET /file?name=` | Path traversal (`..\..\..\windows\win.ini`) | 22 |
| `GET /ping?host=` | Simulated, time-based command injection (no real shell) | 78 |
| `GET /dashboard?note=` | Post-auth reflected XSS (needs login) | 79 |
| everywhere | Missing security headers, insecure cookie | — |

Credentials: `admin/admin123`, `alice/password1`, `bob/hunter2`.
Each request re-seeds an in-memory SQLite DB, so scans are repeatable.
