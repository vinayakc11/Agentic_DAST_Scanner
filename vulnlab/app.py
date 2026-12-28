"""A small, DELIBERATELY VULNERABLE web app for testing the scanner locally.

DO NOT expose this to any network. It binds to 127.0.0.1 only and exists purely
so you can see how the scanner (and the LLM engine) behaves against known bugs.

Intentional vulnerabilities (each marked `# VULN:` below):
  - SQL injection in the login form  -> login bypass (CWE-89)
  - SQL injection in /search         -> error-based and boolean-based (CWE-89)
  - Reflected XSS in /search         -> q echoed unescaped (CWE-79)
  - Stored XSS in /comments          -> comments rendered unescaped (CWE-79)
  - IDOR + SQLi in /profile          -> any id returns any user (CWE-639 / CWE-89)
  - Open redirect in /go             -> url parameter (CWE-601)
  - Path traversal in /file          -> name parameter escapes the web root (CWE-22)
  - Simulated command injection in /ping (time-based, NO real shell) (CWE-78)
  - Missing security headers everywhere (CSP, X-Frame-Options, ...)
  - A post-auth reflected XSS on /dashboard, so authenticated scanning matters.

Run:  .venv/Scripts/python vulnlab/app.py        (serves http://127.0.0.1:5000)
Then scan http://localhost:5000 from the console. Grey-box login:
  username/email: admin     password: admin123
  login sequence (paste in the console's "Login script" box):
      const r = await fetch('/login', {method:'POST',
        headers:{'Content-Type':'application/json'},
        body: JSON.stringify({username: email, password})});
      const d = await r.json();
      document.cookie = 'session=\" + d.token;
      return d.token;
"""

import html
import secrets
import sqlite3
import time
from pathlib import Path
from urllib.parse import quote

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse

HERE = Path(__file__).resolve().parent
WEBROOT = HERE / "webroot"

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
_sessions: dict[str, str] = {}          # token -> username
_comments: list[str] = ["Welcome to the guestbook!"]


def db() -> sqlite3.Connection:
    """A fresh in-memory DB per request, re-seeded, so scans are repeatable."""
    conn = sqlite3.connect(":memory:")
    conn.executescript(
        """
        CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, email TEXT, secret TEXT);
        INSERT INTO users (id, username, password, email, secret) VALUES
          (1, 'admin', 'admin123', 'admin@vuln.lab', 'FLAG{admin_secret}'),
          (2, 'alice', 'password1', 'alice@vuln.lab', 'FLAG{alice_private_notes}'),
          (3, 'bob',   'hunter2',   'bob@vuln.lab',   'FLAG{bob_private_notes}');
        CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price TEXT);
        INSERT INTO products (name, price) VALUES
          ('Red Mug', '9.99'), ('Blue Hoodie', '39.00'),
          ('Sticker Pack', '3.50'), ('Laptop Bag', '59.00');
        """
    )
    return conn


def page(title: str, body: str) -> HTMLResponse:
    # VULN: no Content-Security-Policy / X-Frame-Options / nosniff headers are set.
    return HTMLResponse(
        f"<!doctype html><html><head><title>{title}</title></head><body>"
        f"<h1>{title}</h1><nav>"
        f"<a href=\"/\">home</a> · <a href=\"/search?q=mug\">search</a> · "
        f"<a href=\"/profile?id=1\">profile</a> · <a href=\"/comments\">guestbook</a> · "
        f"<a href=\"/go?url=/\">go</a> · <a href=\"/file?name=public.txt\">file</a> · "
        f"<a href=\"/ping?host=127.0.0.1\">ping</a> · <a href=\"/dashboard?note=hi\">dashboard</a> · "
        f"<a href=\"/login\">login</a></nav><hr>{body}</body></html>"
    )


def current_user(request: Request) -> str | None:
    return _sessions.get(request.cookies.get("session", ""))


@app.get("/", response_class=HTMLResponse)
def home() -> HTMLResponse:
    return page("Vulnerable Lab", "<p>A tiny deliberately-vulnerable app for scanner testing.</p>"
                "<form action=\"/search\"><input name=\"q\" placeholder=\"search products\">"
                "<button>Search</button></form>")


@app.get("/search", response_class=HTMLResponse)
def search(q: str = "") -> HTMLResponse:
    rows_html, error = "", ""
    conn = db()
    try:
        # VULN: SQL injection — q is concatenated straight into the query.
        cur = conn.execute(f"SELECT name, price FROM products WHERE name LIKE '%{q}%'")
        rows_html = "".join(f"<li>{html.escape(n)} — ${html.escape(p)}</li>" for n, p in cur.fetchall())
    except Exception as exc:  # VULN: the raw DB error is shown to the user (error-based SQLi)
        error = f"<p style=\"color:red\">Database error: {exc}</p>"
    finally:
        conn.close()
    # VULN: reflected XSS — q is echoed back without escaping.
    return page("Search", f"<p>You searched for: {q}</p>{error}<ul>{rows_html}</ul>"
                "<form action=\"/search\"><input name=\"q\"><button>Search</button></form>")


@app.get("/login", response_class=HTMLResponse)
def login_form() -> HTMLResponse:
    return page("Login", "<form method=\"post\" action=\"/login\">"
                "<input name=\"username\" placeholder=\"username\"> "
                "<input type=\"password\" name=\"password\" placeholder=\"password\"> "
                "<button>Log in</button></form><p>Try admin / admin123.</p>")


@app.post("/login")
async def login(request: Request):
    ctype = request.headers.get("content-type", "")
    if "application/json" in ctype:
        data = await request.json()
        username, password = str(data.get("username", "")), str(data.get("password", ""))
    else:
        form = await request.form()
        username, password = str(form.get("username", "")), str(form.get("password", ""))
    conn = db()
    try:
        # VULN: SQL injection — login bypass with  ' OR '1'='1' --
        cur = conn.execute(
            f"SELECT username FROM users WHERE username='{username}' AND password='{password}'")
        row = cur.fetchone()
    except Exception:
        row = None
    finally:
        conn.close()
    if not row:
        if "application/json" in ctype:
            return JSONResponse({"error": "invalid credentials"}, status_code=401)
        return page("Login", "<p style=\"color:red\">Invalid credentials.</p>")
    token = secrets.token_hex(16)
    _sessions[token] = row[0]
    if "application/json" in ctype:
        resp = JSONResponse({"token": token, "user": row[0]})
    else:
        resp = RedirectResponse("/dashboard", status_code=303)
    resp.set_cookie("session", token)  # VULN: no HttpOnly / SameSite / Secure flags
    return resp


@app.get("/dashboard", response_class=HTMLResponse)
def dashboard(request: Request, note: str = ""):
    user = current_user(request)
    if not user:
        return page("Dashboard", "<p>You are not logged in. <a href=\"/login\">Log in</a>.</p>")
    conn = db()
    secret = conn.execute(f"SELECT secret FROM users WHERE username='{user}'").fetchone()
    conn.close()
    # VULN: post-auth reflected XSS via ?note= (only reachable once authenticated).
    return page("Dashboard", f"<p>Welcome back, {html.escape(user)}.</p>"
                f"<p>Your secret: {secret[0] if secret else '?'}</p>"
                f"<p>Note: {note}</p>"
                "<form action=\"/dashboard\"><input name=\"note\" placeholder=\"leave a note\"><button>Save</button></form>")


@app.get("/profile", response_class=HTMLResponse)
def profile(id: str = "1") -> HTMLResponse:
    conn = db()
    try:
        # VULN: IDOR (any id returns any user) + SQL injection (id concatenated).
        cur = conn.execute(f"SELECT id, username, email, secret FROM users WHERE id={id}")
        rows = cur.fetchall()
    except Exception as exc:
        conn.close()
        return page("Profile", f"<p style=\"color:red\">Database error: {exc}</p>")
    conn.close()
    body = "".join(f"<li>#{i} {html.escape(u)} — {html.escape(e)} — <b>{html.escape(s)}</b></li>"
                   for i, u, e, s in rows) or "<li>no such user</li>"
    return page("Profile", f"<ul>{body}</ul>")


@app.get("/comments", response_class=HTMLResponse)
def comments() -> HTMLResponse:
    # VULN: stored XSS — comments are rendered without escaping.
    items = "".join(f"<li>{c}</li>" for c in _comments)
    return page("Guestbook", f"<ul>{items}</ul>"
                "<form method=\"post\" action=\"/comments\"><input name=\"text\" placeholder=\"your comment\">"
                "<button>Post</button></form>")


@app.post("/comments")
async def add_comment(request: Request):
    form = await request.form()
    _comments.append(str(form.get("text", "")))  # VULN: stored unescaped
    return RedirectResponse("/comments", status_code=303)


@app.get("/go")
def go(url: str = "/"):
    # VULN: open redirect — url is used as the Location with no validation.
    return RedirectResponse(url, status_code=302)


@app.get("/file")
def file(name: str = "public.txt"):
    # VULN: path traversal — name is joined to the web root with no sanitisation.
    try:
        target = WEBROOT / name
        return PlainTextResponse((WEBROOT / name).read_text(encoding="utf-8", errors="replace")
                                 if target.is_file() else open(WEBROOT.joinpath(name)).read())
    except Exception as exc:
        return PlainTextResponse(f"error: {exc}", status_code=404)


@app.get("/ping", response_class=HTMLResponse)
def ping(host: str = "127.0.0.1") -> HTMLResponse:
    # VULN (SIMULATED): command injection. This does NOT run a shell — it only
    # parses a `sleep N` out of the input and waits, so time-based detection fires
    # without any real code execution. Safe to run.
    delay = 0.0
    low = host.lower()
    for marker in ("sleep ", "timeout ", "ping -n "):
        if marker in low:
            try:
                delay = min(float(low.split(marker, 1)[1].split()[0]), 6)
            except (ValueError, IndexError):
                delay = 0.0
    if delay:
        time.sleep(delay)
    return page("Ping", f"<pre>PING {html.escape(host)}: 64 bytes, time={delay or 0.2}s</pre>")


if __name__ == "__main__":
    import sys

    port = int(sys.argv[1]) if len(sys.argv) > 1 else 5000
    print(f"Vulnerable lab on http://127.0.0.1:{port}  (loopback only — do NOT expose)")
    print(f"  quick XSS:  http://127.0.0.1:{port}/search?q={quote('<script>alert(1)</script>')}")
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")
