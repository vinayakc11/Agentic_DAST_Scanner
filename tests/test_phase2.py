import re
from datetime import date, timedelta

import httpx
import pytest
from fastapi.testclient import TestClient

from dast_agent.audit import AuditLog
from dast_agent.checks import CheckRunner
from dast_agent.config import Scope
from dast_agent.crawler import Crawler
from dast_agent.dashboard import create_app
from dast_agent.gateway import BUDGET, Gateway, Result
from dast_agent.monitor import parse_size

INDEX = """<html><head><script src="/main.js"></script><link rel="stylesheet" href="/s.css"></head><body>
<a href="/about">About</a> <a href="/logout">Log out</a> <a href="https://elsewhere.test/x">Other</a>
<a href="mailto:a@b.test">Mail</a> <img src="/logo.png"> <a href="#top">Top</a>
<form action="/login" method="post"><input name="email"><input name="password" type="password"></form>
<form action="/search"><input name="q"></form></body></html>"""

SITE = {
    "/": ("text/html", INDEX, 200, {}),
    "/about": ("text/html", '<a href="/about?tab=team">Team</a>', 200,
               {"content-security-policy": "default-src 'self'; frame-ancestors 'none'"}),
    "/main.js": ("application/javascript", 'fetch("/api/items");const a="/rest/user/whoami",b="/nothing";', 200, {}),
    "/api/items": ("application/json", "[]", 200, {"access-control-allow-origin": "*"}),
    "/robots.txt": ("text/plain", "User-agent: *\nDisallow: /secret\nDisallow: /*.bak$\n", 200, {}),
    "/secret": ("text/html", "Traceback (most recent call last): boom", 500, {}),
    "/search": ("text/html", "results", 200, {"set-cookie": "sid=1; Path=/"}),
}


def site(request: httpx.Request) -> httpx.Response:
    ctype, body, status, headers = SITE.get(request.url.path, ("text/html", INDEX, 200, {}))  # SPA fallback
    return httpx.Response(status, text=body, headers={"content-type": ctype, "x-powered-by": "Express", **headers})


def make_scope(**limits):
    return Scope.model_validate({
        "authorization": {"reference": "test", "expires": date.today() + timedelta(days=1)},
        "targets": [{"url": "http://app.test", "exclude_paths": ["/logout"]}],
        "limits": {"requests_per_second": 100, **limits},
    })


@pytest.fixture
def crawl(tmp_path):
    async def run(scope=None, **kw):
        sent, events = [], []

        def record(request):
            sent.append(request)
            return site(request)

        async def resolver(host, port):
            return ["127.0.0.1"]

        audit = AuditLog(tmp_path / f"run{len(list(tmp_path.iterdir()))}" / "audit.jsonl")
        gateway = Gateway(scope or make_scope(), audit, tmp_path / "STOP", transport=httpx.MockTransport(record),
                          resolver=resolver, observer=events.append)
        crawler = Crawler(gateway, events.append, **kw)
        inventory = await crawler.run("http://app.test/")
        audit.close()
        return crawler, inventory, sent, events

    return run


async def test_crawl_maps_the_site(crawl):
    crawler, inventory, sent, events = await crawl()
    endpoints = {(e["method"], e["path"]): e for e in inventory["endpoints"]}
    for key in [("GET", "/about"), ("GET", "/api/items"), ("GET", "/secret"), ("GET", "/rest/user/whoami")]:
        assert key in endpoints, key
    assert endpoints[("POST", "/login")]["params"] == ["email", "password"]
    assert endpoints[("GET", "/search")]["params"] == ["q"]
    assert endpoints[("GET", "/about")]["params"] == ["tab"]
    assert endpoints[("GET", "/nothing")]["fallback"] is True
    assert endpoints[("GET", "/")]["fallback"] is False
    assert inventory["external_hosts"] == ["https://elsewhere.test"]
    assert [b["url"] for b in inventory["blocked"]] == ["http://app.test/logout"]

    paths = [r.url.path for r in sent]
    assert all(r.method == "GET" for r in sent)  # forms are recorded, never submitted
    assert "/logo.png" not in paths and "/s.css" not in paths and "/login" not in paths
    assert any(e["type"] == "request" and e["outcome"] == "blocked" for e in events)
    assert any(e["type"] == "endpoint" for e in events) and any(e["type"] == "page" for e in events)


async def test_crawl_checks(crawl):
    crawler, *_ = await crawl()
    checks = {c["id"]: c for c in crawler.checks.summaries()}
    assert checks["cors"]["status"] == "fail"
    assert checks["error-leak"]["status"] == "fail"
    assert checks["disclosure"]["status"] == "fail"
    assert checks["cookies"]["status"] == "fail" and "HttpOnly" in checks["cookies"]["examples"][0]["evidence"]
    assert checks["hsts"]["status"] == "waiting"  # only applies to HTTPS
    assert checks["csp"]["failed"] >= 1
    assert "http://app.test/about" not in [x["url"] for x in checks["csp"]["examples"]]


async def test_crawl_respects_page_limit(crawl):
    _, inventory, *_ = await crawl(max_pages=3)
    assert len(inventory["pages"]) <= 3


async def test_crawl_halts_on_budget(crawl):
    crawler, inventory, sent, _ = await crawl(scope=make_scope(max_requests=3))
    assert crawler.halted == BUDGET and inventory["halted"] == BUDGET
    assert len(sent) == 3


def result(headers, body="", status=200, url="https://app.test/"):
    return Result(url, status, httpx.Headers(headers), body.encode(), False, 0.0)


def test_secure_page_passes_header_checks():
    runner = CheckRunner()
    runner.run(result({
        "content-type": "text/html", "content-security-policy": "default-src 'self'",
        "x-frame-options": "DENY", "x-content-type-options": "nosniff",
        "strict-transport-security": "max-age=31536000", "set-cookie": "a=1; Secure; HttpOnly; SameSite=Lax",
        "referrer-policy": "no-referrer", "permissions-policy": "geolocation=()",
    }, "<p>ok</p>"))
    assert {c["id"]: c["status"] for c in runner.summaries()} == {
        "csp": "pass", "clickjacking": "pass", "nosniff": "pass", "hsts": "pass", "cookies": "pass",
        "cors": "waiting", "disclosure": "pass", "error-leak": "pass", "listing": "pass",
        "referrer-policy": "pass", "permissions-policy": "pass",
    }


def test_listing_and_secrets_in_evidence():
    runner = CheckRunner()
    runner.run(result({"content-type": "text/html"}, "<title>listing directory /ftp</title>"))
    runner.run(result({"content-type": "text/html"}, "x" * 50 + " SQLITE_ERROR near password=hunter2", 500,
                      url="https://app.test/q?token=hunter2"))
    checks = {c["id"]: c for c in runner.summaries()}
    assert checks["listing"]["status"] == "fail"
    assert checks["error-leak"]["status"] == "fail"
    assert "hunter2" not in str(checks)


def test_parse_size():
    assert parse_size("108.5MiB ") == 108.5
    assert parse_size("1.5GiB") == 1536.0
    assert parse_size("junk") is None


@pytest.fixture
def console(tmp_path):
    scope = tmp_path / "scope.yaml"
    scope.write_text(
        f"authorization: {{reference: test, expires: {date.today() + timedelta(days=1)}}}\n"
        "targets: [{url: 'http://app.test'}]\n", encoding="utf-8")
    with TestClient(create_app(scope, 8765, monitor=False, extra_hosts=("testserver",))) as client:
        token = re.search(r'TOKEN = "([^"]+)"', client.get("/").text).group(1)
        yield client, token


def test_console_guards(console):
    client, token = console
    page = client.get("/")
    assert "frame-ancestors 'none'" in page.headers["content-security-policy"]
    assert client.get("/", headers={"host": "evil.test"}).status_code == 403
    assert client.get("/api/state", headers={"host": "evil.test:8765"}).status_code == 403
    assert client.post("/api/scan", json={"target": "http://app.test"}).status_code == 403
    assert client.post("/api/scan", json={"target": "http://app.test"},
                       headers={"x-dast-token": "wrong"}).status_code == 403
    bad = client.post("/api/scan", json={"target": "http://other.test"}, headers={"x-dast-token": token})
    assert bad.status_code == 400


def test_console_state_and_kill_switch(console):
    client, token = console
    state = client.get("/api/state").json()
    assert state["targets"] == ["http://app.test"] and state["status"] == "idle"
    assert len(state["checks"]) == 21  # 11 passive + 10 active
    assert client.post("/api/kill", headers={"x-dast-token": token}).json()["kill_switch"] is True
    refused = client.post("/api/scan", json={"target": "http://app.test"}, headers={"x-dast-token": token})
    assert refused.status_code == 409
    assert client.post("/api/resume", headers={"x-dast-token": token}).json()["kill_switch"] is False
