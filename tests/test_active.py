from datetime import date, timedelta
from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from dast_agent.active import ActiveScanner
from dast_agent.audit import AuditLog
from dast_agent.config import Scope
from dast_agent.gateway import BUDGET, Gateway


def make_scope(**limits):
    return Scope.model_validate({
        "authorization": {"reference": "test", "expires": date.today() + timedelta(days=1)},
        "targets": [{"url": "http://app.test"}],
        "limits": {"requests_per_second": 100, **limits},
    })


@pytest.fixture
def scan(tmp_path):
    async def run(handler, endpoints, scope=None, **kw):
        def record(request):
            return handler(request)

        async def resolver(host, port):
            return ["127.0.0.1"]

        audit = AuditLog(tmp_path / f"run{len(list(tmp_path.iterdir()))}" / "audit.jsonl")
        gateway = Gateway(scope or make_scope(), audit, tmp_path / "STOP",
                          transport=httpx.MockTransport(record), resolver=resolver)
        scanner = ActiveScanner(gateway, **kw)
        await scanner.run("http://app.test/", endpoints)
        audit.close()
        return scanner, {s["id"]: s for s in scanner.summaries()}

    return run


def ep(path, params, **kw):
    return {"method": "GET", "path": path, "params": params, "samples": {},
            "status": 200, "fallback": False, **kw}


def q(request, name):
    return parse_qs(urlparse(str(request.url)).query).get(name, [""])[0]


async def test_error_based_sqli(scan):
    def handler(r):
        return httpx.Response(500, text="SQLITE_ERROR: near syntax") if "'" in q(r, "q") else httpx.Response(200, text="ok")

    scanner, s = await scan(handler, [ep("/search", ["q"])])
    assert s["sqli"]["status"] == "fail"
    assert "high" == s["sqli"]["examples"][0]["confidence"]
    assert s["xss-reflected"]["status"] == "pass"


async def test_boolean_based_sqli(scan):
    # The page lists an item only when the WHERE clause is true.
    def handler(r):
        v = q(r, "id")
        true = v == "1" or "1'='1" in v or "1=1" in v or "17=17" in v
        return httpx.Response(200, text="<div>Item: Widget</div>" if true else "<div>No results</div>")

    scanner, s = await scan(handler, [ep("/item", ["id"])])
    assert s["sqli"]["status"] == "fail"


async def test_no_false_positive_on_static_page(scan):
    def handler(r):
        return httpx.Response(200, text="<html><body>Welcome, always the same.</body></html>",
                              headers={"content-type": "text/html"})

    scanner, s = await scan(handler, [ep("/home", ["ref"])])
    assert all(s[k]["status"] == "pass" for k in ("sqli", "xss-reflected", "open-redirect", "path-traversal"))


async def test_reflected_xss(scan):
    def handler(r):
        return httpx.Response(200, text=f"<p>You searched for {q(r, 'term')}</p>",
                              headers={"content-type": "text/html"})

    scanner, s = await scan(handler, [ep("/s", ["term"])])
    assert s["xss-reflected"]["status"] == "fail"


async def test_xss_not_flagged_when_escaped(scan):
    def handler(r):
        safe = q(r, "term").replace("<", "&lt;")
        return httpx.Response(200, text=f"<p>{safe}</p>", headers={"content-type": "text/html"})

    scanner, s = await scan(handler, [ep("/s", ["term"])])
    assert s["xss-reflected"]["status"] == "pass"


async def test_open_redirect_only_for_redirect_params(scan):
    def handler(r):
        to = q(r, "to") or q(r, "other")
        if to.startswith("https://dast-redirect"):
            return httpx.Response(302, headers={"location": to})
        return httpx.Response(200, text="ok")

    scanner, s = await scan(handler, [ep("/go", ["to"]), ep("/x", ["other"])])
    assert s["open-redirect"]["status"] == "fail"
    assert "/go?to" in s["open-redirect"]["examples"][0]["url"]
    assert "other" not in s["open-redirect"]["examples"][0]["url"]  # not a redirect-like name


async def test_path_traversal(scan):
    def handler(r):
        if "etc/passwd" in q(r, "file") or "%2f" in q(r, "file").lower():
            return httpx.Response(200, text="root:x:0:0:root:/root:/bin/bash\n")
        return httpx.Response(200, text="ok")

    scanner, s = await scan(handler, [ep("/download", ["file"])])
    assert s["path-traversal"]["status"] == "fail"


async def test_skips_fallback_and_unfetched(scan):
    calls = []

    def handler(r):
        calls.append(r)
        return httpx.Response(200, text="ok")

    await scan(handler, [ep("/a", ["x"], fallback=True), ep("/b", ["y"], status=None), ep("/c", [])])
    assert not calls  # nothing worth testing


async def test_respects_budget(scan):
    def handler(r):
        return httpx.Response(500, text="SQLITE_ERROR") if "'" in str(r.url) else httpx.Response(200, text="ok")

    scanner, _ = await scan(handler, [ep(f"/p{i}", ["q"]) for i in range(10)], scope=make_scope(max_requests=4))
    assert scanner.halted == BUDGET


async def test_evidence_is_redacted(scan):
    def handler(r):
        if "'" in q(r, "q"):
            return httpx.Response(500, text="SQLITE_ERROR password=hunter2 in query")
        return httpx.Response(200, text="ok")

    scanner, s = await scan(handler, [ep("/s", ["q"])])
    assert "hunter2" not in str(s["sqli"]["examples"])


async def test_uses_sample_value_as_baseline(scan):
    seen = []

    def handler(r):
        seen.append(q(r, "cat"))
        return httpx.Response(200, text="ok")

    await scan(handler, [{"method": "GET", "path": "/list", "params": ["cat"],
                          "samples": {"cat": "books"}, "status": 200, "fallback": False}])
    assert any(v.startswith("books") for v in seen)  # payloads built on the observed value


async def test_ssti_detected(scan):
    def handler(r):
        v = q(r, "name")
        if "1337*1338" in v:  # unevaluated literal reflected -> not a hit
            return httpx.Response(200, text=f"Hello {v}")
        if v == str(1337 * 1338):  # server evaluated the template
            return httpx.Response(200, text=f"Hello {v}")
        return httpx.Response(200, text=f"Hello {v}")

    # Simulate real evaluation: echo the arithmetic result, never the literal expression.
    def evaluating(r):
        v = q(r, "name")
        out = v.replace("{{1337*1338}}", str(1337 * 1338)).replace("${1337*1338}", str(1337 * 1338))
        return httpx.Response(200, text=f"Hello {out}")

    scanner, s = await scan(evaluating, [ep("/greet", ["name"])])
    assert s["ssti"]["status"] == "fail"


async def test_ssti_not_flagged_when_echoed(scan):
    def handler(r):
        return httpx.Response(200, text=f"Hello {q(r, 'name')}")  # echoes literal, no evaluation

    scanner, s = await scan(handler, [ep("/greet", ["name"])])
    assert s["ssti"]["status"] == "pass"


async def test_ldap_error_detected(scan):
    def handler(r):
        if any(c in q(r, "u") for c in "*()"):
            return httpx.Response(500, text="javax.naming.directory.InvalidSearchFilterException: bad filter")
        return httpx.Response(200, text="ok")

    scanner, s = await scan(handler, [ep("/users", ["u"])])
    assert s["ldap"]["status"] == "fail"


async def test_crlf_header_injection_detected(scan):
    def handler(r):
        # A vulnerable app reflects the decoded newline into a real header.
        val = q(r, "url")
        headers = {}
        if "x-dast-inject" in val.lower():
            headers["x-dast-inject"] = "1"
        return httpx.Response(200, text="ok", headers=headers)

    scanner, s = await scan(handler, [ep("/go", ["url"])])
    assert s["crlf"]["status"] == "fail"


async def test_ssrf_metadata_detected(scan):
    def handler(r):
        if "169.254.169.254" in q(r, "url"):
            return httpx.Response(200, text='{"ami-id": "ami-123", "instance-id": "i-abc"}')
        return httpx.Response(200, text="ok")

    scanner, s = await scan(handler, [ep("/fetch", ["url"])])
    assert s["ssrf"]["status"] == "fail"


async def test_idor_neighbouring_record(scan):
    def handler(r):
        i = q(r, "id")
        # Same template, different record per id -> possible IDOR.
        return httpx.Response(200, text=f"<div class='profile'>User #{i} private notes here filler filler</div>")

    scanner, s = await scan(handler, [ep("/profile", ["id"], samples={"id": "10"})])
    assert s["idor"]["status"] == "fail"
    assert s["idor"]["examples"][0]["confidence"] == "low"


async def test_idor_not_flagged_on_identical_pages(scan):
    def handler(r):
        return httpx.Response(200, text="<div class='profile'>Same page for everyone, nothing private.</div>")

    scanner, s = await scan(handler, [ep("/p", ["id"], samples={"id": "5"})])
    assert s["idor"]["status"] == "pass"


async def test_new_checks_dont_false_positive_on_static_page(scan):
    def handler(r):
        return httpx.Response(200, text="<html><body>Welcome, always the same.</body></html>",
                              headers={"content-type": "text/html"})

    scanner, s = await scan(handler, [ep("/home", ["q"])])
    assert all(s[k]["status"] == "pass" for k in ("ssti", "ldap", "cmdi"))
