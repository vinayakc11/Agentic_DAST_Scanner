from datetime import date, timedelta

import httpx
import pytest

from dast_agent.authn import Authenticator
from dast_agent.audit import AuditLog
from dast_agent.config import Auth, Scope
from dast_agent.gateway import Gateway, PolicyViolation


def scope_with_auth(**auth):
    base = {"login_url": "http://app.test/rest/user/login", "email": "t@app.test", "password": "pw"}
    return Scope.model_validate({
        "authorization": {"reference": "test", "expires": date.today() + timedelta(days=1)},
        "targets": [{"url": "http://app.test"}],
        "limits": {"requests_per_second": 100},
        "auth": base | auth,
    })


@pytest.fixture
def setup(tmp_path):
    def build(handler):
        sent = []

        def record(request):
            sent.append(request)
            return handler(request)

        async def resolver(host, port):
            return ["127.0.0.1"]

        audit = AuditLog(tmp_path / f"r{len(list(tmp_path.iterdir()))}" / "audit.jsonl")
        gw = Gateway(scope_with_auth(), audit, tmp_path / "STOP",
                     transport=httpx.MockTransport(record), resolver=resolver)
        gw.sent = sent
        return gw, audit

    return build


def login_ok(request):
    body = request.content.decode()
    if request.url.path == "/rest/user/login" and '"pw"' in body and "OR" not in body:
        return httpx.Response(200, json={"authentication": {"token": "JWT123", "umail": "t@app.test"}})
    if "OR 1=1" in body or "'1'='1" in body:  # SQLi bypass succeeds
        return httpx.Response(200, json={"authentication": {"token": "BYPASS"}})
    return httpx.Response(401, json={"error": "Invalid email or password."})


async def test_login_attaches_bearer_to_same_origin(setup):
    gw, audit = setup(lambda r: login_ok(r) if r.url.path == "/rest/user/login"
                      else httpx.Response(200, text="data"))
    auth = Auth(login_url="http://app.test/rest/user/login", email="t@app.test", password="pw")
    assert await Authenticator(auth).login(gw) is True
    # a later in-scope GET now carries the token
    await gw.request("GET", "http://app.test/rest/user/whoami")
    assert gw.sent[-1].headers.get("authorization") == "Bearer JWT123"
    audit.close()


async def test_token_not_sent_to_other_origin(setup):
    # redirect off-origin must not leak the bearer token
    def handler(r):
        if r.url.path == "/rest/user/login":
            return login_ok(r)
        if r.headers["host"] == "app.test":
            return httpx.Response(302, headers={"location": "http://other.test/"})
        return httpx.Response(200, text="elsewhere")

    gw, audit = setup(handler)
    # other.test must be in scope for the request to be attempted at all
    gw.scope.targets.append(gw.scope.targets[0].model_copy(update={"url": "http://other.test"}))
    auth = Auth(login_url="http://app.test/rest/user/login", email="t@app.test", password="pw")
    await Authenticator(auth).login(gw)
    await gw.request("GET", "http://app.test/x", follow_redirects=True)
    off = [r for r in gw.sent if r.headers["host"] == "other.test"]
    assert off and "authorization" not in off[0].headers
    audit.close()


async def test_login_is_preauthorized_despite_post(setup):
    # POST normally needs approval (default deny), but the configured login is allowed.
    gw, audit = setup(login_ok)
    auth = Auth(login_url="http://app.test/rest/user/login", email="t@app.test", password="pw")
    assert await Authenticator(auth).login(gw) is True
    assert any(r.method == "POST" and r.url.path == "/rest/user/login" for r in gw.sent)
    audit.close()


async def test_other_post_still_blocked_after_preauthorize(setup):
    gw, audit = setup(login_ok)
    auth = Auth(login_url="http://app.test/rest/user/login", email="t@app.test", password="pw")
    await Authenticator(auth).login(gw)
    with pytest.raises(PolicyViolation, match="not approved"):
        await gw.request("POST", "http://app.test/api/Users", body=b"{}")
    audit.close()


async def test_detects_login_bypass(setup):
    gw, audit = setup(login_ok)
    auth = Auth(login_url="http://app.test/rest/user/login", email="t@app.test", password="pw")
    result = await Authenticator(auth).test_login_bypass(gw)
    assert result["id"] == "auth-bypass" and result["status"] == "fail"
    assert "OR 1=1" in result["examples"][0]["evidence"]
    audit.close()


async def test_no_bypass_when_login_is_safe(setup):
    # Any wrong password (including SQL text) is rejected.
    def safe(r):
        body = r.content.decode()
        ok = '"pw"' in body and "OR" not in body and "'1'='1" not in body
        return httpx.Response(200 if ok else 401, json={"authentication": {"token": "x"}} if ok else {"error": "no"})

    gw, audit = setup(safe)
    auth = Auth(login_url="http://app.test/rest/user/login", email="t@app.test", password="pw")
    result = await Authenticator(auth).test_login_bypass(gw)
    assert result["status"] == "pass" and result["failed"] == 0
    audit.close()


async def test_token_not_written_to_audit(setup):
    gw, audit = setup(lambda r: login_ok(r) if r.url.path == "/rest/user/login" else httpx.Response(200, text="ok"))
    auth = Auth(login_url="http://app.test/rest/user/login", email="t@app.test", password="pw")
    await Authenticator(auth).login(gw)
    await gw.request("GET", "http://app.test/whoami")
    audit.close()
    assert "JWT123" not in audit.path.read_text()
