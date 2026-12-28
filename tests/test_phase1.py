import json
import time
from datetime import date, timedelta

import httpx
import pytest
from pydantic import BaseModel, ValidationError

from dast_agent.audit import AuditLog, verify
from dast_agent.config import LLMConfig, Scope
from dast_agent.gateway import Gateway, PolicyViolation, TargetError
from dast_agent.llm import LLM, LLMError, untrusted
from dast_agent.redact import redact, redact_url

APP = "http://app.test:3000"


def make_scope(**changes):
    base = {
        "authorization": {"reference": "test", "expires": date.today() + timedelta(days=1)},
        "targets": [{"url": APP, "exclude_paths": ["/logout"]}, {"url": "http://api.test/v1"}],
        "limits": {"requests_per_second": 100},
    }
    return Scope.model_validate(base | changes)


@pytest.fixture
def audit(tmp_path):
    log = AuditLog(tmp_path / "run" / "audit.jsonl")
    yield log
    log.close()


@pytest.fixture
def make(tmp_path, audit):
    def build(handler=None, ips=("127.0.0.1",), scope=None, **kw):
        sent = []

        def record(request):
            sent.append(request)
            return handler(request) if handler else httpx.Response(200, text="ok")

        async def resolver(host, port):
            return list(ips)

        gw = Gateway(scope or make_scope(), audit, tmp_path / "STOP",
                     transport=httpx.MockTransport(record), resolver=resolver, **kw)
        gw.sent = sent
        return gw

    return build


async def blocked(gw, url, match, method="GET", **kw):
    before = len(gw.sent)
    with pytest.raises(PolicyViolation, match=match):
        await gw.request(method, url, **kw)
    assert len(gw.sent) == before


# --- gateway ---

async def test_allowed_request_is_pinned_to_checked_ip(make):
    gw = make(ips=("::1", "127.0.0.1"))
    assert (await gw.request("GET", APP + "/a?b=1")).text == "ok"
    request = gw.sent[0]
    assert request.url.host == "127.0.0.1"
    assert request.headers["host"] == "app.test:3000"
    assert request.extensions["sni_hostname"] == "app.test"


@pytest.mark.parametrize("url", [
    "http://evil.test:3000/", "http://app.test:3001/", "https://app.test:3000/", "http://app.test/",
    "http://app.test.evil.test:3000/", "file:///etc/passwd", "/relative", "",
])
async def test_other_origins_blocked(make, url):
    await blocked(make(), url, "origin is not in scope")


async def test_userinfo_blocked(make):
    await blocked(make(), "http://app.test:3000@evil.test/", "credentials")


@pytest.mark.parametrize("path", [
    "/logout", "/LOGOUT", "/logout/", "/logout?x=1", "//logout", "/a/../logout", "/%6cogout",
    "/%256cogout", "/a/%2e%2e/logout", "/a/..%5clogout", "/logout;x=1",
])
async def test_excluded_path_variants_blocked(make, path):
    await blocked(make(), APP + path, "excluded")


async def test_path_prefix(make):
    gw = make()
    await gw.request("GET", "http://api.test/v1/users")
    await blocked(gw, "http://api.test/v10", "path is not in scope")
    await blocked(gw, "http://api.test/v1/%2e%2e/admin", "path is not in scope")


async def test_similar_path_is_not_excluded(make):
    await make().request("GET", APP + "/logout-help")


async def test_any_bad_ip_blocks(make):
    await blocked(make(ips=("127.0.0.1", "169.254.169.254")), APP, "allowed_networks")
    await blocked(make(ips=()), APP, "resolve")


async def test_out_of_scope_redirect_blocked(make):
    gw = make(lambda r: httpx.Response(302, headers={"location": "http://evil.test/"}))
    assert (await gw.request("GET", APP)).status == 302
    with pytest.raises(PolicyViolation, match="origin"):
        await gw.request("GET", APP, follow_redirects=True)
    assert len(gw.sent) == 2


async def test_cross_origin_redirect_drops_credentials(make):
    def handler(r):
        if r.headers["host"] == "api.test":
            return httpx.Response(200)
        return httpx.Response(302, headers={"location": "http://api.test/v1/x"})

    gw = make(handler)
    await gw.request("GET", APP, headers={"X-Custom-Auth": "s"}, follow_redirects=True)
    assert "x-custom-auth" in gw.sent[0].headers
    assert "x-custom-auth" not in gw.sent[1].headers


async def test_redirect_loop_ends(make):
    gw = make(lambda r: httpx.Response(302, headers={"location": "/"}))
    with pytest.raises(TargetError, match="redirects"):
        await gw.request("GET", APP, follow_redirects=True)


async def test_state_change_needs_approval(make):
    await blocked(make(), APP, "not approved", method="POST")
    await blocked(make(), APP, "not approved", headers={"X-HTTP-Method-Override": "DELETE"})
    seen = []

    async def yes(request):
        seen.append(request)
        return True

    await make(approver=yes).request("post", APP, body=b"x")
    assert seen[0].method == "POST" and seen[0].body == b"x"


async def test_host_header_blocked(make):
    await blocked(make(), APP, "header", headers={"Host": "evil.test"})


async def test_budget_kill_switch_and_expiry(make, tmp_path):
    gw = make(scope=make_scope(limits={"max_requests": 1, "requests_per_second": 100}))
    await gw.request("GET", APP)
    await blocked(gw, APP, "budget")
    old = make(scope=make_scope(authorization={"reference": "test", "expires": date(2020, 1, 1)}))
    await blocked(old, APP, "expired")
    (tmp_path / "STOP").touch()
    await blocked(make(), APP, "kill switch")


async def test_kill_switch_during_approval(make, tmp_path):
    async def yes_but_stopped(_):
        (tmp_path / "STOP").touch()
        return True

    await blocked(make(approver=yes_but_stopped), APP, "kill switch", method="POST")


async def test_rate_limit(make):
    gw = make(scope=make_scope(limits={"requests_per_second": 10}))
    start = time.monotonic()
    for _ in range(4):
        await gw.request("GET", APP)
    assert time.monotonic() - start >= 0.25


async def test_response_is_capped(make):
    gw = make(lambda r: httpx.Response(200, content=b"x" * 50),
              scope=make_scope(limits={"max_response_bytes": 10, "requests_per_second": 100}))
    result = await gw.request("GET", APP)
    assert result.truncated and len(result.body) == 10


async def test_cookies_are_not_kept(make):
    gw = make(lambda r: httpx.Response(200, headers={"set-cookie": "sid=userA"}))
    for _ in range(2):
        await gw.request("GET", APP)
    assert "cookie" not in gw.sent[1].headers


async def test_audit_has_no_secrets(make, audit):
    gw = make()
    await gw.request("GET", APP + "/?token=hunter2", headers={"Cookie": "sid=hunter2"})
    await blocked(gw, "http://u:hunter2@evil.test/?api_key=hunter2", "credentials")
    text = audit.path.read_text()
    assert "hunter2" not in text and "request.denied" in text and "request.sent" in text


async def test_nothing_sent_if_audit_fails(make, audit):
    gw = make()
    audit.close()
    with pytest.raises(ValueError):
        await gw.request("GET", APP)
    assert not gw.sent


# --- audit, config, redaction ---

def test_audit_detects_tampering(audit):
    for i in range(3):
        audit.write("e", i=i)
    assert verify(audit.path) == 3
    lines = audit.path.read_text().splitlines()
    for bad in ([lines[0], lines[1].replace('"i": 1', '"i": 9'), lines[2]], [lines[0], lines[2]], ["junk"]):
        audit.path.write_text("\n".join(bad))
        with pytest.raises(ValueError, match="broken"):
            verify(audit.path)


def test_config_typo_rejected():
    with pytest.raises(ValidationError):
        make_scope(limits={"max_request": 5})


@pytest.mark.parametrize("text", [
    "Authorization: Bearer hunter2hunter2", '{"password": "hunter2"}', '{"user_token":"a\\"hunter2"}',
    "user=a&password=hunter2&x=1", "Cookie: a=1; sid=hunter2", "X-Api-Key: hunter2",
    "jwt eyJhbGciOi.eyJodW50.hunter2",
])
def test_redact(text):
    assert "hunter2" not in redact(text)


def test_redact_keeps_normal_text():
    assert redact("id=5&name=apple") == "id=5&name=apple"
    assert redact_url("http://a.test/x?id=5") == "http://a.test/x?id=5"


# --- LLM ---

class Answer(BaseModel):
    ok: bool


def make_llm(audit, tmp_path, replies, role=None, **config):
    calls = []

    def handler(request):
        calls.append(request)
        reply = replies[min(len(calls), len(replies)) - 1]
        if isinstance(reply, int):
            return httpx.Response(reply)
        return httpx.Response(200, json={"choices": [{"message": {"content": reply}}], "usage": {"total_tokens": 10}})

    triage = {"base_url": "http://localhost:11434/v1", "model": "m"} | (role or {})
    cfg = LLMConfig.model_validate({"roles": {"triage": triage}} | config)
    llm = LLM(cfg, audit, tmp_path / "STOP", transport=httpx.MockTransport(handler), retry_delay=0)
    return llm, calls


@pytest.mark.parametrize("reply", [
    '{"ok": true}', '<think>{"ok": false}</think>\n{"ok": true}', '```json\n{"ok": true}\n```',
])
async def test_llm_parses_open_model_output(audit, tmp_path, reply):
    llm, calls = make_llm(audit, tmp_path, [reply])
    assert (await llm.ask("triage", "s", "password=hunter2", Answer)).ok
    body = json.loads(calls[0].content)
    assert body["response_format"]["type"] == "json_schema"
    assert "hunter2" not in calls[0].content.decode()
    assert llm.tokens_used == 10


async def test_llm_repairs_then_gives_up(audit, tmp_path):
    llm, calls = make_llm(audit, tmp_path, ["nope", '{"ok": true}'])
    assert (await llm.ask("triage", "s", "u", Answer)).ok and len(calls) == 2
    llm, calls = make_llm(audit, tmp_path, ["nope"])
    with pytest.raises(LLMError, match="after 3 attempts"):
        await llm.ask("triage", "s", "u", Answer)


async def test_llm_retries_busy_server(audit, tmp_path):
    llm, calls = make_llm(audit, tmp_path, [503, '{"ok": true}'])
    assert (await llm.ask("triage", "s", "u", Answer)).ok and len(calls) == 2


async def test_llm_external_is_opt_in(audit, tmp_path, monkeypatch):
    role = {"base_url": "https://host.test/v1", "api_key_env": "K_TEST"}
    llm, calls = make_llm(audit, tmp_path, ['{"ok": true}'], role=role)
    with pytest.raises(LLMError, match="external"):
        await llm.ask("triage", "s", "u", Answer)
    assert not calls
    llm, calls = make_llm(audit, tmp_path, ['{"ok": true}'], role=role | {"allow_external": True})
    with pytest.raises(LLMError, match="not set"):
        await llm.ask("triage", "s", "u", Answer)
    monkeypatch.setenv("K_TEST", "abc")
    await llm.ask("triage", "s", "u", Answer)
    assert calls[0].headers["authorization"] == "Bearer abc"


async def test_llm_budget_and_kill_switch(audit, tmp_path):
    llm, calls = make_llm(audit, tmp_path, ['{"ok": true}'], max_total_tokens=100)
    with pytest.raises(LLMError, match="budget"):
        await llm.ask("triage", "s", "u", Answer)
    (tmp_path / "STOP").touch()
    with pytest.raises(LLMError, match="kill switch"):
        await llm.ask("triage", "s", "u", Answer)
    assert not calls


def test_untrusted_tag_is_random():
    assert untrusted("a") != untrusted("a")
