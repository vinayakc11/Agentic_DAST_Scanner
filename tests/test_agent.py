import json
from datetime import date, timedelta

import httpx
import pytest

from dast_agent.agent import LLMScanner
from dast_agent.audit import AuditLog
from dast_agent.config import LLMConfig, Scope
from dast_agent.gateway import Gateway
from dast_agent.llm import LLM


def make_scope():
    return Scope.model_validate({
        "authorization": {"reference": "test", "expires": date.today() + timedelta(days=1)},
        "targets": [{"url": "http://app.test"}],
        "limits": {"requests_per_second": 100},
    })


@pytest.fixture
def harness(tmp_path):
    def build(target_handler, llm_replies):
        http_calls = []

        def target(request):
            http_calls.append(request)
            return target_handler(request)

        llm_calls = []

        def llm_handler(request):
            body = json.loads(request.content)
            llm_calls.append(body)
            reply = llm_replies[min(len(llm_calls), len(llm_replies)) - 1]
            return httpx.Response(200, json={"choices": [{"message": {"content": reply}}],
                                             "usage": {"total_tokens": 20}})

        async def resolver(host, port):
            return ["127.0.0.1"]

        audit = AuditLog(tmp_path / f"r{len(list(tmp_path.iterdir()))}" / "audit.jsonl")
        gw = Gateway(make_scope(), audit, tmp_path / "STOP",
                     transport=httpx.MockTransport(target), resolver=resolver)
        cfg = LLMConfig.model_validate({"roles": {
            "planner": {"base_url": "http://localhost:11434/v1", "model": "m"},
            "triage": {"base_url": "http://localhost:11434/v1", "model": "m"}}})
        llm = LLM(cfg, audit, tmp_path / "STOP", transport=httpx.MockTransport(llm_handler), retry_delay=0)
        return LLMScanner(llm, gw, emit=lambda e: None), http_calls, llm_calls, audit

    return build


EP = [{"method": "GET", "path": "/search", "params": ["q"], "samples": {"q": "apple"},
       "status": 200, "fallback": False, "content_type": "application/json"}]


async def test_llm_plans_executes_and_records_finding(harness):
    plan = json.dumps({"actions": [{"target": 0, "param": "q", "attack": "sqli", "payloads": ["'"], "why": "quote"}]})
    verdict = json.dumps({"verdicts": [{"index": 0, "vulnerable": True, "vuln_type": "SQL injection",
                                        "severity": "critical", "confidence": "high", "explanation": "DB error seen"}]})
    scanner, http_calls, llm_calls, audit = harness(
        lambda r: httpx.Response(500, text="SQLITE_ERROR") if "'" in str(r.url) else httpx.Response(200, text="ok"),
        [plan, verdict, '{"actions": []}'])
    await scanner.run("http://app.test/", EP)
    audit.close()

    summaries = scanner.summaries()
    assert summaries and summaries[0]["kind"] == "llm" and summaries[0]["verified"] is False
    assert summaries[0]["status"] == "fail" and "LLM-assessed" in summaries[0]["name"]
    assert any("%27" in str(c.url) for c in http_calls)  # the planned payload (') was sent, url-encoded
    assert llm_calls[0]["messages"][1]["content"].count("<UNTRUSTED") == 1  # endpoint list fenced


async def test_llm_verdict_not_vulnerable_records_nothing(harness):
    plan = json.dumps({"actions": [{"target": 0, "param": "q", "attack": "xss", "payloads": ["<x>"]}]})
    verdict = json.dumps({"verdicts": [{"index": 0, "vulnerable": False, "confidence": "low"}]})
    scanner, http_calls, _, audit = harness(lambda r: httpx.Response(200, text="safe"), [plan, verdict, '{"actions": []}'])
    await scanner.run("http://app.test/", EP)
    audit.close()
    assert scanner.summaries() == []


async def test_llm_ignores_out_of_list_targets(harness):
    plan = json.dumps({"actions": [{"target": 99, "param": "q", "attack": "sqli", "payloads": ["'"]}]})
    scanner, http_calls, _, audit = harness(lambda r: httpx.Response(200, text="ok"), [plan, '{"actions": []}'])
    await scanner.run("http://app.test/", EP)
    audit.close()
    assert scanner.summaries() == [] and not http_calls  # invalid index -> no probe sent


async def test_llm_skips_when_no_testable_endpoints(harness):
    scanner, http_calls, llm_calls, audit = harness(lambda r: httpx.Response(200), ['{"actions": []}'])
    await scanner.run("http://app.test/", [{"method": "GET", "path": "/", "params": [], "samples": {},
                                            "status": 200, "fallback": False, "content_type": "text/html"}])
    audit.close()
    assert not llm_calls and not http_calls  # nothing to plan against


async def test_llm_probes_go_through_gateway_scope(harness):
    # The planner cannot reach out of scope: the gateway still blocks it.
    plan = json.dumps({"actions": [{"target": 0, "param": "q", "attack": "sqli", "payloads": ["'"]}]})
    verdict = json.dumps({"verdicts": [{"index": 0, "vulnerable": False}]})
    scanner, http_calls, _, audit = harness(lambda r: httpx.Response(200, text="ok"), [plan, verdict, '{"actions": []}'])
    await scanner.run("http://app.test/", EP)
    audit.close()
    assert all(c.url.host == "127.0.0.1" and c.headers["host"] == "app.test" for c in http_calls)
