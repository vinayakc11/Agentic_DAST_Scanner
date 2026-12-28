"""LLM-driven scanning: the model chooses what to test and judges the results.

Unlike active.py (fixed rules), here the LLM is the decision-maker. It picks
endpoints, attack types and payloads in rounds, then rules on the responses.
The probes are still sent through the gateway (scope, rate and budget enforced
in code), but the verdicts are the model's opinion, not deterministic proof, so
every finding is labelled "LLM-assessed (unverified)".

Every decision the model makes is streamed to the console as "agent" events so
you can watch what it tests and why.
"""

from collections.abc import Callable
from typing import Any, Literal
from urllib.parse import urlencode

import httpx
from pydantic import BaseModel, Field

from .gateway import HALT_REASONS, Gateway, PolicyViolation, Result, TargetError
from .llm import LLM, LLMError, untrusted
from .redact import redact, redact_url

Emit = Callable[[dict[str, Any]], None]

MAX_ENDPOINTS = 40     # endpoints shown to the planner
PLAN_BATCH = 12        # tests the planner proposes per round
JUDGE_CHUNK = 6        # tests judged in one model call (keeps within context)
MAX_PAYLOADS = 4       # payloads per test
MAX_ROUNDS = 25        # safety cap on planning rounds
_SNIPPET = 160         # chars of each response body shown back to the model

_ATTACKS = ("sqli", "xss", "open-redirect", "path-traversal", "idor", "cmdi", "ssti",
            "crlf", "ldap", "ssrf", "other")

_PLANNER_SYSTEM = (
    "You are the planner for a web security scanner testing an application the user is authorised to test. "
    "Given a list of endpoints with their parameters, choose the most promising tests to run. "
    "For each test pick one endpoint (by index), one parameter, an attack type, 1-4 concrete payload strings, "
    f"and a short reason. Attack types: {', '.join(_ATTACKS)}. Only use endpoints from the list."
)
_JUDGE_SYSTEM = (
    "You are the analyst for a web security scanner. For each test you get the baseline response and the "
    "responses to injected payloads. Decide whether the parameter is vulnerable, based only on this evidence. "
    "A database error, a reflected unescaped payload, an external redirect, or a leaked system file is strong "
    "evidence; identical-looking responses are not. Return one verdict per test index. Do not invent issues."
)


class Action(BaseModel):
    target: int = Field(ge=0)
    param: str
    attack: Literal["sqli", "xss", "open-redirect", "path-traversal", "idor", "cmdi", "ssti",
                    "crlf", "ldap", "ssrf", "other"]
    payloads: list[str] = Field(min_length=1, max_length=MAX_PAYLOADS)
    why: str = Field(default="", max_length=300)


class Plan(BaseModel):
    actions: list[Action] = Field(default_factory=list, max_length=PLAN_BATCH)


class Verdict(BaseModel):
    index: int = Field(ge=0)
    vulnerable: bool
    vuln_type: str = Field(default="", max_length=40)
    severity: Literal["critical", "high", "medium", "low", "info"] = "medium"
    confidence: Literal["high", "medium", "low"] = "low"
    explanation: str = Field(default="", max_length=400)


class Verdicts(BaseModel):
    verdicts: list[Verdict] = Field(default_factory=list)


def _base_value(name: str, sample: str | None) -> str:
    return sample or "1"


def _chunks(items: list, size: int):
    for i in range(0, len(items), size):
        yield items[i:i + size]


class LLMScanner:
    def __init__(self, llm: LLM, gateway: Gateway, emit: Emit = lambda _: None, *,
                 role: str = "planner", max_tests: int = 100) -> None:
        self.llm = llm
        self.gateway = gateway
        self.emit = emit
        self.role = role
        self.max_tests = max_tests
        self.halted: str | None = None
        self._base = ""
        self._findings: dict[str, dict[str, Any]] = {}
        self._executed = 0

    def _agent(self, phase: str, **data: Any) -> None:
        self.emit({"type": "agent", "phase": phase, **data})

    async def run(self, base: str, endpoints: list[dict[str, Any]]) -> None:
        self._base = base
        testable = [e for e in endpoints
                    if e["method"] == "GET" and e["params"] and not e.get("fallback") and e["status"] is not None]
        if not testable:
            self._agent("note", message="No testable endpoints (GET with parameters) were found.")
            return
        self._agent("note", message=f"LLM engine on. Target: {self.max_tests} tests. "
                    "Findings are the model's assessment, not code-verified.")
        catalogue = testable[:MAX_ENDPOINTS]
        listing = "\n".join(
            f"{i}: {e['method']} {redact(e['path'])} params={e['params']} type={e['content_type'] or '?'}"
            for i, e in enumerate(catalogue))
        tried: set[tuple[int, str, str]] = set()

        for rnd in range(1, MAX_ROUNDS + 1):
            if self.halted or self._executed >= self.max_tests:
                break
            want = min(PLAN_BATCH, self.max_tests - self._executed)
            plan = await self._plan(listing, rnd, tried, want)
            if plan is None:
                break
            self._agent("plan", round=rnd, actions=[
                {"path": redact_url(catalogue[a.target]["path"]) if 0 <= a.target < len(catalogue) else "?",
                 "param": a.param, "attack": a.attack, "why": redact(a.why)}
                for a in plan.actions])
            pending = []
            before = self._executed
            for action in plan.actions:
                if self.halted or self._executed >= self.max_tests:
                    break
                if not (0 <= action.target < len(catalogue)) or action.param not in catalogue[action.target]["params"]:
                    continue
                key = (action.target, action.param, action.attack)
                if key in tried:
                    continue
                tried.add(key)
                endpoint = catalogue[action.target]
                probes = await self._probe(endpoint, action)
                if probes is None:
                    continue
                self._executed += 1
                self._agent("test", n=self._executed, total=self.max_tests, path=redact_url(endpoint["path"]),
                            param=action.param, attack=action.attack, why=redact(action.why),
                            payloads=len(action.payloads))
                pending.append((endpoint, action, probes))
            for chunk in _chunks(pending, JUDGE_CHUNK):
                await self._judge(chunk)
            if self._executed == before:
                # The model only proposed tests already run: the distinct attack surface is exhausted.
                self._agent("note", message="No new tests to run \u2014 the discovered attack surface is covered. "
                            "Crawl more pages or add seed URLs to test more.")
                break
        self._agent("done", executed=self._executed, findings=len(self._findings))

    async def _plan(self, listing: str, rnd: int, tried: set, want: int) -> Plan | None:
        done = "" if not tried else f"\n\nAlready tested, pick different combinations: {sorted(tried)[:60]}"
        user = (f"Endpoints:\n{untrusted(listing)}\n\nPropose up to {want} new tests as JSON.{done}")
        self._agent("planning", round=rnd)
        try:
            plan = await self.llm.ask(self.role, _PLANNER_SYSTEM, user, Plan,
                                      context=f"plan round {rnd}")
        except LLMError as exc:
            self.halted = self.halted or "llm"
            self._agent("note", message=f"Planner stopped: {exc}")
            return None
        return plan

    def _url(self, endpoint: dict, inject: str, value: str) -> str:
        query = {p: (value if p == inject else _base_value(p, endpoint.get("samples", {}).get(p)))
                 for p in endpoint["params"]}
        return str(httpx.URL(self._base).join(endpoint["path"]).copy_with(query=urlencode(query).encode("ascii")))

    async def _get(self, url: str) -> Result | None:
        if self.halted:
            return None
        try:
            return await self.gateway.request("GET", url)
        except PolicyViolation as exc:
            if str(exc) in HALT_REASONS and not self.halted:
                self.halted = str(exc)
                self._agent("note", message=f"Halted: {exc}")
        except TargetError:
            pass
        return None

    async def _probe(self, endpoint: dict, action: Action) -> list | None:
        base_val = _base_value(action.param, endpoint.get("samples", {}).get(action.param))
        baseline = await self._get(self._url(endpoint, action.param, base_val))
        if baseline is None:
            return None
        probes = [(base_val, "baseline", baseline)]
        for payload in action.payloads[:MAX_PAYLOADS]:
            r = await self._get(self._url(endpoint, action.param, base_val + payload))
            if r is not None:
                probes.append((payload, "payload", r))
        return probes if len(probes) > 1 else None

    async def _judge(self, chunk: list) -> None:
        def describe(label: str, r: Result) -> str:
            body = redact(r.text[:_SNIPPET]).replace("\n", " ")
            return f"[{label}] status={r.status} len={len(r.body)} ms={round(r.elapsed * 1000)} body={body}"

        blocks = []
        for i, (endpoint, action, probes) in enumerate(chunk):
            lines = [describe("baseline" if kind == "baseline" else f"payload {p!r}", r) for p, kind, r in probes]
            blocks.append(f"Test {i}: {action.attack} on '{action.param}' of {redact(endpoint['path'])}\n"
                          + "\n".join(lines))
        user = (f"Judge these {len(chunk)} tests. Return one verdict per index 0..{len(chunk) - 1}.\n\n"
                + untrusted("\n\n".join(blocks)))
        try:
            result = await self.llm.ask("triage", _JUDGE_SYSTEM, user, Verdicts,
                                        context=f"judge {len(chunk)} test(s)")
        except LLMError as exc:
            self.halted = self.halted or "llm"
            self._agent("note", message=f"Judge stopped: {exc}")
            return
        by_index = {v.index: v for v in result.verdicts}
        for i, (endpoint, action, _) in enumerate(chunk):
            verdict = by_index.get(i)
            if verdict is None:
                continue
            self._agent("verdict", path=redact_url(endpoint["path"]), param=action.param, attack=action.attack,
                        vulnerable=verdict.vulnerable, confidence=verdict.confidence,
                        explanation=redact(verdict.explanation))
            if verdict.vulnerable:
                self._record(endpoint, action, verdict)

    def _record(self, endpoint: dict, action: Action, verdict: Verdict) -> None:
        vuln = (verdict.vuln_type or action.attack).strip().lower().replace(" ", "-")[:40] or "issue"
        check_id = f"llm-{vuln}"
        finding = self._findings.setdefault(check_id, {
            "id": check_id, "name": f"{verdict.vuln_type or action.attack} (LLM-assessed)",
            "severity": verdict.severity, "kind": "llm", "verified": False,
            "description": "Flagged by the local LLM from the response evidence. Not confirmed by code \u2014 review it.",
            "tested": 0, "failed": 0, "status": "fail", "examples": [],
        })
        finding["failed"] += 1
        finding["tested"] += 1
        where = f"{endpoint['path']}?{action.param}"
        if len(finding["examples"]) < 20:
            finding["examples"].append({
                "url": redact_url(where),
                "evidence": redact(verdict.explanation or f"{action.attack} suspected")[:200],
                "confidence": verdict.confidence,
            })
        self.emit({"type": "log", "level": "finding",
                   "message": f"LLM flagged {verdict.vuln_type or action.attack} on {action.param} "
                              f"({verdict.confidence} confidence)"})
        self.emit({"type": "check", "check": finding})

    def summaries(self) -> list[dict[str, Any]]:
        return list(self._findings.values())
