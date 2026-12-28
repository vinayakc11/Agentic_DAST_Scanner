"""Active checks: they send crafted values to find injection flaws.

Unlike the passive checks, these put payloads into parameters. They go through
the gateway (GET only, in scope, rate limited, under the request budget), send
no destructive payloads, and confirm a hit before reporting it.
"""

import re
import secrets
from collections.abc import Callable
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from typing import Any
from urllib.parse import urlencode

import httpx

from .gateway import HALT_REASONS, Gateway, PolicyViolation, Result, TargetError
from .redact import redact, redact_url

Emit = Callable[[dict[str, Any]], None]
MAX_EXAMPLES = 20
_BODY_CAP = 20000  # characters compared for boolean-based detection

# Database errors that reaching code should never return to a user.
SQL_ERRORS = re.compile(
    r"SQL syntax.*MySQL|valid MySQL result|MySqlException|com\.mysql\.jdbc"
    r"|SQLITE_ERROR|sqlite3\.OperationalError|SQLiteException"
    r"|PG::\w*Error|PostgreSQL.*ERROR|psql:|org\.postgresql"
    r"|ORA-\d{5}|Oracle error|quoted string not properly terminated"
    r"|Microsoft SQL Server|ODBC SQL Server Driver|Unclosed quotation mark"
    r"|SequelizeDatabaseError|SQLException|Syntax error.*query expression",
    re.I,
)
_PASSWD = re.compile(r"root:.*?:0:0:")  # /etc/passwd
_WIN_INI = re.compile(r"\[(?:fonts|extensions|mci extensions)\]", re.I)

# LDAP server errors that reaching the directory should never surface.
LDAP_ERRORS = re.compile(
    r"javax\.naming\.|LDAPException|com\.sun\.jndi|OpenLDAPException"
    r"|Invalid DN syntax|supplied argument is not a valid ldap|ldap_search"
    r"|Bad search filter|Protocol error occurred|Size limit exceeded",
    re.I,
)
# Cloud-metadata and internal-service markers that only appear if the server
# fetched a URL we supplied (a sign of SSRF).
_SSRF_MARKERS = re.compile(
    r"ami-id|instance-id|iam/security-credentials|computeMetadata|meta-data/"
    r"|\"Code\"\s*:\s*\"Success\"|hostname\":|\bmetadata\.google",
    re.I,
)

_REDIRECT_PARAMS = {"redirect", "redirect_uri", "redirecturl", "url", "return", "returnurl",
                    "return_url", "next", "to", "dest", "destination", "continue", "goto", "r", "u"}
_FILE_PARAMS = {"file", "filename", "path", "page", "doc", "document", "load", "template",
                "include", "dir", "folder", "download", "read", "img", "image"}
_SSRF_PARAMS = {"url", "uri", "link", "src", "source", "target", "dest", "callback", "webhook",
                "host", "domain", "site", "feed", "proxy", "fetch", "open", "endpoint", "api",
                "server", "port", "ip", "address", "remote"}
_ID_HINT = re.compile(r"(^id$|_id$|id$|^n$|num|count|page|limit|offset|qty|quantity|amount)", re.I)

_SQLI_ERROR_PAYLOADS = ["'", '"', "')", "';"]
# (true, false) pairs; a real injection makes "true" look like the baseline and "false" differ.
_SQLI_BOOL_PAIRS = [
    ("' AND '1'='1", "' AND '1'='2"),
    ("' OR '1'='1' -- ", "' OR '1'='2' -- "),
    (" AND 1=1", " AND 1=2"),
]
_SQLI_TIME_PAYLOADS = ["' AND SLEEP(3)-- -", "'; WAITFOR DELAY '0:0:3'-- -", " AND SLEEP(3)"]

# OS command injection, time-based: the shell command delays the response.
_CMDI_TIME_PAYLOADS = ["; sleep 3", "| sleep 3", "& ping -n 4 127.0.0.1", "$(sleep 3)",
                       "`sleep 3`", "%0asleep 3"]
# Server-side template injection: each evaluates to a product unlikely to appear by chance.
_SSTI_PRODUCT = str(1337 * 1338)  # 1788906
_SSTI_PAYLOADS = ["{{1337*1338}}", "${1337*1338}", "#{1337*1338}", "<%= 1337*1338 %>",
                  "*{1337*1338}", "{{1337*1338}}"]
_SSTI_EXPR = "1337*1338"
# CRLF / response-header injection: a decoded newline smuggles a header into the response.
_CRLF_MARKER = "x-dast-inject"
_CRLF_PAYLOADS = [f"dast\r\n{_CRLF_MARKER}: 1", f"dast\r\n\r\n{_CRLF_MARKER}: 1",
                  f"dast\n{_CRLF_MARKER}: 1"]
# LDAP injection: wildcard and filter-breaking metacharacters.
_LDAP_PAYLOADS = ["*", "*)(uid=*))(|(uid=*", ")(cn=*))\x00", "admin*", "*)(&"]
# SSRF: internal addresses the application should refuse to fetch on our behalf.
_SSRF_PAYLOADS = ["http://169.254.169.254/latest/meta-data/",
                  "http://metadata.google.internal/computeMetadata/v1/",
                  "http://127.0.0.1:80/", "http://localhost/"]
_REDIRECT_TARGET = "https://dast-redirect.invalid/probe"
_TRAVERSAL = [
    "../../../../../../etc/passwd", "....//....//....//....//etc/passwd",
    "%2e%2e%2f%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd",
    "..\\..\\..\\..\\..\\..\\windows\\win.ini",
]


@dataclass(frozen=True)
class ActiveCheck:
    id: str
    name: str
    severity: str
    cwe: str
    description: str

    def catalog(self) -> dict[str, str]:
        return {"id": self.id, "name": f"{self.name} ({self.cwe})", "severity": self.severity,
                "description": self.description, "kind": "active"}


ACTIVE_CHECKS = [
    ActiveCheck("sqli", "SQL injection", "critical", "CWE-89",
                "Puts SQL metacharacters into parameters and watches for database errors "
                "or logic that reacts to a true/false condition."),
    ActiveCheck("xss-reflected", "Reflected XSS", "high", "CWE-79",
                "Sends a unique marker with HTML characters and checks whether it comes back "
                "unescaped in an HTML page."),
    ActiveCheck("open-redirect", "Open redirect", "medium", "CWE-601",
                "Sets redirect-like parameters to an external URL and checks whether the app "
                "sends the browser there."),
    ActiveCheck("path-traversal", "Path traversal", "high", "CWE-22",
                "Sets file-like parameters to a path that climbs out of the web root and checks "
                "for a known system file in the response."),
    ActiveCheck("cmdi", "OS command injection", "critical", "CWE-78",
                "Appends shell commands to parameters and watches for a response delay that proves "
                "the command ran on the server (time-based, confirmed twice)."),
    ActiveCheck("ssti", "Server-side template injection", "critical", "CWE-1336",
                "Sends a template expression such as {{1337*1338}} and checks whether the server "
                "evaluates the arithmetic instead of echoing it."),
    ActiveCheck("crlf", "CRLF / header injection", "medium", "CWE-113",
                "Puts an encoded newline and a marker header into a parameter and checks whether it "
                "appears as a real response header."),
    ActiveCheck("ldap", "LDAP injection", "high", "CWE-90",
                "Sends LDAP filter metacharacters and watches for directory errors or wildcard logic "
                "that changes the result set."),
    ActiveCheck("ssrf", "Server-side request forgery", "high", "CWE-918",
                "Points URL-like parameters at internal and cloud-metadata addresses and checks for "
                "fetched internal content. Full confirmation needs an out-of-band listener."),
    ActiveCheck("idor", "Insecure direct object reference", "high", "CWE-639",
                "Changes numeric id-like parameters to neighbouring values and checks whether a "
                "different record comes back without authorisation (heuristic)."),
]


@dataclass
class _Tally:
    check: ActiveCheck
    tested: int = 0
    failed: list[dict[str, str]] = field(default_factory=list)
    _seen: set[str] = field(default_factory=set)

    def record(self, where: str, evidence: str, confidence: str) -> bool:
        key = where
        if key in self._seen:
            return False
        self._seen.add(key)
        if len(self.failed) < MAX_EXAMPLES:
            self.failed.append({"url": where, "evidence": evidence, "confidence": confidence})
        return True

    def summary(self) -> dict[str, Any]:
        status = "waiting" if not self.tested else "fail" if self.failed else "pass"
        return {**self.check.catalog(), "tested": self.tested, "failed": len(self.failed),
                "status": status, "examples": list(self.failed)}


def _ratio(a: str, b: str) -> float:
    return SequenceMatcher(None, a[:_BODY_CAP], b[:_BODY_CAP]).quick_ratio()


def _base_value(name: str, sample: str | None) -> str:
    if sample:
        return sample
    return "1" if _ID_HINT.search(name) else "test"


class ActiveScanner:
    def __init__(self, gateway: Gateway, emit: Emit = lambda _: None, *,
                 max_params: int = 150, confirm: bool = True) -> None:
        self.gateway = gateway
        self.emit = emit
        self.max_params = max_params
        self.confirm = confirm
        self.tallies = {c.id: _Tally(c) for c in ACTIVE_CHECKS}
        self.halted: str | None = None
        self._base = ""
        self._tested_params = 0

    async def run(self, base: str, endpoints: list[dict[str, Any]]) -> None:
        self._base = base
        self.emit({"type": "log", "level": "info", "message": "Active tests started"})
        for endpoint in endpoints:
            if self.halted or self._tested_params >= self.max_params:
                break
            if endpoint["method"] != "GET" or not endpoint["params"] or endpoint.get("fallback"):
                continue
            if endpoint["status"] is None:  # never successfully fetched
                continue
            for param in endpoint["params"]:
                if self.halted or self._tested_params >= self.max_params:
                    break
                self._tested_params += 1
                await self._test_param(endpoint["path"], endpoint["params"], endpoint.get("samples", {}), param)
        self.emit({"type": "log", "level": "info", "message": "Active tests finished"})

    def summaries(self) -> list[dict[str, Any]]:
        return [t.summary() for t in self.tallies.values()]

    def findings(self) -> list[dict[str, Any]]:
        return [t.summary() for t in self.tallies.values() if t.failed]

    def _url(self, path: str, params: list[str], samples: dict[str, str], inject: str, value: str) -> str:
        query = {p: (value if p == inject else _base_value(p, samples.get(p))) for p in params}
        base = httpx.URL(self._base).join(path)
        return str(base.copy_with(query=urlencode(query).encode("ascii")))

    async def _get(self, url: str) -> Result | None:
        if self.halted:
            return None
        try:
            return await self.gateway.request("GET", url)
        except PolicyViolation as exc:
            if str(exc) in HALT_REASONS and not self.halted:
                self.halted = str(exc)
                self.emit({"type": "log", "level": "warning", "message": f"Active tests halted: {exc}"})
        except TargetError:
            pass
        return None

    def _hit(self, check_id: str, path: str, param: str, evidence: str, confidence: str) -> None:
        where = f"{path}?{param}"
        if self.tallies[check_id].record(where, redact(evidence)[:200], confidence):
            self.emit({"type": "log", "level": "finding",
                       "message": f"{self.tallies[check_id].check.name}: {param} on {redact_url(path)}"})

    async def _test_param(self, path: str, params: list[str], samples: dict[str, str], param: str) -> None:
        base_val = _base_value(param, samples.get(param))
        baseline = await self._get(self._url(path, params, samples, param, base_val))
        for tally in self.tallies.values():
            tally.tested += 1
        if baseline is None:
            return
        await self._sqli(path, params, samples, param, base_val, baseline)
        await self._xss(path, params, samples, param)
        await self._ssti(path, params, samples, param, base_val)
        await self._ldap(path, params, samples, param, base_val, baseline)
        await self._cmdi(path, params, samples, param, base_val, baseline)
        name = param.lower()
        if name in _REDIRECT_PARAMS:
            await self._redirect(path, params, samples, param)
            await self._crlf(path, params, samples, param, base_val)
        if name in _FILE_PARAMS:
            await self._traversal(path, params, samples, param)
        if name in _SSRF_PARAMS or "url" in name or "uri" in name:
            await self._ssrf(path, params, samples, param)
        if _ID_HINT.search(param) and base_val.lstrip("-").isdigit():
            await self._idor(path, params, samples, param, base_val, baseline)

    async def _sqli(self, path, params, samples, param, base_val, baseline) -> None:
        # Error-based: a database error after a quote, that was not there before.
        if not SQL_ERRORS.search(baseline.text):
            for payload in _SQLI_ERROR_PAYLOADS:
                r = await self._get(self._url(path, params, samples, param, base_val + payload))
                if r and (m := SQL_ERRORS.search(r.text)):
                    self._hit("sqli", path, param, f"DB error from `{payload}`: {m.group(0)}", "high")
                    return
        # Boolean-based: a true condition matches the baseline, a false one does not.
        for yes, no in _SQLI_BOOL_PAIRS:
            r_yes = await self._get(self._url(path, params, samples, param, base_val + yes))
            r_no = await self._get(self._url(path, params, samples, param, base_val + no))
            if not r_yes or not r_no:
                continue
            same = r_yes.status == baseline.status and _ratio(r_yes.text, baseline.text) >= 0.98
            differs = r_no.status != baseline.status or _ratio(r_no.text, baseline.text) < 0.95
            if same and differs and _ratio(r_yes.text, r_no.text) < 0.95:
                if not self.confirm or await self._confirm_bool(path, params, samples, param, base_val, baseline):
                    self._hit("sqli", path, param, f"true `{yes}` matched the baseline, false `{no}` did not", "medium")
                return
        await self._sqli_time(path, params, samples, param, base_val, baseline)

    async def _confirm_bool(self, path, params, samples, param, base_val, baseline) -> bool:
        # A different true/false pair must behave the same way, to rule out a fluke.
        yes, no = "' OR 17=17-- -", "' OR 17=42-- -"
        r_yes = await self._get(self._url(path, params, samples, param, base_val + yes))
        r_no = await self._get(self._url(path, params, samples, param, base_val + no))
        if not r_yes or not r_no:
            return False
        return (_ratio(r_yes.text, baseline.text) >= 0.98
                and _ratio(r_no.text, baseline.text) < 0.95)

    async def _sqli_time(self, path, params, samples, param, base_val, baseline) -> None:
        if baseline.elapsed > 1.5:  # a slow endpoint would give false positives
            return
        for payload in _SQLI_TIME_PAYLOADS:
            r = await self._get(self._url(path, params, samples, param, base_val + payload))
            if r is None or r.elapsed < 2.5:
                continue
            confirm = await self._get(self._url(path, params, samples, param, base_val + payload))
            if confirm and confirm.elapsed >= 2.5:
                self._hit("sqli", path, param, f"`{payload}` delayed the response ~3s twice", "medium")
                return

    async def _xss(self, path, params, samples, param) -> None:
        marker = f"dz{secrets.token_hex(4)}"
        payload = f'{marker}<svg/onload>"\''
        r = await self._get(self._url(path, params, samples, param, payload))
        if r is None or "html" not in r.headers.get("content-type", "").lower():
            return
        # The marker came back with its angle bracket intact, i.e. not HTML-escaped.
        if f"{marker}<svg" in r.text:
            self._hit("xss-reflected", path, param, f"`{marker}<svg/onload>` reflected unescaped "
                      "(confirm execution in a browser)", "medium")

    async def _redirect(self, path, params, samples, param) -> None:
        r = await self._get(self._url(path, params, samples, param, _REDIRECT_TARGET))
        if r is None:
            return
        location = r.headers.get("location", "")
        if 300 <= r.status < 400 and location.startswith(_REDIRECT_TARGET):
            self._hit("open-redirect", path, param, f"Location header -> {location}", "high")
        elif re.search(rf'(?:url=|location(?:\.href)?\s*=\s*["\']){re.escape(_REDIRECT_TARGET)}', r.text):
            self._hit("open-redirect", path, param, "meta/JS redirect to the external URL", "medium")

    async def _traversal(self, path, params, samples, param) -> None:
        for payload in _TRAVERSAL:
            r = await self._get(self._url(path, params, samples, param, payload))
            if r is None:
                continue
            if m := (_PASSWD.search(r.text) or _WIN_INI.search(r.text)):
                self._hit("path-traversal", path, param, f"`{payload}` returned {m.group(0)[:40]}", "high")
                return

    async def _ssti(self, path, params, samples, param, base_val) -> None:
        # Evaluated arithmetic shows up as the product; a literal echo does not.
        for payload in _SSTI_PAYLOADS:
            r = await self._get(self._url(path, params, samples, param, payload))
            if r is None:
                continue
            if _SSTI_PRODUCT in r.text and _SSTI_EXPR not in r.text:
                self._hit("ssti", path, param, f"`{payload}` evaluated to {_SSTI_PRODUCT}", "high")
                return

    async def _ldap(self, path, params, samples, param, base_val, baseline) -> None:
        if LDAP_ERRORS.search(baseline.text):
            return
        for payload in _LDAP_PAYLOADS:
            r = await self._get(self._url(path, params, samples, param, payload))
            if r and (m := LDAP_ERRORS.search(r.text)):
                self._hit("ldap", path, param, f"LDAP error from `{payload}`: {m.group(0)}", "high")
                return

    async def _cmdi(self, path, params, samples, param, base_val, baseline) -> None:
        # Time-based: the injected command sleeps, so the response is delayed twice over.
        if baseline.elapsed > 1.5:  # already-slow endpoint would give false positives
            return
        for payload in _CMDI_TIME_PAYLOADS:
            r = await self._get(self._url(path, params, samples, param, base_val + payload))
            if r is None or r.elapsed < 2.5:
                continue
            confirm = await self._get(self._url(path, params, samples, param, base_val + payload))
            if confirm and confirm.elapsed >= 2.5:
                self._hit("cmdi", path, param, f"`{payload}` delayed the response ~3s twice", "medium")
                return

    async def _crlf(self, path, params, samples, param, base_val) -> None:
        for payload in _CRLF_PAYLOADS:
            r = await self._get(self._url(path, params, samples, param, base_val + payload))
            if r is None:
                continue
            # The marker came back as a real header, i.e. the newline was honoured.
            if _CRLF_MARKER in {h.lower() for h in r.headers}:
                self._hit("crlf", path, param, f"`{payload!r}` injected a {_CRLF_MARKER} response header", "high")
                return

    async def _ssrf(self, path, params, samples, param) -> None:
        # No out-of-band listener here, so we can only catch content the server fetched back.
        for payload in _SSRF_PAYLOADS:
            r = await self._get(self._url(path, params, samples, param, payload))
            if r is None:
                continue
            if m := _SSRF_MARKERS.search(r.text):
                self._hit("ssrf", path, param, f"`{payload}` returned internal content: {m.group(0)}", "medium")
                return

    async def _idor(self, path, params, samples, param, base_val, baseline) -> None:
        # A neighbouring id returning a different-but-similar record suggests missing access control.
        if baseline.status != 200 or len(baseline.body) < 32:
            return
        n = int(base_val)
        for other in (n + 1, n - 1):
            if other < 0:
                continue
            r = await self._get(self._url(path, params, samples, param, str(other)))
            if r is None or r.status != 200:
                continue
            ratio = _ratio(r.text, baseline.text)
            # Same template (high-ish similarity) but not identical content = another object.
            if 0.5 <= ratio < 0.99 and r.text != baseline.text:
                self._hit("idor", path, param, f"id {other} returned a different record (similarity "
                          f"{ratio:.2f}); confirm it belongs to another user", "low")
                return
