"""Passive checks: they read responses the crawler already has and send nothing."""

import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .gateway import Result
from .redact import redact, redact_url

MAX_EXAMPLES = 20


def _ctype(r: Result) -> str:
    return r.headers.get("content-type", "").lower()


def _html(r: Result) -> bool:
    return "text/html" in _ctype(r) and r.status < 400


def _https(r: Result) -> bool:
    return r.url.startswith("https://")


def _ok(r: Result) -> bool:
    return r.status < 400


def _csp(r: Result) -> str | None:
    return None if "content-security-policy" in r.headers else "Content-Security-Policy header is missing"


def _nosniff(r: Result) -> str | None:
    if r.headers.get("x-content-type-options", "").strip().lower() == "nosniff":
        return None
    return "X-Content-Type-Options: nosniff is missing"


def _framing(r: Result) -> str | None:
    if "x-frame-options" in r.headers or "frame-ancestors" in r.headers.get("content-security-policy", "").lower():
        return None
    return "Neither X-Frame-Options nor CSP frame-ancestors is set"


def _hsts(r: Result) -> str | None:
    return None if "strict-transport-security" in r.headers else "Strict-Transport-Security header is missing"


def _referrer(r: Result) -> str | None:
    return None if "referrer-policy" in r.headers else "Referrer-Policy header is missing"


def _permissions(r: Result) -> str | None:
    if "permissions-policy" in r.headers or "feature-policy" in r.headers:
        return None
    return "Permissions-Policy header is missing (browser features are not restricted)"


def _cookies(r: Result) -> str | None:
    problems = []
    for raw in r.headers.get_list("set-cookie"):
        name = raw.split("=", 1)[0].strip()
        attrs = {part.strip().split("=", 1)[0].lower() for part in raw.split(";")[1:]}
        wanted = [("HttpOnly", True), ("SameSite", True), ("Secure", _https(r))]
        missing = [flag for flag, needed in wanted if needed and flag.lower() not in attrs]
        if missing:
            problems.append(f"cookie '{name}' lacks {', '.join(missing)}")
    return "; ".join(problems) or None


def _cors(r: Result) -> str | None:
    value = r.headers.get("access-control-allow-origin", "").strip()
    if value not in ("*", "null"):
        return None
    with_credentials = r.headers.get("access-control-allow-credentials", "").strip().lower() == "true"
    return f"Access-Control-Allow-Origin: {value}" + (" with credentials allowed" if with_credentials else "")


def _disclosure(r: Result) -> str | None:
    found = [
        f"{name}: {r.headers[name]}"
        for name in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version")
        if name in r.headers and (name != "server" or re.search(r"\d", r.headers[name]))
    ]
    return "; ".join(found)[:200] or None


_ERRORS = re.compile(
    r"Traceback \(most recent call last\)"
    r"|\bat [\w.<>$]+ \([^()\n]*:\d+:\d+\)"
    r"|SQLITE_ERROR|SequelizeDatabaseError"
    r"|You have an error in your SQL syntax|\bORA-\d{5}\b|PG::\w+Error"
    r"|<b>(?:Fatal error|Warning)</b>:"
    r"|java\.lang\.\w+Exception"
)


def _error_leak(r: Result) -> str | None:
    match = _ERRORS.search(r.text)
    if not match:
        return None
    start = max(match.start() - 40, 0)
    return redact(r.text[start:match.end() + 80]).replace("\n", " ")[:200]


def _textual(r: Result) -> bool:
    ctype = _ctype(r)
    return any(t in ctype for t in ("html", "json", "text/plain", "xml"))


_LISTING = re.compile(r"<title>\s*(?:index of|listing directory|directory listing)", re.I)


def _listing(r: Result) -> str | None:
    match = _LISTING.search(r.text)
    return match.group(0) if match else None


@dataclass(frozen=True)
class Check:
    id: str
    name: str
    severity: str
    description: str
    applies: Callable[[Result], bool]
    test: Callable[[Result], str | None]

    def catalog(self) -> dict[str, str]:
        return {"id": self.id, "name": self.name, "severity": self.severity,
                "description": self.description, "kind": "passive"}


CHECKS = [
    Check("csp", "Content Security Policy", "medium",
          "HTML pages should send a Content-Security-Policy to limit script injection.", _html, _csp),
    Check("clickjacking", "Clickjacking protection", "medium",
          "HTML pages should forbid framing by other sites.", _html, _framing),
    Check("nosniff", "MIME sniffing protection", "low",
          "Responses should send X-Content-Type-Options: nosniff.", _ok, _nosniff),
    Check("hsts", "HTTPS enforcement (HSTS)", "medium",
          "HTTPS responses should send Strict-Transport-Security.", lambda r: _https(r) and _ok(r), _hsts),
    Check("cookies", "Cookie security flags", "medium",
          "Cookies should set HttpOnly and SameSite, and Secure over HTTPS.",
          lambda r: bool(r.headers.get_list("set-cookie")), _cookies),
    Check("cors", "Permissive CORS", "medium",
          "Access-Control-Allow-Origin should not be * or null.",
          lambda r: "access-control-allow-origin" in r.headers, _cors),
    Check("disclosure", "Technology disclosure", "low",
          "Headers should not reveal server software and versions.", lambda r: True, _disclosure),
    Check("error-leak", "Error details exposed", "medium",
          "Responses should not contain stack traces or database errors.", _textual, _error_leak),
    Check("listing", "Directory listing", "low",
          "Servers should not list directory contents.", _html, _listing),
    Check("referrer-policy", "Referrer-Policy", "low",
          "HTML pages should send a Referrer-Policy so URLs do not leak to other sites.", _html, _referrer),
    Check("permissions-policy", "Permissions-Policy", "low",
          "HTML pages should restrict powerful browser features with a Permissions-Policy.", _html, _permissions),
]


class CheckRunner:
    """Runs every check on every response and keeps one result per check."""

    def __init__(self, checks: list[Check] = CHECKS) -> None:
        self.checks = checks
        self._tested = {c.id: 0 for c in checks}
        self._failed: dict[str, set[str]] = {c.id: set() for c in checks}
        self._examples: dict[str, list[dict[str, str]]] = {c.id: [] for c in checks}

    def run(self, result: Result) -> list[dict[str, Any]]:
        """Return the summaries of the checks that ran on this response."""
        page = redact_url(result.url.split("?")[0])
        changed = []
        for check in self.checks:
            if not check.applies(result):
                continue
            self._tested[check.id] += 1
            evidence = check.test(result)
            if evidence and page not in self._failed[check.id]:
                self._failed[check.id].add(page)
                if len(self._examples[check.id]) < MAX_EXAMPLES:
                    self._examples[check.id].append({"url": page, "evidence": evidence})
            changed.append(self.summary(check))
        return changed

    def summary(self, check: Check) -> dict[str, Any]:
        tested, failed = self._tested[check.id], len(self._failed[check.id])
        status = "waiting" if not tested else "fail" if failed else "pass"
        return {**check.catalog(), "kind": "passive", "tested": tested, "failed": failed, "status": status,
                "examples": list(self._examples[check.id])}

    def summaries(self) -> list[dict[str, Any]]:
        return [self.summary(c) for c in self.checks]
