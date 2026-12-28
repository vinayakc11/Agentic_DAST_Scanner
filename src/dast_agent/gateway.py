"""The only route from the agent to a target.

Scope, DNS, limits, approval and the kill switch are enforced here, in code,
so nothing a model or a target page says can change them.
"""

import asyncio
import posixpath
import socket
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from datetime import date
from ipaddress import ip_address
from pathlib import Path
from typing import Any, NoReturn
from urllib.parse import unquote

import httpx

from .audit import AuditLog
from .config import Scope, Target
from .redact import redact, redact_url


class PolicyViolation(Exception):
    """The request is not allowed and was not sent."""


class TargetError(Exception):
    """The request was allowed, but the target failed to answer."""


@dataclass(frozen=True)
class ApprovalRequest:
    method: str
    url: str
    headers: Mapping[str, str]
    body: bytes


@dataclass(frozen=True)
class Result:
    url: str
    status: int
    headers: httpx.Headers
    body: bytes
    truncated: bool
    elapsed: float

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


Approver = Callable[[ApprovalRequest], Awaitable[bool]]
Resolver = Callable[[str, int], Awaitable[list[str]]]

_PORTS = {"http": 80, "https": 443}
_REDIRECTS = {301, 302, 303, 307, 308}
# These would let a caller reach another virtual host or smuggle a request.
_FORBIDDEN_HEADERS = {"host", "content-length", "transfer-encoding", "connection", "upgrade"}
_OVERRIDE_HEADERS = {"x-http-method-override", "x-http-method", "x-method-override"}

# Reasons that stop every further request, not just the current one.
KILL_SWITCH = "kill switch is active"
EXPIRED = "authorization has expired"
BUDGET = "request budget is used up"
HALT_REASONS = {KILL_SWITCH, EXPIRED, BUDGET}

# Receives one dict per request outcome, for live display.
Observer = Callable[[dict[str, Any]], None]


async def deny_all(_: ApprovalRequest) -> bool:
    return False


async def resolve(host: str, port: int) -> list[str]:
    infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return list(dict.fromkeys(str(info[4][0]) for info in infos))


def origin(url: httpx.URL) -> tuple[str, str, int | None]:
    return url.scheme, url.host.lower(), url.port or _PORTS.get(url.scheme)


def _path_forms(path: str) -> set[str]:
    """Every way a server might read the path, so encodings cannot hide it."""
    forms = set()
    while True:
        clean = path.replace("\\", "/").lower()
        for candidate in (clean, "/".join(s.split(";")[0] for s in clean.split("/"))):
            forms.add("/" + posixpath.normpath("/" + candidate).lstrip("/"))
        decoded = unquote(path)
        if decoded == path:
            return forms
        path = decoded


def _under(path: str, prefix: str) -> bool:
    prefix = prefix.lower().rstrip("/")
    return path == prefix or path.startswith(prefix + "/")


class Gateway:
    def __init__(
        self,
        scope: Scope,
        audit: AuditLog,
        stop_file: Path,
        approver: Approver = deny_all,
        transport: httpx.AsyncBaseTransport | None = None,
        resolver: Resolver = resolve,
        observer: Observer | None = None,
    ) -> None:
        self.scope = scope
        self.audit = audit
        self.requests_sent = 0
        self._observer = observer
        self._preauth: set[tuple[str, tuple[str, str, int | None], str]] = set()
        self._auth_headers: dict[str, str] = {}
        self._auth_origin: tuple[str, str, int | None] | None = None
        self._stop_file = stop_file
        self._approver = approver
        # A bare transport has no cookie jar, proxies or automatic redirects,
        # so sessions of different test users can never mix.
        self._transport = transport or httpx.AsyncHTTPTransport()
        self._resolver = resolver
        self._rate_lock = asyncio.Lock()
        self._next_slot = 0.0

    def _key(self, method: str, url: httpx.URL) -> tuple[str, tuple[str, str, int | None], str]:
        return method.upper(), origin(url), url.path or "/"

    def preauthorize(self, method: str, url: str) -> None:
        """Allow this one endpoint without the usual approval, e.g. a configured login."""
        self._preauth.add(self._key(method, httpx.URL(url)))

    def set_auth_header(self, name: str, value: str, for_url: str) -> None:
        """Attach a credential (e.g. a bearer token or session cookie) to same-origin
        requests only, so it is never sent to a third-party host a target redirects to.
        Call it more than once to attach several headers (e.g. Cookie and Authorization)."""
        self._auth_headers[name] = value
        self._auth_origin = origin(httpx.URL(for_url))

    async def __aenter__(self) -> "Gateway":
        return self

    async def __aexit__(self, *_: object) -> None:
        await self._transport.aclose()

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: bytes = b"",
        follow_redirects: bool = False,
        max_redirects: int = 5,
    ) -> Result:
        method, headers = method.upper(), dict(headers or {})
        for _ in range(max_redirects + 1):
            result = await self._send_once(method, url, headers, body)
            location = result.headers.get("location")
            if not follow_redirects or result.status not in _REDIRECTS or not location:
                return result
            try:
                target = httpx.URL(url).join(location)
            except httpx.InvalidURL:
                self._deny(method, location, "invalid redirect URL")
            if origin(target) != origin(httpx.URL(url)):
                # Custom headers may carry credentials under any name.
                headers = {}
            if (result.status == 303 and method != "HEAD") or (result.status in (301, 302) and method == "POST"):
                method, body = "GET", b""
                headers = {k: v for k, v in headers.items() if k.lower() != "content-type"}
            url = str(target)
        raise TargetError(f"more than {max_redirects} redirects")

    def _notify(self, **event: Any) -> None:
        if self._observer:
            self._observer({"type": "request", **event})

    def _deny(self, method: str, url: str, reason: str) -> NoReturn:
        self.audit.write("request.denied", method=method, url=redact_url(url), reason=reason)
        self._notify(method=method, url=redact_url(url), outcome="blocked", reason=reason)
        raise PolicyViolation(reason)

    def _violation(self, url: httpx.URL, headers: Mapping[str, str]) -> str | None:
        if reason := self._halted():
            return reason
        if url.userinfo:
            return "credentials in URL are not allowed"
        if bad := _FORBIDDEN_HEADERS & {h.lower() for h in headers}:
            return f"header not allowed: {', '.join(sorted(bad))}"
        matches = [t for t in self.scope.targets if origin(httpx.URL(t.url)) == origin(url)]
        if not matches:
            return "origin is not in scope"
        forms = _path_forms(url.raw_path.split(b"?")[0].decode("ascii"))
        if any(_under(f, x) for t in matches for x in t.exclude_paths for f in forms):
            return "path is excluded"
        if not any(self._inside(t, forms) for t in matches):
            return "path is not in scope"
        return None

    @staticmethod
    def _inside(target: Target, forms: set[str]) -> bool:
        prefix = httpx.URL(target.url).path
        return all(_under(f, prefix) for f in forms)

    def _halted(self) -> str | None:
        if self._stop_file.exists():
            return KILL_SWITCH
        if date.today() > self.scope.authorization.expires:
            return EXPIRED
        if self.requests_sent >= self.scope.limits.max_requests:
            return BUDGET
        return None

    async def _pin(self, url: httpx.URL) -> tuple[str | None, str]:
        """Resolve once and return the IP to connect to, defeating DNS rebinding."""
        try:
            ips = await self._resolver(url.host, url.port or _PORTS[url.scheme])
        except (OSError, UnicodeError):
            ips = []
        if not ips:
            return None, "host does not resolve"
        for ip in ips:
            if not any(ip_address(ip) in net for net in self.scope.allowed_networks):
                return None, f"resolved address {ip} is not in allowed_networks"
        # IPv4 first: Docker publishes the lab on 127.0.0.1, not ::1.
        return min(ips, key=lambda ip: ip_address(ip).version), ""

    async def _wait_for_slot(self) -> None:
        async with self._rate_lock:
            delay = self._next_slot - time.monotonic()
            if delay > 0:
                await asyncio.sleep(delay)
            self._next_slot = time.monotonic() + 1 / self.scope.limits.requests_per_second

    async def _send_once(self, method: str, raw_url: str, headers: dict[str, str], body: bytes) -> Result:
        try:
            url = httpx.URL(raw_url).copy_with(fragment=None)
        except httpx.InvalidURL:
            self._deny(method, raw_url, "invalid URL")
        if reason := self._violation(url, headers):
            self._deny(method, raw_url, reason)

        overridden = any(h.lower() in _OVERRIDE_HEADERS for h in headers)
        preauthorized = self._key(method, url) in self._preauth
        if (method not in self.scope.auto_approve_methods or overridden) and not preauthorized:
            approved = await self._approver(ApprovalRequest(method, str(url), headers, body))
            self.audit.write("approval", method=method, url=redact_url(str(url)), approved=approved)
            if not approved:
                self._deny(method, raw_url, "not approved")

        # Attach the session credentials, but only to the origin they belong to.
        if self._auth_headers and origin(url) == self._auth_origin:
            present = {h.lower() for h in headers}
            for name, value in self._auth_headers.items():
                if name.lower() not in present:
                    headers[name] = value

        await self._wait_for_slot()
        ip, reason = await self._pin(url)
        if ip is None:
            self._deny(method, raw_url, reason)
        # Waiting for approval or a slot takes time, so check again.
        if halted := self._halted():
            self._deny(method, raw_url, halted)
        self.requests_sent += 1
        n = self.requests_sent

        limits = self.scope.limits
        request = httpx.Request(
            method,
            url.copy_with(host=ip),
            headers={"User-Agent": "dast-agent/0.1", **headers, "Host": url.netloc.decode("ascii")},
            content=body or None,
            extensions={
                "timeout": httpx.Timeout(limits.timeout_seconds).as_dict(),
                "sni_hostname": url.host,
            },
        )
        # Logged before sending: if the log fails, nothing is sent.
        self.audit.write("request.sent", n=n, method=method, url=redact_url(str(url)), ip=ip, body_bytes=len(body))
        started = time.monotonic()
        try:
            async with asyncio.timeout(limits.timeout_seconds):
                response = await self._transport.handle_async_request(request)
                try:
                    data, truncated = await self._read(response, limits.max_response_bytes)
                finally:
                    await response.aclose()
        except (httpx.HTTPError, TimeoutError) as exc:
            message = redact(f"{type(exc).__name__}: {exc}")
            self.audit.write("response.error", n=n, error=message)
            self._notify(n=n, method=method, url=redact_url(str(url)), outcome="error", reason=message)
            raise TargetError(message) from exc
        elapsed = time.monotonic() - started
        self.audit.write(
            "response", n=n, status=response.status_code,
            body_bytes=len(data), truncated=truncated, ms=round(elapsed * 1000),
        )
        self._notify(
            n=n, method=method, url=redact_url(str(url)), outcome="ok",
            status=response.status_code, bytes=len(data), ms=round(elapsed * 1000),
        )
        return Result(str(url), response.status_code, response.headers, data, truncated, elapsed)

    @staticmethod
    async def _read(response: httpx.Response, limit: int) -> tuple[bytes, bool]:
        data = bytearray()
        async for chunk in response.aiter_bytes():
            data += chunk
            if len(data) > limit:
                return bytes(data[:limit]), True
        return bytes(data), False
