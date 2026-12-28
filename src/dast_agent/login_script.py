"""Browser-based login: run a user-supplied JavaScript login sequence in a real
headless browser, then hand the resulting session (cookies + token) to the gateway.

This is for apps whose login is driven by JavaScript (single-page apps), where a
single HTTP POST is not enough. The script you provide runs *inside the target
page* with `email` and `password` available, so it can call the login API with
fetch() or fill and submit the form. Whatever session it establishes - cookies
and/or a token in localStorage - is harvested and attached to every later
in-scope request, exactly like the HTTP login in authn.py.

Everything the browser itself fetches is pinned to allowed_networks (loopback in
the lab), so the air-gap holds even though the browser talks to the target
directly rather than through the gateway.
"""

import socket
from collections.abc import Callable
from ipaddress import IPv4Network, IPv6Network, ip_address
from typing import Any

import httpx

from .gateway import Gateway, origin
from .redact import redact

# Playwright finds Chromium in its default location after `playwright install chromium`.
# To store the browsers elsewhere, set PLAYWRIGHT_BROWSERS_PATH before launching; we
# honour it if set and otherwise leave Playwright's default untouched.

Emit = Callable[[dict[str, Any]], None]
Networks = list[IPv4Network | IPv6Network]

# A JWT or similar opaque token, to spot a session token in browser storage.
_JWTISH = ("eyj",)  # base64url '{"' - how a JWT header begins

# Wraps the user's script as the body of an async function with email/password in scope.
_WRAPPER = "async ({email, password}) => {\n%s\n}"


def _allowed(host: str, port: int, networks: Networks) -> bool:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return False
    ips = {str(info[4][0]) for info in infos}
    return bool(ips) and all(any(ip_address(ip) in net for net in networks) for ip in ips)


class LoginScriptError(Exception):
    """The browser login could not be completed."""


class BrowserLogin:
    """Runs a JS login sequence in headless Chromium and harvests the session."""

    def __init__(self, base: str, script: str, networks: Networks, emit: Emit = lambda _: None, *,
                 email: str = "", password: str = "", header: str = "Authorization",
                 header_value: str = "Bearer {token}", timeout_ms: int = 30000) -> None:
        self.base = base
        self.script = script
        self.networks = networks
        self.emit = emit
        self.email = email
        self.password = password
        self.header = header
        self.header_value = header_value
        self.timeout_ms = timeout_ms

    def _log(self, level: str, message: str) -> None:
        self.emit({"type": "log", "level": level, "message": message})

    async def login(self, gateway: Gateway) -> bool:
        try:
            from playwright.async_api import Error as PwError
            from playwright.async_api import async_playwright
        except ImportError:
            self._log("warning", "Browser login needs Playwright: run `playwright install chromium`. "
                      "Falling back to unauthenticated.")
            self.emit({"type": "auth", "status": "failed", "account": self.email or "browser-script"})
            return False

        base_url = httpx.URL(self.base)
        if not _allowed(base_url.host, base_url.port or (443 if base_url.scheme == "https" else 80), self.networks):
            self._log("warning", f"Browser login refused: {base_url.host} is not in allowed_networks.")
            return False

        try:
            token, cookies = await self._run(async_playwright, PwError)
        except LoginScriptError as exc:
            self._log("warning", f"Browser login failed: {exc}; continuing unauthenticated")
            self.emit({"type": "auth", "status": "failed", "account": self.email or "browser-script"})
            return False

        attached = []
        if cookies:
            gateway.set_auth_header("Cookie", cookies, self.base)
            attached.append("session cookies")
        if token:
            gateway.set_auth_header(self.header, self.header_value.format(token=token), self.base)
            attached.append(f"{self.header} token")
        if not attached:
            self._log("warning", "Browser login ran but found no cookies or token; continuing unauthenticated")
            self.emit({"type": "auth", "status": "failed", "account": self.email or "browser-script"})
            return False

        self.emit({"type": "auth", "status": "authenticated", "account": self.email or "browser-script"})
        self._log("info", f"Browser login attached {' and '.join(attached)} from the login script")
        return True

    async def _run(self, async_playwright: Any, PwError: type[BaseException]) -> tuple[str | None, str]:
        async with async_playwright() as pw:
            try:
                browser = await pw.chromium.launch(headless=True)
            except PwError as exc:
                raise LoginScriptError(f"could not launch Chromium ({redact(str(exc))})") from exc
            try:
                context = await browser.new_context()
                await context.route("**/*", lambda route: self._guard(route))
                page = await context.new_page()
                page.set_default_timeout(self.timeout_ms)
                try:
                    await page.goto(self.base, wait_until="domcontentloaded")
                except PwError as exc:
                    raise LoginScriptError(f"could not open {self.base} ({redact(str(exc))})") from exc

                returned = await self._evaluate(page, PwError)
                try:
                    await page.wait_for_load_state("networkidle", timeout=5000)
                except PwError:
                    pass  # some SPAs never go fully idle; harvest what we have

                token = returned if isinstance(returned, str) and returned.strip() else await self._find_token(page)
                raw_cookies = await context.cookies()
                target_host = httpx.URL(self.base).host
                cookies = "; ".join(f"{c['name']}={c['value']}" for c in raw_cookies
                                    if target_host.endswith(c.get("domain", "").lstrip(".")))
                return (token.strip() if isinstance(token, str) else None), cookies
            finally:
                await browser.close()

    async def _evaluate(self, page: Any, PwError: type[BaseException]) -> Any:
        try:
            return await page.evaluate(_WRAPPER % self.script, {"email": self.email, "password": self.password})
        except PwError as exc:
            # A navigation can abort evaluate(); that is fine, the session may still be set.
            self._log("info", f"Login script interrupted (likely a navigation): {redact(str(exc))[:120]}")
            return None

    @staticmethod
    async def _find_token(page: Any) -> str | None:
        try:
            store = await page.evaluate(
                "() => { const g = s => Object.values(s || {}); "
                "return [].concat(g(window.localStorage), g(window.sessionStorage)); }")
        except Exception:  # noqa: BLE001 - storage may be unavailable
            return None
        for value in store or []:
            if isinstance(value, str):
                low = value.lower()
                if any(low.startswith(p) or f".{p}" in low[:8] for p in _JWTISH) or low.startswith("ey"):
                    return value
        return None

    def _guard(self, route: Any) -> Any:
        """Block any browser request that leaves the allowed networks."""
        url = httpx.URL(route.request.url)
        if url.scheme in ("http", "https"):
            port = url.port or (443 if url.scheme == "https" else 80)
            if not _allowed(url.host, port, self.networks):
                return route.abort()
        return route.continue_()
