"""Typed configuration. Unknown keys are errors, so typos cannot weaken a limit."""

import socket
from datetime import date
from ipaddress import IPv4Network, IPv6Network, ip_address
from pathlib import Path
from typing import Any, Literal, TypeVar

import httpx
import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

T = TypeVar("T", bound=BaseModel)


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Authorization(Strict):
    reference: str = Field(min_length=3)
    expires: date


class Target(Strict):
    url: str
    exclude_paths: list[str] = []

    @field_validator("url")
    @classmethod
    def _valid_url(cls, value: str) -> str:
        try:
            url = httpx.URL(value)
        except httpx.InvalidURL as exc:
            raise ValueError(str(exc)) from exc
        if url.scheme not in ("http", "https") or not url.host:
            raise ValueError("target must be an absolute http(s) URL")
        if url.userinfo or url.query or url.fragment:
            raise ValueError("target must not contain credentials, query or fragment")
        return value

    @field_validator("exclude_paths")
    @classmethod
    def _absolute(cls, value: list[str]) -> list[str]:
        if any(not p.startswith("/") for p in value):
            raise ValueError("exclude_paths must start with /")
        return value


class Limits(Strict):
    requests_per_second: float = Field(5, gt=0, le=100)
    max_requests: int = Field(1000, gt=0)
    timeout_seconds: float = Field(20, gt=0)
    max_response_bytes: int = Field(2_000_000, gt=0)


class Auth(Strict):
    """How to log in, so the scanner can test authenticated pages. The password
    is a test-account credential; never point this at an account that matters."""

    login_url: str
    email: str
    password: str
    register_url: str | None = None  # if set, try to create the account first
    register_body: str = '{"email": "<EMAIL>", "password": "<PASSWORD>", "passwordRepeat": "<PASSWORD>"}'
    login_body: str = '{"email": "<EMAIL>", "password": "<PASSWORD>"}'
    content_type: str = "application/json"
    token_json_path: str = "authentication.token"  # dotted path to the token in the JSON reply
    header: str = "Authorization"
    header_value: str = "Bearer {token}"  # {token} is filled in
    test_login_bypass: bool = True  # also try to log in with SQL logic instead of a password
    # Optional JavaScript login sequence for single-page apps. It runs inside the
    # target page in a headless browser with `email` and `password` in scope, and
    # the resulting cookies/token are harvested. When set, it is used instead of
    # the HTTP login above. The console can also supply this per scan.
    login_script: str | None = None

    @field_validator("login_url", "register_url")
    @classmethod
    def _http(cls, value: str | None) -> str | None:
        if value is None:
            return None
        url = httpx.URL(value)
        if url.scheme not in ("http", "https") or not url.host:
            raise ValueError("must be an absolute http(s) URL")
        return value


class Scope(Strict):
    authorization: Authorization
    # Targets are supplied as URLs at scan time; this list is optional and only
    # pre-fills suggestions. The real guard on what may be reached is allowed_networks.
    targets: list[Target] = []
    # Known entry points (with query parameters) to crawl in addition to what is found.
    # Useful for API endpoints that pages build in JavaScript.
    seed_urls: list[str] = []
    auth: Auth | None = None
    allowed_networks: list[IPv4Network | IPv6Network] = Field(
        default=[IPv4Network("127.0.0.0/8"), IPv6Network("::1/128")], min_length=1
    )
    limits: Limits = Limits()
    auto_approve_methods: list[str] = ["GET", "HEAD", "OPTIONS"]

    @field_validator("auto_approve_methods")
    @classmethod
    def _upper(cls, value: list[str]) -> list[str]:
        return [m.upper() for m in value]

    @field_validator("seed_urls")
    @classmethod
    def _seed_urls(cls, value: list[str]) -> list[str]:
        for item in value:
            try:
                url = httpx.URL(item)
            except httpx.InvalidURL as exc:
                raise ValueError(f"invalid seed URL {item!r}: {exc}") from exc
            if url.scheme not in ("http", "https") or not url.host:
                raise ValueError(f"seed URL must be an absolute http(s) URL: {item!r}")
        return value


class RoleConfig(Strict):
    base_url: str
    model: str
    api_key_env: str | None = None
    allow_external: bool = False
    structured_output: Literal["json_schema", "json_object", "none"] = "json_schema"
    temperature: float = 0.0
    max_tokens: int = Field(4096, gt=0)
    timeout_seconds: float = Field(300, gt=0)
    extra_body: dict[str, Any] = {}


class LLMConfig(Strict):
    max_total_tokens: int = Field(200_000, gt=0)
    roles: dict[str, RoleConfig] = Field(min_length=1)


# The external tools live inside the project (so the whole project folder can be a
# single antivirus exclusion) under <project root>/tools. Resolved from this file's
# location: config.py is <root>/src/dast_agent/config.py.
_TOOLS_DIR = Path(__file__).resolve().parents[2] / "tools"


class ToolsSettings(Strict):
    """Paths and limits for the external tools the combined engine drives. They make
    their own requests (not via the gateway), so the combined engine only ever points
    them at in-scope, loopback targets. Defaults point at the in-project tools/ dir."""

    httpx: str = str(_TOOLS_DIR / "httpx" / "httpx.exe")
    katana: str = str(_TOOLS_DIR / "katana" / "katana.exe")
    ffuf: str = str(_TOOLS_DIR / "ffuf" / "ffuf.exe")
    nuclei: str = str(_TOOLS_DIR / "nuclei" / "nuclei.exe")
    dalfox: str = str(_TOOLS_DIR / "dalfox" / "dalfox.exe")
    sqlmap: str = str(_TOOLS_DIR / "sqlmap" / "sqlmap.py")
    nuclei_templates: str = str(_TOOLS_DIR / "nuclei-templates")
    wordlist: str = ""   # dir-discovery wordlist; empty = the bundled small list
    python: str = ""     # python to run sqlmap with; empty = the current interpreter
    # Which stages run.
    fingerprint: bool = True
    crawl: bool = True
    dir_discovery: bool = True
    vuln_scan: bool = True    # nuclei
    sqli: bool = True         # sqlmap
    xss: bool = True          # dalfox
    # Bounds so a scan stays reasonable.
    max_param_urls: int = Field(15, gt=0)   # how many parameterised URLs to hand to sqlmap/dalfox
    per_tool_seconds: int = Field(420, gt=0)


class ZapSettings(Strict):
    """How to reach a running OWASP ZAP daemon. ZAP makes its own requests (it does
    not go through the gateway), so it is pointed only at in-scope, loopback targets."""

    host: str = "127.0.0.1"
    port: int = Field(8090, gt=0, le=65535)
    api_key: str = "dast-zap"
    spider: bool = True          # run the traditional spider before the active scan
    active_scan: bool = True     # run the active (attacking) scan
    max_scan_seconds: int = Field(900, gt=0)  # give up on spider/ascan after this long


def load(path: Path, model: type[T]) -> T:
    return model.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))


def _origin(url: httpx.URL) -> tuple[str, str, int | None]:
    return url.scheme, (url.host or "").lower(), url.port


def within_allowed_networks(scope: Scope, url: str) -> bool:
    """True when every address the URL's host resolves to is inside allowed_networks."""
    parsed = httpx.URL(url)
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        infos = socket.getaddrinfo(parsed.host, port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return False
    ips = {str(info[4][0]) for info in infos}
    return bool(ips) and all(any(ip_address(ip) in net for net in scope.allowed_networks) for ip in ips)


def register_target(scope: Scope, url: str) -> None:
    """Make a user-supplied URL scannable: add its origin to the scope's targets if
    missing. The URL must resolve inside allowed_networks, which stays the hard
    boundary (lab/loopback only). Raises ValueError if it is not allowed.

    Mutates `scope` in place; it is the per-run copy, never the file.
    """
    try:
        target = Target(url=url)
    except Exception as exc:  # noqa: BLE001 - surface a clean message
        raise ValueError(f"invalid target URL: {exc}") from exc
    parsed = httpx.URL(target.url)
    if any(_origin(httpx.URL(t.url)) == _origin(parsed) for t in scope.targets):
        return
    if not within_allowed_networks(scope, target.url):
        raise ValueError("target host is not in allowed_networks (this tool is lab/loopback only)")
    port = f":{parsed.port}" if parsed.port else ""
    scope.targets.append(Target(url=f"{parsed.scheme}://{parsed.host}{port}"))
