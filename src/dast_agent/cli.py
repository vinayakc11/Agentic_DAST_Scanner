"""Command line interface."""

import asyncio
from pathlib import Path
from typing import Annotated

import typer
import yaml
from pydantic import BaseModel, ValidationError

from . import audit as audit_mod
from .audit import new_audit
from .config import LLMConfig, Scope, T, load
from .crawler import Crawler, save_results
from .gateway import ApprovalRequest, Gateway, PolicyViolation, TargetError
from .llm import LLM, LLMError

app = typer.Typer(no_args_is_help=True, add_completion=False, help="Agentic DAST scanner (authorised testing only).")

ScopeOpt = Annotated[Path, typer.Option("--scope", help="Scope file; runs/ is created next to it.")]
LLMOpt = Annotated[Path, typer.Option("--llm", help="LLM config file.")]
SCOPE, LLM_FILE = Path("scope.yaml"), Path("llm.yaml")


def _fail(message: str) -> typer.Exit:
    typer.secho(message, fg="red", err=True)
    return typer.Exit(1)


def _load(path: Path, model: type[T]) -> T:
    try:
        return load(path, model)
    except (OSError, ValidationError, yaml.YAMLError) as exc:
        raise _fail(f"{path}: {exc}") from exc


def _runs(scope_path: Path) -> Path:
    if not scope_path.is_file():
        raise _fail(f"{scope_path}: file not found")
    return scope_path.resolve().parent / "runs"


async def _ask_human(request: ApprovalRequest) -> bool:
    typer.secho(f"\nApproval needed: {request.method} {request.url}", fg="yellow")
    for name, value in request.headers.items():
        typer.echo(f"  {ascii(name)}: {ascii(value)}")
    if request.body:
        typer.echo(f"Body ({len(request.body)} bytes): {request.body[:500]!r}")
    return await asyncio.to_thread(typer.confirm, "Send this request?", default=False)


@app.command()
def check(scope: ScopeOpt = SCOPE, llm: LLMOpt = LLM_FILE) -> None:
    """Validate both config files and show what is allowed."""
    s, m = _load(scope, Scope), _load(llm, LLMConfig)
    typer.echo(f"Authorization: {s.authorization.reference} (until {s.authorization.expires})")
    for t in s.targets:
        typer.echo(f"Target: {t.url}  excluded: {', '.join(t.exclude_paths) or 'none'}")
    typer.echo(f"Networks: {', '.join(map(str, s.allowed_networks))}")
    typer.echo(f"Limits: {s.limits.requests_per_second:g} req/s, {s.limits.max_requests} requests")
    for name, role in m.roles.items():
        typer.echo(f"LLM {name}: {role.model} at {role.base_url}{' (external)' if role.allow_external else ''}")
    if (_runs(scope) / "STOP").exists():
        typer.secho("Kill switch is ACTIVE", fg="red")


@app.command()
def fetch(
    url: str,
    method: Annotated[str, typer.Option("--method", "-X")] = "GET",
    header: Annotated[list[str] | None, typer.Option("--header", "-H", help="'Name: value'")] = None,
    data: Annotated[str, typer.Option("--data", "-d")] = "",
    follow: Annotated[bool, typer.Option("--follow", help="Follow in-scope redirects.")] = False,
    scope: ScopeOpt = SCOPE,
) -> None:
    """Send one request through the policy gateway."""
    from .config import register_target

    s, runs = _load(scope, Scope), _runs(scope)
    try:
        register_target(s, url)
    except ValueError as exc:
        raise _fail(str(exc)) from exc
    headers = {}
    for item in header or []:
        name, sep, value = item.partition(":")
        if not sep:
            raise _fail(f"bad header: {item}")
        headers[name.strip()] = value.strip()
    log = new_audit(runs)

    async def go() -> None:
        async with Gateway(s, log, runs / "STOP", approver=_ask_human) as gateway:
            r = await gateway.request(method, url, headers=headers, body=data.encode(), follow_redirects=follow)
        cut = "  (truncated)" if r.truncated else ""
        typer.echo(f"HTTP {r.status}  {len(r.body)} bytes  {r.elapsed * 1000:.0f} ms{cut}")
        typer.echo(ascii(r.text[:500]))  # escaped: target output must not control the terminal

    try:
        asyncio.run(go())
    except PolicyViolation as exc:
        raise _fail(f"Blocked: {exc}") from exc
    except TargetError as exc:
        raise _fail(f"Target error: {exc}") from exc
    finally:
        log.close()
        typer.echo(f"Audit log: {log.path}")


class Ping(BaseModel):
    parameter: str
    is_object_id: bool


@app.command("llm-ping")
def llm_ping(role: str = "triage", scope: ScopeOpt = SCOPE, llm: LLMOpt = LLM_FILE) -> None:
    """Check that a role's model answers with valid structured output."""
    config, runs = _load(llm, LLMConfig), _runs(scope)
    log = new_audit(runs)
    client = LLM(config, log, runs / "STOP")
    try:
        answer = asyncio.run(
            client.ask(role, "You classify HTTP parameters.", "Parameter: order_id=42. Is it an object ID?", Ping)
        )
        typer.echo(f"OK: {answer!r} ({client.tokens_used} tokens)")
    except LLMError as exc:
        raise _fail(f"LLM error: {exc}") from exc
    finally:
        log.close()


@app.command()
def stop(scope: ScopeOpt = SCOPE) -> None:
    """Kill switch: block all new target and LLM requests."""
    runs = _runs(scope)
    runs.mkdir(exist_ok=True)
    (runs / "STOP").touch()
    typer.echo("Kill switch is active.")


@app.command()
def resume(scope: ScopeOpt = SCOPE) -> None:
    """Release the kill switch."""
    (_runs(scope) / "STOP").unlink(missing_ok=True)
    typer.echo("Kill switch is released.")


@app.command("audit-verify")
def audit_verify(path: Path) -> None:
    """Check the hash chain of an audit log."""
    try:
        typer.echo(f"OK: {audit_mod.verify(path)} entries")
    except (OSError, ValueError) as exc:
        raise _fail(str(exc)) from exc


@app.command()
def crawl(
    url: str,
    max_pages: Annotated[int, typer.Option(min=1)] = 150,
    max_depth: Annotated[int, typer.Option(min=0)] = 4,
    active: Annotated[bool, typer.Option(help="Also run the active injection checks (SQLi, XSS, etc.).")] = True,
    engine: Annotated[str, typer.Option(help="builtin (rule-based) or llm (model picks & judges).")] = "builtin",
    authenticate: Annotated[bool, typer.Option("--auth/--no-auth", help="Log in first (grey-box).")] = True,
    email: Annotated[str, typer.Option(help="Credential for the login sequence.")] = "",
    password: Annotated[str, typer.Option(help="Credential for the login sequence.")] = "",
    login_script: Annotated[str, typer.Option(help="Path to a JS login-sequence file (runs in a headless browser).")] = "",
    triage: Annotated[bool, typer.Option(help="After the scan, have the local LLM review each finding.")] = False,
    scope: ScopeOpt = SCOPE,
    llm: LLMOpt = LLM_FILE,
) -> None:
    """Map a target URL, run the passive checks, and optionally the active injection checks."""
    from .active import ActiveScanner
    from .agent import LLMScanner
    from .authn import Authenticator
    from .config import register_target
    from .login_script import BrowserLogin
    from .triage import TriageRunner

    if engine not in ("builtin", "llm"):
        raise _fail("engine must be 'builtin' or 'llm'")
    s, runs = _load(scope, Scope), _runs(scope)
    try:
        register_target(s, url)
    except ValueError as exc:
        raise _fail(str(exc)) from exc
    script_text = Path(login_script).read_text(encoding="utf-8") if login_script else None
    config = _load(llm, LLMConfig) if (triage or engine == "llm") else None
    log = new_audit(runs)
    llm_client = LLM(config, log, runs / "STOP", observer=lambda e: None) if config else None

    def show(event: dict) -> None:
        if event["type"] == "request":
            if event["outcome"] == "ok":
                typer.echo(f"{event['status']} {event['method']} {event['url']}")
            else:
                typer.secho(f"{event['outcome'].upper()} {event['method']} {event['url']} ({event.get('reason')})", fg="yellow")
        elif event["type"] == "log":
            colour = "red" if event.get("level") == "finding" else "yellow"
            typer.secho(event["message"], fg=colour)

    async def go() -> tuple[Crawler, list[dict]]:
        async with Gateway(s, log, runs / "STOP", observer=show) as gateway:
            auth_checks = []
            if authenticate:
                cred_email = email or (s.auth.email if s.auth else "")
                cred_pw = password or (s.auth.password if s.auth else "")
                script = script_text or (s.auth.login_script if s.auth else None)
                if script and script.strip():
                    await BrowserLogin(url, script, s.allowed_networks, show,
                                       email=cred_email, password=cred_pw).login(gateway)
                elif s.auth:
                    await Authenticator(s.auth, show).login(gateway)
                if s.auth and s.auth.test_login_bypass:
                    auth_checks.append(await Authenticator(s.auth, show).test_login_bypass(gateway))
            crawler = Crawler(gateway, show, max_pages=max_pages, max_depth=max_depth)
            await crawler.run(url, s.seed_urls)
            engine_checks = []
            if active and not crawler.halted:
                if engine == "llm":
                    agent = LLMScanner(llm_client, gateway, show)
                    await agent.run(url, crawler.inventory()["endpoints"])
                    engine_checks = agent.summaries()
                else:
                    scanner = ActiveScanner(gateway, show)
                    await scanner.run(url, crawler.inventory()["endpoints"])
                    engine_checks = scanner.summaries()
            checks = crawler.checks.summaries() + engine_checks + auth_checks
            if triage and llm_client and not crawler.halted:
                await TriageRunner(llm_client, show).run(checks)
        return crawler, checks

    try:
        crawler, checks = asyncio.run(go())
    finally:
        log.close()
    inventory = crawler.inventory()
    save_results(log.path.parent, inventory, checks)
    typer.echo(f"\n{len(inventory['pages'])} pages, {len(inventory['endpoints'])} endpoints, "
               f"{len(inventory['blocked'])} blocked")
    for check in checks:
        if check["failed"]:
            tag = "VULNERABLE" if check.get("kind") == "active" else "FAILING"
            typer.secho(f"  {tag}  {check['name']}: {check['failed']} location(s)", fg="red")
            if check.get("triage"):
                typer.echo(f"      model: {check['triage']['assessment']} — {check['triage']['explanation'][:140]}")
    if llm_client:
        typer.echo(f"LLM: {llm_client.calls} calls, {llm_client.tokens_used} tokens used")
    typer.echo(f"Results: {log.path.parent}")


@app.command()
def ui(
    port: Annotated[int, typer.Option(min=1024, max=65535)] = 8765,
    browser: Annotated[bool, typer.Option(help="Open the console in your browser.")] = True,
    scope: ScopeOpt = SCOPE,
) -> None:
    """Open the live console (local only, at 127.0.0.1)."""
    from .dashboard import serve

    _load(scope, Scope)
    serve(scope, port, browser)


@app.command()
def zap(
    jar: Annotated[str, typer.Option(help="Path to zap-<ver>.jar. Default: search $ZAP_HOME and common install dirs.")] = "",
    home: Annotated[str, typer.Option(help="ZAP working directory. Default: ./.zap in the project.")] = "",
) -> None:
    """Start the OWASP ZAP daemon so the console's ZAP engine becomes available.

    Leave this running in its own terminal, then pick Engine = OWASP ZAP in the console.
    """
    import glob
    import os
    import subprocess

    from .config import ZapSettings, load as load_cfg

    settings = load_cfg(Path("zap.yaml"), ZapSettings) if Path("zap.yaml").is_file() else ZapSettings()
    if not home:
        home = str(Path(".zap").resolve())
    if not jar:
        # Search $ZAP_HOME and the usual install locations across platforms.
        roots = [os.environ.get("ZAP_HOME", ""),
                 r"C:\Program Files\ZAP", r"C:\Program Files (x86)\ZAP",
                 "/usr/share/zaproxy", "/opt/zaproxy", "/opt/ZAP",
                 "/Applications/OWASP ZAP.app"]
        hits = [h for root in roots if root for h in glob.glob(os.path.join(root, "**", "zap-*.jar"), recursive=True)]
        if not hits:
            raise _fail("Could not find zap-*.jar. Pass --jar or set ZAP_HOME.")
        jar = sorted(hits)[-1]
    if not Path(jar).is_file():
        raise _fail(f"{jar}: not found")
    # The listener binds to the given host (loopback), so permitting any API Host
    # header (the client addresses ZAP as "zap") is safe and lets the client connect.
    cmd = ["java", "-jar", jar, "-daemon", "-host", settings.host, "-port", str(settings.port),
           "-dir", home, "-config", f"api.key={settings.api_key}",
           "-config", "api.addrs.addr.name=.*", "-config", "api.addrs.addr.regex=true"]
    typer.echo(f"Starting ZAP daemon at http://{settings.host}:{settings.port} (api key: {settings.api_key})")
    typer.echo("Leave this running; press Ctrl+C to stop it.\n")
    raise typer.Exit(subprocess.call(cmd))
