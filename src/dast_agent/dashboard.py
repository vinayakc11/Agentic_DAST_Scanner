"""Local web console: start a crawl and watch traffic, checks and resource use live."""

import asyncio
import json
import secrets
import threading
import time
import webbrowser
from collections import deque
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from importlib.resources import files
from pathlib import Path
from typing import Any

import httpx
import uvicorn
import yaml
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, StreamingResponse
from pydantic import BaseModel, Field, ValidationError

from .active import ACTIVE_CHECKS, ActiveScanner
from .activity_log import ActivityLog
from .agent import LLMScanner
from .authn import AUTH_BYPASS, Authenticator
from .audit import new_audit
from .checks import CHECKS
from .combined import CombinedScanner, available as combined_available
from .config import LLMConfig, Scope, ToolsSettings, ZapSettings, load, register_target
from .crawler import Crawler, save_results
from .gateway import HALT_REASONS, Gateway, origin
from .llm import LLM
from .login_script import BrowserLogin
from .zap import ZapScanner, available as zap_available
from .monitor import ResourceMonitor
from .triage import TriageRunner

# Scanning engines the console can offer. ZAP / combined availability is runtime-checked.
def _engines(zap_ok: bool, combined_ok: bool) -> list[dict[str, Any]]:
    return [
        {"id": "builtin", "name": "Built-in scanner (rule-based)", "available": True},
        {"id": "llm", "name": "LLM-driven (model picks & judges)", "available": True},
        {"id": "combined", "name": "Combined engine (full pipeline)",
         "available": combined_ok, "note": None if combined_ok else "install the engine components into the project's tools/ folder to enable"},
        {"id": "zap", "name": "OWASP ZAP", "available": zap_ok,
         "note": None if zap_ok else "start the ZAP daemon (`dast zap`) to enable"},
    ]

def _browser_login_available() -> bool:
    """True when Playwright and a Chromium build are both installed."""
    try:
        import os
        from importlib.util import find_spec
        if find_spec("playwright") is None:
            return False
        # If browsers live in a custom location, verify a Chromium build is there;
        # otherwise assume Playwright's default location (i.e. `playwright install` was run).
        path = os.environ.get("PLAYWRIGHT_BROWSERS_PATH")
        if path and Path(path).exists():
            return any(p.name.startswith("chromium") for p in Path(path).glob("chromium*"))
        return True
    except Exception:  # noqa: BLE001
        return False


_PAGE_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
    "connect-src 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
}


class Bus:
    """Fan-out of events to every open console, with a replay of the current scan."""

    def __init__(self) -> None:
        self.subscribers: set[asyncio.Queue[dict[str, Any]]] = set()
        self.history: deque[dict[str, Any]] = deque(maxlen=5000)
        self.last_resources: dict[str, Any] | None = None
        # Persistent listeners (e.g. the human-readable activity log) that see every event.
        self.taps: list[Any] = []

    def publish(self, event: dict[str, Any]) -> None:
        event = {"ts": time.time(), **event}
        if event["type"] == "resources":
            self.last_resources = event
        else:
            if event["type"] == "scan.started":
                self.history.clear()
            self.history.append(event)
        for tap in list(self.taps):
            try:
                tap(event)
            except Exception:  # noqa: BLE001 — a tap must never break the scan
                pass
        for queue in list(self.subscribers):
            try:
                queue.put_nowait(event)
            except asyncio.QueueFull:
                pass  # a stalled browser tab misses events rather than slowing the scan


class ScanRequest(BaseModel):
    target: str
    max_pages: int = Field(150, ge=1, le=5000)
    max_depth: int = Field(4, ge=0, le=10)
    engine: str = "builtin"
    max_tests: int = Field(100, ge=1, le=1000)  # LLM engine: how many tests the model should run
    active: bool = True  # also run the active injection checks
    authenticate: bool = True  # log in first and scan authenticated (grey-box)
    triage: bool = True  # after the scan, have the local LLM review each finding
    # Grey-box credentials, supplied per scan. Used by the login sequence below.
    login_email: str | None = Field(default=None, max_length=400)
    login_password: str | None = Field(default=None, max_length=400)
    # JS login sequence run in a headless browser (for single-page apps). It runs in
    # the target page with `email`/`password` in scope and harvests the session.
    login_script: str | None = Field(default=None, max_length=20000)


class ScanManager:
    def __init__(self, scope_path: Path, bus: Bus) -> None:
        self.scope_path = scope_path
        self.llm_path = scope_path.resolve().parent / "llm.yaml"
        self.zap_path = scope_path.resolve().parent / "zap.yaml"
        self.tools_path = scope_path.resolve().parent / "tools.yaml"
        self.runs = scope_path.resolve().parent / "runs"
        self.bus = bus
        self.status = "idle"
        self.run_dir: Path | None = None
        self.task: asyncio.Task[None] | None = None

    @property
    def stop_file(self) -> Path:
        return self.runs / "STOP"

    def scope(self) -> Scope:
        try:
            return load(self.scope_path, Scope)
        except (OSError, ValidationError, yaml.YAMLError) as exc:
            raise HTTPException(400, f"{self.scope_path.name}: {exc}") from exc

    @staticmethod
    def _auth_for(gateway: Gateway, target: str) -> dict[str, str]:
        """The session headers the scanner harvested for this target, to replay into ZAP."""
        if gateway._auth_headers and gateway._auth_origin == origin(httpx.URL(target)):
            return dict(gateway._auth_headers)
        return {}

    def zap_settings(self) -> ZapSettings:
        """ZAP connection settings from zap.yaml if present, else defaults."""
        if self.zap_path.exists():
            try:
                return load(self.zap_path, ZapSettings)
            except (OSError, ValidationError, yaml.YAMLError):
                pass
        return ZapSettings()

    def tools_settings(self) -> ToolsSettings:
        """Combined-engine tool paths from tools.yaml if present, else defaults."""
        if self.tools_path.exists():
            try:
                return load(self.tools_path, ToolsSettings)
            except (OSError, ValidationError, yaml.YAMLError):
                pass
        return ToolsSettings()

    def models(self) -> list[dict[str, Any]]:
        """The models configured in llm.yaml, for display. Not used during a scan yet."""
        try:
            config = load(self.llm_path, LLMConfig)
        except (OSError, ValidationError, yaml.YAMLError):
            return []
        out = []
        for role, cfg in config.roles.items():
            host = httpx.URL(cfg.base_url).host
            out.append({"role": role, "model": cfg.model, "host": host,
                        "local": host in ("localhost", "127.0.0.1"), "external": cfg.allow_external})
        return out

    def state(self) -> dict[str, Any]:
        try:
            targets = [t.url for t in self.scope().targets]
        except HTTPException:
            targets = []
        try:
            auth = self.scope().auth
        except HTTPException:
            auth = None
        catalog = [c.catalog() for c in CHECKS] + [c.catalog() for c in ACTIVE_CHECKS]
        if auth:
            catalog.append(AUTH_BYPASS.catalog())
        return {
            "status": self.status, "targets": targets, "kill_switch": self.stop_file.exists(),
            "run_dir": str(self.run_dir) if self.run_dir else None,
            "checks": catalog, "engines": _engines(zap_available(self.zap_settings()), combined_available(self.tools_settings())), "models": self.models(),
            "auth_account": auth.email if auth else None,
            "browser_login": _browser_login_available(),
            "login_script": auth.login_script if auth else None,
        }

    def start(self, request: ScanRequest) -> None:
        if self.task and not self.task.done():
            raise HTTPException(409, "A scan is already running")
        if self.stop_file.exists():
            raise HTTPException(409, "The kill switch is active")
        engine = next((e for e in _engines(zap_available(self.zap_settings()), combined_available(self.tools_settings())) if e["id"] == request.engine), None)
        if engine is None:
            raise HTTPException(400, "Unknown engine")
        if not engine["available"]:
            raise HTTPException(400, f"{engine['name']} is {engine.get('note', 'not available')}")
        scope = self.scope()  # read fresh, so edits to scope.yaml apply
        # The target is a URL the user supplies; add it to the scope (loopback-gated).
        try:
            register_target(scope, request.target)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        audit = new_audit(self.runs)
        self.run_dir, self.status = audit.path.parent, "running"
        self.task = asyncio.create_task(self._run(scope, audit, request))

    def _phase(self, phase: str, label: str, i: int, n: int) -> None:
        """Mark the scan entering an overall phase, for the console's progress bar."""
        self.bus.publish({"type": "progress", "phase": phase, "label": label, "i": i, "n": n})

    async def _run(self, scope: Scope, audit: Any, request: ScanRequest) -> None:
        # A plain-English log of the model's decisions, written when the model is used.
        activity: ActivityLog | None = None
        if (request.engine == "llm" or request.triage) and self.run_dir is not None:
            try:
                activity = ActivityLog(self.run_dir / "llm-activity.log")
                self.bus.taps.append(activity.handle)
            except OSError:
                activity = None
        self.bus.publish({"type": "scan.started", "target": request.target, "run_dir": str(self.run_dir),
                          "max_pages": request.max_pages, "max_depth": request.max_depth,
                          "engine": request.engine, "active": request.active})
        # Overall phases, for the progress bar. (Engine/triage are skipped if they turn
        # out not to run; the finish event then snaps the bar to 100%.)
        engine_label = {"llm": "LLM testing", "zap": "ZAP active scan",
                        "combined": "Tool pipeline"}.get(request.engine, "Active tests")
        _plan = ((["auth"] if request.authenticate else []) + ["crawl"]
                 + (["engine"] if request.active else []) + (["triage"] if request.triage else []))
        _n = len(_plan)
        _at = {name: _plan.index(name) + 1 for name in _plan}
        crawler: Crawler | None = None
        checks: list[dict[str, Any]] = []
        status, message = "finished", ""
        try:
            async with Gateway(scope, audit, self.stop_file, observer=self.bus.publish) as gateway:
                auth_checks: list[dict[str, Any]] = []
                # Grey-box auth: the user supplies URL + credentials + a login sequence.
                # The script runs in a headless browser with the credentials and harvests
                # the session. scope.auth (if configured) is an advanced fallback.
                email = request.login_email or (scope.auth.email if scope.auth else "")
                password = request.login_password or (scope.auth.password if scope.auth else "")
                script = request.login_script or (scope.auth.login_script if scope.auth else None)
                if request.authenticate:
                    self._phase("auth", "Authenticating", _at["auth"], _n)
                    if script and script.strip():
                        await BrowserLogin(
                            request.target, script, scope.allowed_networks, self.bus.publish,
                            email=email, password=password,
                            header=scope.auth.header if scope.auth else "Authorization",
                            header_value=scope.auth.header_value if scope.auth else "Bearer {token}",
                        ).login(gateway)
                    elif scope.auth:
                        await Authenticator(scope.auth, self.bus.publish).login(gateway)
                    else:
                        self.bus.publish({"type": "log", "level": "warning",
                                          "message": "Authenticate is on but no login sequence was given — "
                                                     "scanning unauthenticated."})
                    if scope.auth and scope.auth.test_login_bypass:
                        auth_checks.append(await Authenticator(scope.auth, self.bus.publish).test_login_bypass(gateway))
                self._phase("crawl", "Crawling the site", _at["crawl"], _n)
                crawler = Crawler(gateway, self.bus.publish, max_pages=request.max_pages, max_depth=request.max_depth)
                await crawler.run(request.target, scope.seed_urls)
                engine_checks: list[dict[str, Any]] = []
                engine_halt = None
                if request.active and not crawler.halted:
                    self._phase("engine", engine_label, _at["engine"], _n)
                    if request.engine == "llm":
                        llm = LLM(load(self.llm_path, LLMConfig), audit, self.stop_file, observer=self.bus.publish)
                        agent = LLMScanner(llm, gateway, self.bus.publish, max_tests=request.max_tests)
                        await agent.run(request.target, crawler.inventory()["endpoints"])
                        engine_checks, engine_halt = agent.summaries(), agent.halted
                    elif request.engine == "zap":
                        # ZAP makes its own requests, so it is pointed only at loopback targets.
                        zap = ZapScanner(self.zap_settings(), self.bus.publish, stop_file=self.stop_file)
                        await zap.run(request.target, self._auth_for(gateway, request.target))
                        engine_checks, engine_halt = zap.summaries(), zap.halted
                    elif request.engine == "combined":
                        # External tools make their own requests, pointed only at this loopback target.
                        # Feed them our crawler's parameterised URLs as well as what they discover.
                        seeds = [request.target.rstrip("/") + e["path"] + "?" +
                                 "&".join(f"{p}={e.get('samples', {}).get(p, '1')}" for p in e["params"])
                                 for e in crawler.inventory()["endpoints"] if e["params"]]
                        combined = CombinedScanner(self.tools_settings(), self.bus.publish,
                                                   stop_file=self.stop_file, max_depth=request.max_depth)
                        await combined.run(request.target, self._auth_for(gateway, request.target), seeds)
                        engine_checks, engine_halt = combined.summaries(), combined.halted
                    else:
                        scanner = ActiveScanner(gateway, self.bus.publish)
                        await scanner.run(request.target, crawler.inventory()["endpoints"])
                        engine_checks, engine_halt = scanner.summaries(), scanner.halted
                checks = crawler.checks.summaries() + engine_checks + auth_checks
                # "llm" means the model engine couldn't run; only real policy stops count as a halt.
                halted = crawler.halted or (engine_halt if engine_halt in HALT_REASONS else None)
                if request.triage and not halted:
                    self._phase("triage", "LLM triage of findings", _at["triage"], _n)
                    await self._triage(audit, checks)
            if halted:
                status, message = "halted", halted
        except asyncio.CancelledError:
            status, message = "stopped", "Stopped by user"
        except Exception as exc:  # report it in the console instead of losing it
            status, message = "error", f"{type(exc).__name__}: {exc}"
        finally:
            audit.close()
        summary: dict[str, Any] = {}
        if crawler is not None:
            inventory = crawler.inventory()
            save_results(self.run_dir, inventory, checks)
            summary = {"pages": len(inventory["pages"]), "endpoints": len(inventory["endpoints"]),
                       "blocked": len(inventory["blocked"]), "failing_checks": sum(1 for c in checks if c["failed"])}
        self.status = status
        self.bus.publish({"type": "scan.finished", "status": status, "message": message,
                          "summary": summary, "run_dir": str(self.run_dir)})
        if activity is not None:
            try:
                self.bus.taps.remove(activity.handle)
            except ValueError:
                pass
            activity.close()

    async def _triage(self, audit: Any, checks: list[dict[str, Any]]) -> None:
        try:
            config = load(self.llm_path, LLMConfig)
        except (OSError, ValidationError, yaml.YAMLError) as exc:
            self.bus.publish({"type": "log", "level": "warning", "message": f"Triage skipped: {exc}"})
            return
        llm = LLM(config, audit, self.stop_file, observer=self.bus.publish)
        await TriageRunner(llm, self.bus.publish).run(checks)

    def stop(self) -> None:
        if self.task and not self.task.done():
            self.task.cancel()


def create_app(scope_path: Path, port: int, *, monitor: bool = True, extra_hosts: tuple[str, ...] = ()) -> FastAPI:
    bus = Bus()
    manager = ScanManager(scope_path, bus)
    token = secrets.token_urlsafe(24)
    # Only these Host values are answered, which defeats DNS rebinding from web pages.
    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}", *extra_hosts}
    page = files("dast_agent").joinpath("static/dashboard.html").read_text(encoding="utf-8")
    page = page.replace("__TOKEN__", token)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        tasks = ResourceMonitor(bus.publish).start() if monitor else []
        yield
        manager.stop()
        for task in tasks:
            task.cancel()

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)

    @app.middleware("http")
    async def guard(request: Request, call_next: Any) -> Any:
        if request.headers.get("host") not in allowed_hosts:
            return PlainTextResponse("Unknown host", status_code=403)
        # A custom header cannot be sent cross-site without a CORS preflight, which this server refuses.
        if request.method != "GET" and not secrets.compare_digest(request.headers.get("x-dast-token", ""), token):
            return PlainTextResponse("Missing or wrong token", status_code=403)
        return await call_next(request)

    @app.get("/", response_class=HTMLResponse)
    async def index() -> HTMLResponse:
        return HTMLResponse(page, headers=_PAGE_HEADERS)

    @app.get("/api/state")
    async def state() -> dict[str, Any]:
        return manager.state()

    @app.post("/api/scan")
    async def scan(request: ScanRequest) -> dict[str, Any]:
        manager.start(request)
        return manager.state()

    @app.post("/api/stop")
    async def stop() -> dict[str, Any]:
        manager.stop()
        return manager.state()

    @app.post("/api/kill")
    async def kill() -> dict[str, Any]:
        manager.runs.mkdir(parents=True, exist_ok=True)
        manager.stop_file.touch()
        manager.stop()
        return manager.state()

    @app.post("/api/resume")
    async def resume() -> dict[str, Any]:
        manager.stop_file.unlink(missing_ok=True)
        return manager.state()

    @app.get("/events")
    async def events() -> StreamingResponse:
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=20000)
        # No await between these two lines, so no event is missed or sent twice.
        replay = [{"type": "hello", **manager.state()}, *bus.history]
        bus.subscribers.add(queue)

        async def stream() -> AsyncIterator[str]:
            try:
                for event in replay:
                    yield f"data: {json.dumps(event, default=str)}\n\n"
                if bus.last_resources:
                    yield f"data: {json.dumps(bus.last_resources, default=str)}\n\n"
                while True:
                    try:
                        event = await asyncio.wait_for(queue.get(), 15)
                    except TimeoutError:
                        yield ": keep-alive\n\n"
                        continue
                    yield f"data: {json.dumps(event, default=str)}\n\n"
            finally:
                bus.subscribers.discard(queue)

        return StreamingResponse(stream(), media_type="text/event-stream", headers={"Cache-Control": "no-store"})

    return app


def serve(scope_path: Path, port: int, open_browser: bool) -> None:
    app = create_app(scope_path, port)
    url = f"http://127.0.0.1:{port}/"
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", timeout_graceful_shutdown=2)
    print(f"Live console: {url}  (press Ctrl+C to quit)")
    if open_browser:
        threading.Timer(1.0, webbrowser.open, (url,)).start()
    uvicorn.Server(config).run()
