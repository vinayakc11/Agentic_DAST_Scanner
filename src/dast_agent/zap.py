"""OWASP ZAP engine: drive a running ZAP daemon to spider and active-scan a target.

ZAP is a separate Java application. Unlike the built-in and LLM engines, ZAP makes
its own HTTP requests - it does NOT go through the gateway - so this module only
ever points it at an in-scope, loopback target, constrains it to a ZAP context
scoped to that target, and honours the kill switch by stopping the scan. The
session the scanner already harvested (bearer token / cookies) is replayed into
ZAP via header-replacer rules, so ZAP scans authenticated too.

Findings come back as ZAP alerts, mapped into the same shape the console uses for
every other check, tagged kind="zap".
"""

import asyncio
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .config import ZapSettings
from .redact import redact, redact_url

Emit = Callable[[dict[str, Any]], None]

# ZAP risk level -> our severity.
_RISK = {"High": "high", "Medium": "medium", "Low": "low", "Informational": "info"}
_CONF = {"High": "high", "Medium": "medium", "Low": "low", "Confirmed": "high",
         "False Positive": "low", "user confirmed": "high"}
_CONTEXT = "dast"
_MAX_EXAMPLES = 20


def available(settings: ZapSettings) -> bool:
    """True when a ZAP daemon answers at the configured address."""
    try:
        client = _client(settings)
        return bool(client.core.version)
    except Exception:  # noqa: BLE001 - any failure means "not reachable"
        return False


def _client(settings: ZapSettings) -> Any:
    from zapv2 import ZAPv2

    # The client always addresses the API as http://zap/ and routes it through ZAP
    # as a proxy, so ZAP must permit the "zap" Host header (api.addrs regex .*).
    proxy = f"http://{settings.host}:{settings.port}"
    return ZAPv2(apikey=settings.api_key, proxies={"http": proxy, "https": proxy})


class ZapScanner:
    def __init__(self, settings: ZapSettings, emit: Emit = lambda _: None, *,
                 stop_file: Path | None = None) -> None:
        self.settings = settings
        self.emit = emit
        self.stop_file = stop_file
        self.halted: str | None = None
        self._findings: dict[str, dict[str, Any]] = {}
        self._zap: Any = None

    def _log(self, level: str, message: str) -> None:
        self.emit({"type": "log", "level": level, "message": message})

    def _agent(self, phase: str, **data: Any) -> None:
        # Reuse the LLM-activity channel so the console can show ZAP's progress live.
        self.emit({"type": "agent", "phase": phase, **data})

    def _killed(self) -> bool:
        return bool(self.stop_file and self.stop_file.exists())

    async def run(self, base: str, auth_headers: dict[str, str] | None = None) -> None:
        try:
            self._zap = await asyncio.to_thread(_client, self.settings)
            version = await self._call(lambda z: z.core.version)
        except Exception as exc:  # noqa: BLE001
            self.halted = "zap"
            self._log("warning", f"ZAP engine unavailable: {redact(str(exc))}")
            self._agent("note", message="ZAP daemon could not be reached. Start it with `dast zap` and retry.")
            return

        self._agent("note", message=f"OWASP ZAP {version} driving the scan. "
                    "ZAP sends its own traffic (not via the gateway), scoped to this target only.")
        await self._call(lambda z: z.core.new_session("dast", overwrite=True))
        ctx_id = await self._scope(base)
        await self._auth(base, auth_headers or {})
        await self._call(lambda z: z.core.access_url(base))

        if self.settings.spider and not self._killed():
            await self._spider(base)
        await self._passive_wait()
        if self.settings.active_scan and not self._killed():
            await self._active(base, ctx_id)

        await self._collect(base)
        if self._killed():
            self.halted = "kill switch is active"
        self._agent("done", executed=sum(f["failed"] for f in self._findings.values()),
                    findings=len(self._findings))

    async def _call(self, fn: Callable[[Any], Any]) -> Any:
        return await asyncio.to_thread(fn, self._zap)

    async def _scope(self, base: str) -> str:
        ctx_id = await self._call(lambda z: z.context.new_context(_CONTEXT))
        pattern = re.escape(base.rstrip("/")) + ".*"
        await self._call(lambda z: z.context.include_in_context(_CONTEXT, pattern))
        return ctx_id

    async def _auth(self, base: str, headers: dict[str, str]) -> None:
        """Replay the harvested session into every ZAP request, so it scans logged in."""
        for i, (name, value) in enumerate(headers.items()):
            try:
                await self._call(lambda z, n=name, v=value, d=i: z.replacer.add_rule(
                    description=f"dast-auth-{d}", enabled=True, matchtype="REQ_HEADER",
                    matchregex="false", matchstring=n, replacement=v))
            except Exception as exc:  # noqa: BLE001
                self._log("warning", f"Could not set ZAP auth header {name}: {redact(str(exc))}")
                continue
        if headers:
            self._log("info", f"ZAP will scan authenticated ({', '.join(headers)} replayed).")

    async def _spider(self, base: str) -> None:
        self._agent("note", message="ZAP spider started (discovering URLs)…")
        self._log("info", "ZAP spider started")
        scan_id = await self._call(lambda z: z.spider.scan(base, contextname=_CONTEXT))
        await self._poll(lambda z: z.spider.status(scan_id), "spider",
                         stop=lambda z: z.spider.stop(scan_id))
        found = await self._call(lambda z: z.spider.results(scan_id))
        self._log("info", f"ZAP spider finished — {len(found)} URLs")

    async def _passive_wait(self) -> None:
        for _ in range(60):
            if self._killed():
                return
            try:
                remaining = int(await self._call(lambda z: z.pscan.records_to_scan))
            except Exception:  # noqa: BLE001
                return
            if remaining == 0:
                return
            await asyncio.sleep(1)

    async def _active(self, base: str, ctx_id: str) -> None:
        self._agent("note", message="ZAP active scan started (attacking in-scope URLs)…")
        self._log("info", "ZAP active scan started (this is the slow part)")
        scan_id = await self._call(lambda z: z.ascan.scan(base, recurse=True, contextid=ctx_id))
        if not str(scan_id).isdigit():  # ZAP returns an error string instead of a scan id
            self._log("warning", f"ZAP active scan was not started: {redact(str(scan_id))}")
            return
        await self._poll(lambda z: z.ascan.status(scan_id), "active scan",
                         stop=lambda z: z.ascan.stop(scan_id))

    async def _poll(self, status: Callable[[Any], Any], label: str, stop: Callable[[Any], Any]) -> None:
        deadline = asyncio.get_event_loop().time() + self.settings.max_scan_seconds
        last = -1
        while True:
            if self._killed():
                await self._call(stop)
                self._log("warning", f"ZAP {label} stopped by kill switch")
                return
            try:
                pct = int(await self._call(status))
            except Exception as exc:  # noqa: BLE001
                self._log("warning", f"ZAP {label} status error: {redact(str(exc))}")
                return
            if pct != last:
                self._agent("test", n=pct, total=100, attack=label, path=label, param="", why="", payloads=0)
                last = pct
            if pct >= 100:
                return
            if asyncio.get_event_loop().time() > deadline:
                await self._call(stop)
                self._log("warning", f"ZAP {label} hit the {self.settings.max_scan_seconds}s time limit")
                return
            await asyncio.sleep(2)

    async def _collect(self, base: str) -> None:
        try:
            alerts = await self._call(lambda z: z.core.alerts(baseurl=base))
        except Exception as exc:  # noqa: BLE001
            self._log("warning", f"Could not read ZAP alerts: {redact(str(exc))}")
            return
        for alert in alerts:
            self._record(alert)
        for finding in self._findings.values():
            self.emit({"type": "check", "check": finding})
        self._log("info", f"ZAP reported {len(alerts)} alerts across {len(self._findings)} issue types")

    def _record(self, alert: dict[str, Any]) -> None:
        name = alert.get("alert") or alert.get("name") or "ZAP alert"
        plugin = str(alert.get("pluginId") or "")
        check_id = f"zap-{plugin or re.sub(r'[^a-z0-9]+', '-', name.lower()).strip('-')[:30]}"
        cwe = alert.get("cweid")
        label = f"{name} (CWE-{cwe})" if cwe and str(cwe) not in ("", "-1") else name
        finding = self._findings.setdefault(check_id, {
            "id": check_id, "name": label, "severity": _RISK.get(alert.get("risk", ""), "info"),
            "kind": "zap", "verified": str(alert.get("confidence", "")).lower() == "confirmed",
            "description": redact(alert.get("description", ""))[:400] or "Reported by OWASP ZAP.",
            "tested": 0, "failed": 0, "status": "fail", "examples": [],
        })
        finding["tested"] += 1
        finding["failed"] += 1
        if len(finding["examples"]) < _MAX_EXAMPLES:
            where = alert.get("url", "")
            param = alert.get("param", "")
            evidence = alert.get("evidence") or alert.get("otherinfo") or name
            finding["examples"].append({
                "url": redact_url(where) + (f"  (param: {param})" if param else ""),
                "evidence": redact(str(evidence))[:200],
                "confidence": _CONF.get(str(alert.get("confidence", "")), "medium"),
            })
        self.emit({"type": "log", "level": "finding",
                   "message": f"ZAP: {name} [{alert.get('risk', '?')}] on {redact_url(alert.get('url', ''))}"})

    def summaries(self) -> list[dict[str, Any]]:
        return list(self._findings.values())

    def findings(self) -> list[dict[str, Any]]:
        return [f for f in self._findings.values() if f["failed"]]
