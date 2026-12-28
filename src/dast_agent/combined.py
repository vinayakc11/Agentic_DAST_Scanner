"""Combined scanning engine: orchestrates a pipeline of specialist tools.

  httpx   -> fingerprint (tech, status, title, server)
  katana  -> JS-aware crawl (discover URLs and parameters)
  ffuf    -> content / directory discovery
  nuclei  -> template-based vulnerability scan
  sqlmap  -> SQL injection on parameterised URLs
  dalfox  -> XSS on parameterised URLs

Like ZAP, these tools make their OWN requests (not through the gateway), so the
engine only ever runs them against the in-scope, loopback target the user chose.
The harvested session (bearer token / cookies) is replayed via request headers so
every tool scans authenticated. OOB/interactsh is disabled to keep the air-gap.
Each tool runs as a subprocess with a time budget; the kill switch stops the run
between tools. Findings from every tool are merged, tagged with their source.
"""

import asyncio
import json
import subprocess
import tempfile
from collections.abc import Callable
from importlib.resources import files
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

from .config import ToolsSettings
from .redact import redact, redact_url

Emit = Callable[[dict[str, Any]], None]
_SENSITIVE = ("admin", ".git", ".env", "backup", "config", "phpmyadmin", "wp-admin",
              ".htpasswd", ".svn", "secret", "private", "adminer", ".ds_store")
_RISK = {"critical": "critical", "high": "high", "medium": "medium", "low": "low",
         "info": "info", "unknown": "info"}
# The console, activity feed and findings show these generic stage names instead of the
# underlying tools, so the product surface never reveals which executables are driven.
_STAGE = {"httpx": "fingerprint", "katana": "crawler", "ffuf": "discovery",
          "nuclei": "scanner", "sqlmap": "sqli", "dalfox": "xss"}


def available(settings: ToolsSettings) -> bool:
    """True when the core binaries are present (fingerprint, crawl, vuln scan)."""
    return all(Path(p).is_file() for p in (settings.httpx, settings.katana, settings.nuclei))


def _wordlist(settings: ToolsSettings) -> str:
    if settings.wordlist and Path(settings.wordlist).is_file():
        return settings.wordlist
    return str(files("dast_agent").joinpath("data/dirwords.txt"))


class CombinedScanner:
    def __init__(self, settings: ToolsSettings, emit: Emit = lambda _: None, *,
                 stop_file: Path | None = None, max_depth: int = 3) -> None:
        self.settings = settings
        self.emit = emit
        self.stop_file = stop_file
        self.max_depth = max_depth
        self.halted: str | None = None
        self._findings: dict[str, dict[str, Any]] = {}
        self._python = settings.python or __import__("sys").executable

    # ---- events -------------------------------------------------------------
    def _log(self, level: str, message: str) -> None:
        self.emit({"type": "log", "level": level, "message": message})

    def _note(self, message: str) -> None:
        self.emit({"type": "agent", "phase": "note", "message": message})

    def _progress(self, frac: float) -> None:
        """Report how far through the tool pipeline we are (0..1) for the overall bar."""
        self.emit({"type": "progress", "frac": max(0.0, min(1.0, frac))})

    def _killed(self) -> bool:
        return bool(self.stop_file and self.stop_file.exists())

    # ---- subprocess ---------------------------------------------------------
    async def _run(self, cmd: list[str], timeout: int | None = None) -> tuple[str, str, int]:
        """Run a tool in a thread (reliable on Windows) and return (stdout, stderr, rc)."""
        timeout = timeout or self.settings.per_tool_seconds

        def go() -> tuple[str, str, int]:
            try:
                p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                                   encoding="utf-8", errors="replace")
                return p.stdout or "", p.stderr or "", p.returncode
            except subprocess.TimeoutExpired as exc:
                return (exc.stdout or "" if isinstance(exc.stdout, str) else ""), "timeout", 124
            except (OSError, ValueError) as exc:
                return "", str(exc), 1

        return await asyncio.to_thread(go)

    @staticmethod
    def _hdr_args(auth: dict[str, str], flag: str = "-H") -> list[str]:
        out: list[str] = []
        for name, value in auth.items():
            out += [flag, f"{name}: {value}"]
        return out

    # ---- pipeline -----------------------------------------------------------
    async def run(self, base: str, auth_headers: dict[str, str] | None = None,
                  seed_urls: list[str] | None = None) -> None:
        auth = auth_headers or {}
        self._note("Combined engine: fingerprint -> crawl -> discovery -> vulnerability scan "
                   "-> SQLi -> XSS. Each stage sends its own traffic (not via the gateway), "
                   "scoped to this target.")
        if auth:
            self._log("info", f"The engine will scan authenticated ({', '.join(auth)} replayed).")

        # Count the enabled stages so progress can report a 0..1 fraction. sqli and
        # dalfox each count as one stage (their per-URL loops report partial progress).
        stages = sum((self.settings.fingerprint, self.settings.crawl, self.settings.dir_discovery,
                      self.settings.vuln_scan, self.settings.sqli, self.settings.xss)) or 1
        done = 0

        if self.settings.fingerprint and not self._killed():
            await self._fingerprint(base, auth)
            done += 1; self._progress(done / stages)

        urls: set[str] = {base, *(seed_urls or [])}
        if self.settings.crawl and not self._killed():
            urls |= await self._crawl(base, auth)
            done += 1; self._progress(done / stages)
        if self.settings.dir_discovery and not self._killed():
            urls |= await self._ffuf(base, auth)
            done += 1; self._progress(done / stages)

        if self.settings.vuln_scan and not self._killed():
            await self._nuclei(sorted(urls), auth)
            done += 1; self._progress(done / stages)

        params = self._param_urls(urls)
        if params and (self.settings.sqli or self.settings.xss) and not self._killed():
            self._note(f"{len(params)} parameterised URL(s) to test for SQLi/XSS.")
        if self.settings.sqli:
            for i, url in enumerate(params):
                if self._killed():
                    break
                await self._sqlmap(url, auth)
                self._progress((done + (i + 1) / max(1, len(params))) / stages)
            done += 1; self._progress(done / stages)
        if self.settings.xss:
            for i, url in enumerate(params):
                if self._killed():
                    break
                await self._dalfox(url, auth)
                self._progress((done + (i + 1) / max(1, len(params))) / stages)
            done += 1; self._progress(done / stages)

        if self._killed():
            self.halted = "kill switch is active"
        self.emit({"type": "agent", "phase": "done",
                   "executed": sum(f["failed"] for f in self._findings.values()),
                   "findings": len(self._findings)})

    def _param_urls(self, urls: set[str]) -> list[str]:
        seen: set[tuple[str, tuple[str, ...]]] = set()
        out: list[str] = []
        for u in sorted(urls):
            parsed = urlparse(u)
            if not parsed.query:
                continue
            key = (parsed.path, tuple(sorted(p.split("=")[0] for p in parsed.query.split("&"))))
            if key in seen:
                continue
            seen.add(key)
            out.append(u)
            if len(out) >= self.settings.max_param_urls:
                break
        return out

    # ---- tools --------------------------------------------------------------
    async def _fingerprint(self, base: str, auth: dict[str, str]) -> None:
        self._note("Fingerprinting the target…")
        cmd = [self.settings.httpx, "-u", base, "-json", "-silent", "-nc", "-sc", "-title",
               "-server", "-td", *self._hdr_args(auth)]
        out, _, _ = await self._run(cmd, timeout=90)
        tech = server = title = status = ""
        for line in out.splitlines():
            try:
                d = json.loads(line)
            except ValueError:
                continue
            tech = ", ".join(d.get("tech", []) or [])
            server, title, status = d.get("webserver", ""), d.get("title", ""), str(d.get("status_code", ""))
            break
        summary = f"status {status}" + (f", server {server}" if server else "") + \
                  (f", tech: {tech}" if tech else "") + (f', title "{title}"' if title else "")
        self._note(f"Fingerprint: {summary or 'no response parsed'}")
        if tech or server:
            self._record("httpx", "info", "Technology fingerprint", base,
                         f"{summary}", "high", "Server and technologies identified during fingerprinting.")

    async def _crawl(self, base: str, auth: dict[str, str]) -> set[str]:
        self._note("Crawling the site (JS-aware)…")
        cmd = [self.settings.katana, "-u", base, "-d", str(self.max_depth), "-jc", "-silent",
               "-nc", "-fs", "fqdn", "-timeout", "10", *self._hdr_args(auth)]
        out, _, _ = await self._run(cmd, timeout=min(self.settings.per_tool_seconds, 120))
        urls = {ln.strip() for ln in out.splitlines() if ln.strip().startswith(("http://", "https://"))}
        self._note(f"Crawl found {len(urls)} URL(s).")
        return urls

    async def _ffuf(self, base: str, auth: dict[str, str]) -> set[str]:
        self._note("Content/directory discovery…")
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fp:
            outfile = fp.name
        cmd = [self.settings.ffuf, "-u", base.rstrip("/") + "/FUZZ", "-w", _wordlist(self.settings),
               "-mc", "200,201,202,203,204,301,302,307,401,403,405,500", "-fc", "404",
               "-of", "json", "-o", outfile, "-s", "-t", "40", "-timeout", "8", *self._hdr_args(auth)]
        await self._run(cmd)
        found: set[str] = set()
        try:
            data = json.loads(Path(outfile).read_text(encoding="utf-8"))
            for res in data.get("results", []):
                url, status = res.get("url", ""), res.get("status", 0)
                if url:
                    found.add(url)
                    path = urlparse(url).path.lower()
                    if any(s in path for s in _SENSITIVE):
                        self._record("ffuf", "medium", "Sensitive path exposed", url,
                                     f"HTTP {status} at {urlparse(url).path}", "medium",
                                     "A sensitive path was reachable (content discovery).")
        except (OSError, ValueError):
            pass
        finally:
            Path(outfile).unlink(missing_ok=True)
        self._note(f"Discovery found {len(found)} path(s).")
        return found

    async def _nuclei(self, urls: list[str], auth: dict[str, str]) -> None:
        self._note(f"Vulnerability scan over {len(urls)} URL(s)…")
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as fp:
            fp.write("\n".join(urls))
            listfile = fp.name
        cmd = [self.settings.nuclei, "-l", listfile, "-jsonl", "-silent", "-nc", "-no-interactsh",
               "-severity", "low,medium,high,critical", "-timeout", "10", "-rl", "50",
               "-ud", self.settings.nuclei_templates, *self._hdr_args(auth, "-H")]
        out, err, _ = await self._run(cmd)
        Path(listfile).unlink(missing_ok=True)
        count = 0
        for line in out.splitlines():
            try:
                d = json.loads(line)
            except ValueError:
                continue
            count += 1
            info = d.get("info", {})
            sev = _RISK.get(str(info.get("severity", "info")).lower(), "info")
            name = info.get("name") or d.get("template-id", "vulnerability")
            matched = d.get("matched-at") or d.get("host", "")
            evidence = ", ".join(d.get("extracted-results", []) or []) or d.get("template-id", "")
            self._record("nuclei", sev, name, matched, evidence or name, "high",
                         (info.get("description") or "Reported by the vulnerability scanner.")[:400])
        if count == 0 and "could not" in (err or "").lower():
            self._log("warning", f"Vuln scan: {redact(err.splitlines()[0]) if err else 'no output'}")
        self._note(f"Vulnerability scan: {count} finding(s).")

    async def _sqlmap(self, url: str, auth: dict[str, str]) -> None:
        self._note(f"SQL injection test: {redact_url(url)}")
        hdrs = self._hdr_args(auth, "-H")
        cmd = [self._python, self.settings.sqlmap, "-u", url, "--batch", "--flush-session",
               "--disable-coloring", "--level=1", "--risk=1", "-v", "0", *hdrs]
        out, _, _ = await self._run(cmd, timeout=min(self.settings.per_tool_seconds, 180))
        if "is vulnerable" in out or "sqlmap identified the following injection point" in out:
            # Pull the parameter/type lines sqlmap prints.
            detail = []
            for line in out.splitlines():
                s = line.strip()
                if s.startswith(("Parameter:", "Type:", "Title:")):
                    detail.append(s)
            self._record("sqlmap", "critical", "SQL injection", url,
                         "; ".join(detail[:4]) or "confirmed an injection point", "high",
                         "A SQL injection point was confirmed in a parameter.")

    async def _dalfox(self, url: str, auth: dict[str, str]) -> None:
        self._note(f"XSS test: {redact_url(url)}")
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fp:
            outfile = fp.name
        cmd = [self.settings.dalfox, "url", url, "--format", "json", "-o", outfile,
               "--skip-waf-probe", "--silence", "--timeout", "10",
               *self._hdr_args(auth, "-H")]
        await self._run(cmd, timeout=min(self.settings.per_tool_seconds, 180))
        try:
            text = Path(outfile).read_text(encoding="utf-8").strip()
            data = json.loads(text) if text else []
        except (OSError, ValueError):
            data = []
        finally:
            Path(outfile).unlink(missing_ok=True)
        # dalfox v2 emits a top-level list; v3 wraps results in {"findings": [...]}.
        items = data.get("findings", []) if isinstance(data, dict) else data
        for item in items if isinstance(items, list) else []:
            poc = item.get("data") or item.get("poc") or url
            param = item.get("param", "")
            self._record("dalfox", "high", "Cross-site scripting (XSS)", poc,
                         f"param {param}: {item.get('message_str') or item.get('type', 'XSS')}"[:200],
                         "high", "A reflected/DOM XSS vector was confirmed.")

    # ---- findings -----------------------------------------------------------
    def _record(self, tool: str, severity: str, name: str, where: str, evidence: str,
                confidence: str, description: str) -> None:
        # `tool` is the internal driver; `label` is the generic stage shown to the user.
        label = _STAGE.get(tool, tool)
        check_id = f"{label}-" + name.lower().replace(" ", "-")[:40]
        finding = self._findings.setdefault(check_id, {
            "id": check_id, "name": f"{name} ({label})", "severity": severity,
            "kind": "tool", "tool": label, "verified": tool in ("sqlmap", "dalfox", "nuclei"),
            "description": redact(description), "tested": 0, "failed": 0,
            "status": "fail", "examples": [],
        })
        finding["tested"] += 1
        finding["failed"] += 1
        if len(finding["examples"]) < 20:
            finding["examples"].append({"url": redact_url(where), "evidence": redact(evidence)[:200],
                                        "confidence": confidence})
        if severity != "info":
            self.emit({"type": "log", "level": "finding", "message": f"{tool}: {name} on {redact_url(where)}"})
        self.emit({"type": "check", "check": finding})

    def summaries(self) -> list[dict[str, Any]]:
        return list(self._findings.values())

    def findings(self) -> list[dict[str, Any]]:
        return [f for f in self._findings.values() if f["failed"]]
