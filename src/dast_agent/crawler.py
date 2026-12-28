"""Maps a target's pages and endpoints. Sends GET requests only, through the gateway."""

import asyncio
import hashlib
import json
import posixpath
import re
import secrets
from collections.abc import Callable
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import httpx

from .checks import CheckRunner
from .gateway import HALT_REASONS, Gateway, PolicyViolation, Result, TargetError, origin
from .redact import redact, redact_url

Emit = Callable[[dict[str, Any]], None]

_STATIC = {
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".avif", ".bmp", ".css", ".map",
    ".woff", ".woff2", ".ttf", ".eot", ".otf", ".mp3", ".mp4", ".webm", ".wav", ".pdf",
}
# Quoted absolute paths in JavaScript, such as "/api/Products".
_JS_PATH = re.compile(r"""["'`](/[A-Za-z_][\w\-./]{0,150})["'`]""")
_SEEDS = ("/robots.txt", "/sitemap.xml", "/.well-known/security.txt")
_MAX_JS_PATHS = 500


class _Parser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.forms: list[dict[str, Any]] = []
        self._form: dict[str, Any] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag in ("a", "area", "link", "iframe", "frame", "script") and (a.get("href") or a.get("src")):
            self.links.append(a.get("href") or a["src"])
        elif tag == "form":
            self._form = {"action": a.get("action", ""), "method": (a.get("method") or "GET").upper(), "inputs": []}
            self.forms.append(self._form)
        elif tag in ("input", "select", "textarea", "button") and self._form is not None and a.get("name"):
            self._form["inputs"].append(a["name"])

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self._form = None


@dataclass
class Endpoint:
    method: str
    path: str
    params: set[str] = field(default_factory=set)
    samples: dict[str, str] = field(default_factory=dict)  # an example value seen for a param
    sources: set[str] = field(default_factory=set)
    status: int | None = None
    content_type: str = ""
    fallback: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "method": self.method, "path": redact(self.path), "params": sorted(self.params),
            "samples": {k: redact(v) for k, v in self.samples.items()},
            "sources": sorted(self.sources), "status": self.status, "content_type": self.content_type,
            "fallback": self.fallback,
        }


def _absolute(base: httpx.URL, link: str) -> str | None:
    try:
        return str(base.join(link.strip()))
    except (httpx.InvalidURL, ValueError, TypeError):
        return None


class Crawler:
    def __init__(
        self, gateway: Gateway, emit: Emit = lambda _: None, *,
        max_pages: int = 150, max_depth: int = 4, workers: int = 3,
    ) -> None:
        self.gateway = gateway
        self.emit = emit
        self.max_pages = max_pages
        self.max_depth = max_depth
        self.workers = workers
        self.checks = CheckRunner()
        self.endpoints: dict[tuple[str, str], Endpoint] = {}
        self.pages: list[dict[str, Any]] = []
        self.blocked: list[dict[str, str]] = []
        self.external: set[str] = set()
        self.halted: str | None = None
        self.start = ""
        self._seen: set[str] = set()
        self._queue: asyncio.Queue[tuple[str, int]] = asyncio.Queue()
        self._origin: tuple[str, str, int | None] | None = None
        self._start_path = "/"
        self._fallback_hash: str | None = None

    async def run(self, start: str, seed_urls: list[str] = ()) -> dict[str, Any]:
        url = httpx.URL(start)
        self.start, self._origin, self._start_path = start, origin(url), url.path or "/"
        await self._learn_fallback(url)
        self._enqueue(str(url), 0, "start")
        for seed in _SEEDS:
            self._enqueue(str(url.join(seed)), 1, "seed")
        for seed in seed_urls:  # user-supplied entry points, kept only if in scope
            if origin(httpx.URL(seed)) == self._origin:
                self._enqueue(seed, 0, "seed-url")
        workers = [asyncio.create_task(self._work()) for _ in range(self.workers)]
        try:
            await self._queue.join()
        finally:
            for worker in workers:
                worker.cancel()
            await asyncio.gather(*workers, return_exceptions=True)
        return self.inventory()

    def inventory(self) -> dict[str, Any]:
        return {
            "start_url": redact_url(self.start),
            "halted": self.halted,
            "pages": self.pages,
            "endpoints": [e.as_dict() for e in sorted(self.endpoints.values(), key=lambda e: (e.path, e.method))],
            "blocked": self.blocked,
            "external_hosts": sorted(self.external),
        }

    async def _learn_fallback(self, url: httpx.URL) -> None:
        """Single-page apps answer unknown paths with their home page; remember it."""
        result = await self._get(str(url.join(f"/dast-probe-{secrets.token_hex(6)}")))
        if result is not None and result.status == 200:
            self._fallback_hash = hashlib.sha256(result.body).hexdigest()

    async def _get(self, url: str) -> Result | None:
        if self.halted:
            return None
        try:
            return await self.gateway.request("GET", url)
        except PolicyViolation as exc:
            reason = str(exc)
            if reason in HALT_REASONS:
                if not self.halted:
                    self.halted = reason
                    self.emit({"type": "log", "level": "warning", "message": f"Crawl halted: {reason}"})
            else:
                self.blocked.append({"url": redact_url(url), "reason": reason})
        except TargetError:
            pass  # the gateway has already reported it
        return None

    async def _work(self) -> None:
        while True:
            url, depth = await self._queue.get()
            try:
                if not self.halted:
                    await self._visit(url, depth)
            except Exception as exc:  # one malformed page must not end the crawl
                self.emit({"type": "log", "level": "error",
                           "message": f"{type(exc).__name__} while reading {redact_url(url)}"})
            finally:
                self._queue.task_done()

    async def _visit(self, url: str, depth: int) -> None:
        result = await self._get(url)
        if result is None:
            return
        parsed = httpx.URL(url)
        ctype = result.headers.get("content-type", "").split(";")[0].strip().lower()
        fallback = (
            self._fallback_hash is not None and result.status == 200 and parsed.path != self._start_path
            and hashlib.sha256(result.body).hexdigest() == self._fallback_hash
        )
        endpoint = self._endpoint("GET", parsed)
        endpoint.status, endpoint.content_type, endpoint.fallback = result.status, ctype, fallback
        self._publish(endpoint)
        self.pages.append({"url": redact_url(url), "status": result.status, "depth": depth, "content_type": ctype})
        self.emit({"type": "page", "url": redact_url(url), "status": result.status, "depth": depth})
        if fallback:
            return  # the home page again: nothing new to check or parse
        for summary in self.checks.run(result):
            self.emit({"type": "check", "check": summary})
        if result.status >= 400:
            return

        text, nxt = result.text, depth + 1
        if "html" in ctype:
            self._from_html(parsed, text, nxt)
        elif "javascript" in ctype or parsed.path.endswith(".js"):
            for path in sorted({m.group(1) for m in _JS_PATH.finditer(text)})[:_MAX_JS_PATHS]:
                if "//" not in path:
                    self._enqueue(_absolute(parsed, path), nxt, "js")
        elif parsed.path.endswith("/robots.txt"):
            for line in text.splitlines():
                rule = re.match(r"(?i)\s*(?:dis)?allow\s*:\s*(\S+)", line)
                sitemap = re.match(r"(?i)\s*sitemap\s*:\s*(\S+)", line)
                if rule and not any(c in rule.group(1) for c in "*$"):
                    self._enqueue(_absolute(parsed, rule.group(1)), nxt, "robots.txt")
                elif sitemap:
                    self._enqueue(_absolute(parsed, sitemap.group(1)), nxt, "robots.txt")
        elif "xml" in ctype:
            for loc in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", text):
                self._enqueue(_absolute(parsed, loc), nxt, "sitemap")

    def _from_html(self, base: httpx.URL, text: str, depth: int) -> None:
        parser = _Parser()
        parser.feed(text)
        parser.close()
        for link in parser.links:
            self._enqueue(_absolute(base, link), depth, "link")
        for form in parser.forms:
            action = _absolute(base, form["action"]) if form["action"] else str(base)
            if action is None:
                continue
            target = httpx.URL(action)
            if origin(target) != self._origin:
                continue
            # Forms are recorded, never submitted. GET forms are only visited without input.
            self._endpoint(form["method"], target, "form", form["inputs"])
            if form["method"] == "GET":
                self._enqueue(action, depth, "form")

    def _enqueue(self, url: str | None, depth: int, source: str) -> None:
        if url is None:
            return
        try:
            parsed = httpx.URL(url).copy_with(fragment=None)
        except (httpx.InvalidURL, ValueError, TypeError):
            return
        if parsed.scheme not in ("http", "https"):
            return
        if origin(parsed) != self._origin:
            if parsed.host:
                self.external.add(f"{parsed.scheme}://{parsed.host}")
            return
        if posixpath.splitext(parsed.path)[1].lower() in _STATIC:
            return
        self._endpoint("GET", parsed, source)
        key = str(parsed)
        if key in self._seen or depth > self.max_depth or len(self._seen) >= self.max_pages:
            return
        self._seen.add(key)
        self._queue.put_nowait((key, depth))

    def _endpoint(self, method: str, url: httpx.URL, source: str | None = None, params: list[str] = ()) -> Endpoint:
        key = (method, url.path or "/")
        endpoint = self.endpoints.get(key)
        is_new = endpoint is None
        if endpoint is None:
            endpoint = self.endpoints[key] = Endpoint(method, url.path or "/")
        before = (len(endpoint.params), len(endpoint.sources))
        for name, value in url.params.multi_items():
            endpoint.params.add(name)
            if value and name not in endpoint.samples:
                endpoint.samples[name] = value
        endpoint.params.update(params)
        if source:
            endpoint.sources.add(source)
        if is_new or before != (len(endpoint.params), len(endpoint.sources)):
            self._publish(endpoint)
        return endpoint

    def _publish(self, endpoint: Endpoint) -> None:
        self.emit({"type": "endpoint", "endpoint": endpoint.as_dict()})


def save_results(run_dir: Path, inventory: dict[str, Any], checks: list[dict[str, Any]]) -> None:
    (run_dir / "inventory.json").write_text(json.dumps(inventory, indent=2), encoding="utf-8")
    failing = [c for c in checks if c["failed"]]
    (run_dir / "findings.json").write_text(json.dumps(failing, indent=2), encoding="utf-8")
