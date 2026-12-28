"""Samples RAM, CPU and GPU use for the live console."""

import asyncio
import json
import re
import subprocess
from collections.abc import Callable
from typing import Any

import psutil

MB = 1024 * 1024
_UNITS = {"b": 1, "kb": 1e3, "mb": 1e6, "gb": 1e9, "kib": 1024, "mib": MB, "gib": 1024**3}
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)  # no console flashes on Windows


def parse_size(text: str) -> float | None:
    """'108.5MiB' -> megabytes (MiB)."""
    match = re.match(r"\s*([\d.]+)\s*([a-z]+)", text, re.I)
    if not match or match.group(2).lower() not in _UNITS:
        return None
    return round(float(match.group(1)) * _UNITS[match.group(2).lower()] / MB, 1)


def _run(args: list[str]) -> str | None:
    try:
        out = subprocess.run(args, capture_output=True, text=True, timeout=20, creationflags=_NO_WINDOW)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return out.stdout if out.returncode == 0 else None


def lab_containers(prefix: str = "dast-lab") -> list[dict[str, Any]] | None:
    out = _run(["docker", "stats", "--no-stream", "--format", "{{json .}}"])
    if out is None:
        return None
    rows = []
    for line in out.splitlines():
        try:
            data = json.loads(line)
        except ValueError:
            continue
        name = data.get("Name", "")
        if name.startswith(prefix):
            try:
                cpu = float(data.get("CPUPerc", "0").rstrip("%") or 0)
            except ValueError:
                cpu = None
            rows.append({"name": name, "mem_mb": parse_size(data.get("MemUsage", "").split("/")[0]), "cpu_percent": cpu})
    return sorted(rows, key=lambda r: r["name"])


def gpu() -> dict[str, float] | None:
    out = _run(["nvidia-smi", "--query-gpu=memory.used,memory.total,utilization.gpu",
                "--format=csv,noheader,nounits"])
    if not out:
        return None
    try:
        used, total, util = (float(x) for x in out.splitlines()[0].split(","))
    except ValueError:
        return None
    return {"used_mb": used, "total_mb": total, "util_percent": util}


def process_mb(name_part: str) -> float | None:
    """Total RAM of processes whose name contains `name_part`, or None if none run."""
    total, found = 0.0, False
    for proc in psutil.process_iter(["name", "memory_info"]):
        info = proc.info
        if name_part in (info["name"] or "").lower() and info["memory_info"]:
            total += info["memory_info"].rss / MB
            found = True
    return round(total, 1) if found else None


class ResourceMonitor:
    def __init__(self, emit: Callable[[dict[str, Any]], None], interval: float = 2.0, slow_interval: float = 5.0):
        self._emit = emit
        self._interval = interval
        self._slow_interval = slow_interval
        self._slow: dict[str, Any] = {}
        self._proc = psutil.Process()
        self._proc.cpu_percent(None)  # the first reading is always 0; prime it
        psutil.cpu_percent(None)

    def start(self) -> list[asyncio.Task[None]]:
        return [asyncio.create_task(self._fast_loop()), asyncio.create_task(self._slow_loop())]

    @staticmethod
    def _sample_slow() -> dict[str, Any]:
        # Docker and nvidia-smi take a second or two, so they run less often, off the event loop.
        return {"containers": lab_containers(), "docker_vm_mb": process_mb("vmmem"),
                "ollama_mb": process_mb("ollama"), "gpu": gpu()}

    async def _slow_loop(self) -> None:
        while True:
            self._slow = await asyncio.to_thread(self._sample_slow)
            await asyncio.sleep(self._slow_interval)

    async def _fast_loop(self) -> None:
        while True:
            memory = psutil.virtual_memory()
            with self._proc.oneshot():
                rss, cpu = self._proc.memory_info().rss, self._proc.cpu_percent(None)
            self._emit({
                "type": "resources",
                "scanner_mb": round(rss / MB, 1),
                "scanner_cpu_percent": round(cpu / (psutil.cpu_count() or 1), 1),
                "system_used_mb": round((memory.total - memory.available) / MB),
                "system_total_mb": round(memory.total / MB),
                "cpu_percent": psutil.cpu_percent(None),
                **self._slow,
            })
            await asyncio.sleep(self._interval)
