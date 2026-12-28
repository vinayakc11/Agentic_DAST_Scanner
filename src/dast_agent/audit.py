"""Append-only, hash-chained JSONL log with one file per run.

The chain reveals edited, reordered or removed entries in the middle of a log.
It is not signed, so it cannot stop someone rewriting the whole file or
cutting entries off the end.
"""

import hashlib
import json
import os
import secrets
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


def _digest(entry: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(entry, sort_keys=True).encode()).hexdigest()


class AuditLog:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self._file = path.open("x", encoding="utf-8")  # never append to an older run
        self._lock = threading.Lock()
        self._prev = GENESIS
        self._seq = 0

    def write(self, event: str, **data: Any) -> None:
        """Callers must redact `data`. Raises if the entry cannot be stored."""
        with self._lock:
            entry = {
                "seq": self._seq,
                "time": datetime.now(timezone.utc).isoformat(),
                "event": event,
                "data": data,
                "prev": self._prev,
            }
            entry["hash"] = _digest(entry)
            self._file.write(json.dumps(entry) + "\n")
            self._file.flush()
            os.fsync(self._file.fileno())
            self._prev = entry["hash"]
            self._seq += 1

    def close(self) -> None:
        self._file.close()


def new_audit(runs: Path) -> AuditLog:
    """Start a log in a fresh run folder under `runs`."""
    run_id = f"{datetime.now():%Y%m%d-%H%M%S}-{secrets.token_hex(3)}"
    return AuditLog(runs / run_id / "audit.jsonl")


def verify(path: Path) -> int:
    """Return the number of entries, or raise ValueError at the first bad one."""
    prev, count = GENESIS, 0
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            entry = json.loads(line)
            stored = entry.pop("hash")
            ok = entry["seq"] == count and entry["prev"] == prev and _digest(entry) == stored
        except (ValueError, KeyError, TypeError, AttributeError):
            ok = False
        if not ok:
            raise ValueError(f"audit log broken at line {count + 1}")
        prev, count = stored, count + 1
    return count
