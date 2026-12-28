"""A human-readable log of what the LLM did during a scan.

The raw model-server (Ollama/llama.cpp) log only shows token counts and timings; it
has no idea what an "attack" is. The reasoning — which endpoint, which parameter,
which attack type and why, and the verdicts — lives in our agent. This writer taps
the console's event stream and turns those events into plain English, one file per
run (``llm-activity.log`` in the run folder), so you can read exactly what the model
thought and every API call it made, without decoding llama.cpp internals.
"""

from datetime import datetime
from pathlib import Path
from typing import Any


def _clock(ts: float | None) -> str:
    if not ts:
        return datetime.now().strftime("%H:%M:%S")
    return datetime.fromtimestamp(ts).strftime("%H:%M:%S")


class ActivityLog:
    def __init__(self, path: Path) -> None:
        self._f = path.open("w", encoding="utf-8")
        self._calls = 0
        self._tokens = 0

    def _w(self, line: str = "") -> None:
        self._f.write(line + "\n")
        self._f.flush()

    def handle(self, e: dict[str, Any]) -> None:
        """Called for every event on the bus; ignores the ones it doesn't narrate."""
        try:
            self._handle(e)
        except Exception:  # noqa: BLE001 — a logging hiccup must never break a scan
            pass

    def _handle(self, e: dict[str, Any]) -> None:
        kind = e.get("type")
        ts = _clock(e.get("ts"))
        if kind == "scan.started":
            self._w("LLM ACTIVITY LOG")
            self._w(f"Target:  {e.get('target')}")
            self._w(f"Engine:  {e.get('engine')}")
            self._w(f"Started: {ts}")
            self._w("=" * 66)
            self._w("Legend: API CALL = one request to the model; PLAN = attacks the "
                    "model chose; RUN = a test sent to the target; verdict = the model's ruling.")
            self._w("")
        elif kind == "llm":
            self._calls += 1
            self._tokens = e.get("total_tokens", self._tokens)
            ms = e.get("ms")
            dur = f" in {ms / 1000:.1f}s" if ms else ""
            what = e.get("action") or e.get("role") or "call"
            self._w(f"[{ts}] API CALL #{self._calls} - {what}  "
                    f"({e.get('prompt_tokens', '?')} in -> {e.get('completion_tokens', '?')} out "
                    f"= {e.get('tokens', '?')} tokens{dur}; model {e.get('model')})")
        elif kind == "agent":
            self._agent(ts, e)
        elif kind == "check":
            check = e.get("check") or {}
            triage = check.get("triage")
            if triage:
                self._w(f"[{ts}] TRIAGE - {check.get('name')}: "
                        f"{str(triage.get('assessment', '')).replace('_', ' ').upper()} - "
                        f"{triage.get('explanation', '')}")
        elif kind == "scan.finished":
            self._w("")
            self._w("=" * 66)
            self._w(f"[{ts}] FINISHED ({e.get('status')}). "
                    f"{self._calls} API call(s), {self._tokens} tokens in total.")

    def _agent(self, ts: str, e: dict[str, Any]) -> None:
        phase = e.get("phase")
        if phase == "plan":
            actions = e.get("actions", [])
            self._w(f"[{ts}] PLAN (round {e.get('round')}) - the model chose {len(actions)} attack(s) to try:")
            for a in actions:
                why = f'  <- "{a.get("why")}"' if a.get("why") else ""
                self._w(f"          - {str(a.get('attack', '')).upper()} on "
                        f"'{a.get('param')}' of {a.get('path')}{why}")
        elif phase == "test":
            # Only the LLM engine's own tests carry a parameter; ZAP/combined reuse this
            # event to report a bare progress percent, which we don't narrate here.
            if e.get("param"):
                self._w(f"[{ts}]   RUN test {e.get('n')}/{e.get('total')}: "
                        f"{e.get('attack')} on '{e.get('param')}' of {e.get('path')} "
                        f"({e.get('payloads')} payload(s))")
        elif phase == "verdict":
            mark = "*** VULNERABLE" if e.get("vulnerable") else "    safe"
            exp = f'  <- "{e.get("explanation")}"' if e.get("explanation") else ""
            self._w(f"[{ts}] {mark}: {e.get('attack')} on '{e.get('param')}' of "
                    f"{e.get('path')} ({e.get('confidence')} confidence){exp}")
        elif phase == "note":
            self._w(f"[{ts}] NOTE: {e.get('message')}")
        elif phase == "done":
            self._w(f"[{ts}] Engine done: {e.get('executed')} test(s) run, {e.get('findings')} flagged.")

    def close(self) -> None:
        try:
            self._f.close()
        except Exception:  # noqa: BLE001
            pass
