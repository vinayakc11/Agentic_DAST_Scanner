"""Uses the configured LLM to explain each finding and judge whether it is real.

This is the one place a scan calls the model. The finding and its evidence come
from the deterministic checks; the model only comments on them, so it cannot
invent a vulnerability. Its output is advisory and labelled as the model's view.
"""

from collections.abc import Callable
from typing import Any, Literal

from pydantic import BaseModel, Field

from .llm import LLM, LLMError, untrusted

Emit = Callable[[dict[str, Any]], None]

_SYSTEM = (
    "You are a security analyst reviewing one finding from an automated web scanner. "
    "The finding and its evidence are facts produced by deterministic checks; do not dispute them. "
    "Judge how real the issue looks from the evidence, explain it plainly for a developer, and give a fix. "
    "Be concise."
)


class Verdict(BaseModel):
    assessment: Literal["confirmed", "likely", "uncertain", "false_positive"]
    explanation: str = Field(max_length=800)
    remediation: str = Field(max_length=800)


class TriageRunner:
    def __init__(self, llm: LLM, emit: Emit = lambda _: None, role: str = "triage") -> None:
        self.llm = llm
        self.emit = emit
        self.role = role
        self.available = True

    async def run(self, checks: list[dict[str, Any]]) -> None:
        failing = [c for c in checks if c["failed"]]
        if not failing:
            return
        self.emit({"type": "log", "level": "info", "message": f"Triaging {len(failing)} finding(s) with the model"})
        for i, check in enumerate(failing):
            self.emit({"type": "progress", "frac": i / len(failing)})
            example = check["examples"][0] if check["examples"] else {"url": "(various)", "evidence": ""}
            user = (
                f"Check: {check['name']}\n"
                f"Type: {check['kind']}\n"
                f"Reported severity: {check['severity']}\n"
                f"Locations affected: {check['failed']}\n"
                f"Example location: {example['url']}\n"
                f"Evidence (captured from the target):\n{untrusted(example['evidence'])}"
            )
            try:
                verdict = await self.llm.ask(self.role, _SYSTEM, user, Verdict,
                                             context=f"triage: {check['name']}")
            except LLMError as exc:
                # The model is down or misconfigured; stop rather than retry every finding.
                self.available = False
                self.emit({"type": "log", "level": "warning", "message": f"Triage stopped: {exc}"})
                return
            check["triage"] = verdict.model_dump()
            self.emit({"type": "check", "check": check})  # re-emit so the console shows the verdict
