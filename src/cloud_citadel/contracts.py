from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol


@dataclass(slots=True)
class Finding:
    title: str
    severity: str
    evidence: str
    recommendation: str


@dataclass(slots=True)
class PatchAction:
    name: str
    description: str
    payload: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class AgentReport:
    role: str
    summary: str
    findings: list[Finding] = field(default_factory=list)
    patches: list[PatchAction] = field(default_factory=list)


class TargetApplication(Protocol):
    name: str

    def manifest(self) -> dict[str, Any]:
        """Return the static description of the emulated cloud app."""

    def snapshot(self) -> dict[str, Any]:
        """Return the current runtime state of the target app."""

    def apply_patch(self, patch: PatchAction) -> dict[str, Any]:
        """Apply a simulated patch and return the updated state."""
