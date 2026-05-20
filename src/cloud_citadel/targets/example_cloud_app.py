from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from cloud_citadel.contracts import PatchAction


@dataclass(slots=True)
class ExampleCloudApp:
    name: str = "example-gcp-app"
    auth_public_access: bool = True
    admin_path_exposed: bool = True
    secrets_in_metadata: bool = True
    runtime_state: dict[str, Any] = field(default_factory=lambda: {"healthy": True, "version": "1.0.0"})

    def manifest(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "auth": {"public_access": self.auth_public_access},
            "network": {"admin_path_exposed": self.admin_path_exposed},
            "data": {"secrets_in_metadata": self.secrets_in_metadata},
            "runtime": dict(self.runtime_state),
        }

    def snapshot(self) -> dict[str, Any]:
        state = self.manifest()
        state["layer"] = "target-app"
        return state

    def apply_patch(self, patch: PatchAction) -> dict[str, Any]:
        payload = patch.payload
        if "public_access" in payload:
            self.auth_public_access = bool(payload["public_access"])
        if "admin_path_exposed" in payload:
            self.admin_path_exposed = bool(payload["admin_path_exposed"])
        if "secrets_in_metadata" in payload:
            self.secrets_in_metadata = bool(payload["secrets_in_metadata"])

        self.runtime_state["last_patch"] = patch.name
        self.runtime_state["patched"] = True
        return self.snapshot()


def build_target_app() -> ExampleCloudApp:
    return ExampleCloudApp()
