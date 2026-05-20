from __future__ import annotations

import importlib
import json
import os
import threading
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from cloud_citadel.agents import AttackerAgent, DefenderAgent
from cloud_citadel.contracts import AgentReport, TargetApplication


def load_target_app() -> TargetApplication:
    module_name = os.getenv("CLOUD_CITADEL_TARGET_MODULE", "cloud_citadel.targets.example_cloud_app")
    module = importlib.import_module(module_name)
    if not hasattr(module, "build_target_app"):
        raise RuntimeError(f"Target module {module_name} must expose build_target_app().")
    target = module.build_target_app()
    if not hasattr(target, "manifest") or not hasattr(target, "apply_patch"):
        raise RuntimeError(f"Target from {module_name} does not implement the target app contract.")
    return target


def report_to_dict(report: AgentReport) -> dict[str, Any]:
    return {
        "role": report.role,
        "summary": report.summary,
        "findings": [asdict(finding) for finding in report.findings],
        "patches": [asdict(patch) for patch in report.patches],
    }


def run_cycle(target: TargetApplication) -> dict[str, Any]:
    attacker = AttackerAgent()
    defender = DefenderAgent()

    attack_report = attacker.run(target)
    defense_report = defender.run(target, attack_report)

    return {
        "target": target.snapshot(),
        "attack_report": report_to_dict(attack_report),
        "defense_report": report_to_dict(defense_report),
    }


class RuntimeState:
    def __init__(self, target: TargetApplication) -> None:
        self.target = target
        self.lock = threading.Lock()
        self.latest_cycle = run_cycle(target)

    def refresh(self) -> dict[str, Any]:
        with self.lock:
            self.latest_cycle = run_cycle(self.target)
            return self.latest_cycle


def make_handler(state: RuntimeState) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def _write_json(self, status: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload, indent=2).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/health":
                self._write_json(200, {"status": "ok"})
                return
            if self.path == "/state":
                self._write_json(200, state.latest_cycle)
                return
            if self.path == "/manifest":
                self._write_json(200, state.target.manifest())
                return
            self._write_json(404, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            if self.path == "/run":
                self._write_json(200, state.refresh())
                return
            self._write_json(404, {"error": "not found"})

        def log_message(self, format: str, *args: Any) -> None:
            return

    return Handler


def main() -> None:
    host = os.getenv("CLOUD_CITADEL_HOST", "0.0.0.0")
    port = int(os.getenv("CLOUD_CITADEL_PORT", "8080"))
    target = load_target_app()
    state = RuntimeState(target)
    handler = make_handler(state)

    print(json.dumps(state.latest_cycle, indent=2))
    server = ThreadingHTTPServer((host, port), handler)
    print(f"Cloud-Citadel runtime listening on http://{host}:{port}")
    server.serve_forever()


if __name__ == "__main__":
    main()