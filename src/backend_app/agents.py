from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import httpx


@dataclass(slots=True)
class AgentResult:
    role: str
    summary: str
    details: dict[str, Any]


class MCPClient:
    def __init__(self, base_url: str) -> None:
        self.base_url = base_url.rstrip("/")

    async def project_report(self, project_url: str, application_name: str, goal: str) -> dict[str, Any]:
        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.post(
                f"{self.base_url}/tools/gitlab/project-report",
                json={
                    "project_url": project_url,
                    "application_name": application_name,
                    "goal": goal,
                },
            )
            response.raise_for_status()
            return response.json()

    async def remediation_plan(self, project_url: str, attack_findings: list[dict[str, Any]]) -> dict[str, Any]:
        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.post(
                f"{self.base_url}/tools/gitlab/remediation-plan",
                json={
                    "project_url": project_url,
                    "attack_findings": attack_findings,
                },
            )
            response.raise_for_status()
            return response.json()


class AttackerAgent:
    def __init__(self, mcp_client: MCPClient) -> None:
        self.mcp_client = mcp_client

    async def run(self, project_url: str, application_name: str, goal: str) -> AgentResult:
        report = await self.mcp_client.project_report(project_url, application_name, goal)
        return AgentResult(
            role="attacker",
            summary=report["summary"],
            details=report,
        )


class DefenderAgent:
    def __init__(self, mcp_client: MCPClient) -> None:
        self.mcp_client = mcp_client

    async def run(self, project_url: str, attack_result: AgentResult) -> AgentResult:
        findings = attack_result.details.get("findings", [])
        plan = await self.mcp_client.remediation_plan(project_url, findings)
        return AgentResult(
            role="defender",
            summary=plan["summary"],
            details=plan,
        )
