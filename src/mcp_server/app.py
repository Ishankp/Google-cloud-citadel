from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from fastapi import FastAPI
from pydantic import BaseModel, Field


app = FastAPI(title="Cloud-Citadel GitLab MCP")


class ProjectReportRequest(BaseModel):
    project_url: str = Field(..., min_length=3)
    application_name: str = Field(..., min_length=1)
    goal: str = Field(..., min_length=1)


class RemediationRequest(BaseModel):
    project_url: str = Field(..., min_length=3)
    attack_findings: list[dict[str, Any]] = Field(default_factory=list)


@dataclass
class GitLabState:
    issues: list[dict[str, Any]] = field(default_factory=list)
    issue_counter: int = 1


STATE = GitLabState()


def heuristic_findings(project_url: str, application_name: str, goal: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    lowered = f"{project_url} {application_name} {goal}".lower()

    if any(token in lowered for token in ["public", "demo", "sample"]):
        findings.append(
            {
                "title": "Public-facing surface detected",
                "severity": "medium",
                "evidence": "The requested project looks like a public-facing or demo environment.",
                "recommendation": "Confirm authentication and restrict test access.",
            }
        )
    if any(token in lowered for token in ["secret", "key", "token"]):
        findings.append(
            {
                "title": "Sensitive artifact keyword present",
                "severity": "high",
                "evidence": "The request mentions secret-like content.",
                "recommendation": "Review secret handling and storage before rollout.",
            }
        )
    if "prod" in lowered:
        findings.append(
            {
                "title": "Production scope",
                "severity": "high",
                "evidence": "The target is likely production or production-like.",
                "recommendation": "Use stricter approval and remediation workflows.",
            }
        )

    if not findings:
        findings.append(
            {
                "title": "No obvious weak signals",
                "severity": "low",
                "evidence": "The request did not match any simple heuristic indicators.",
                "recommendation": "Proceed with a standard review workflow.",
            }
        )
    return findings


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/tools/gitlab/project-report")
async def project_report(request: ProjectReportRequest) -> dict[str, Any]:
    findings = heuristic_findings(request.project_url, request.application_name, request.goal)
    return {
        "project_url": request.project_url,
        "application_name": request.application_name,
        "goal": request.goal,
        "summary": f"Generated {len(findings)} simulated finding(s) for {request.application_name}.",
        "findings": findings,
        "next_actions": [
            "Review the highest-severity finding",
            "Create a remediation issue",
            "Re-run once patches are simulated",
        ],
    }


@app.post("/tools/gitlab/remediation-plan")
async def remediation_plan(request: RemediationRequest) -> dict[str, Any]:
    actions: list[dict[str, Any]] = []
    for finding in request.attack_findings:
        title = str(finding.get("title", "finding"))
        actions.append(
            {
                "title": f"Remediate: {title}",
                "priority": finding.get("severity", "medium"),
                "proposal": finding.get("recommendation", "Review and patch."),
            }
        )
    if not actions:
        actions.append({"title": "No-op remediation", "priority": "low", "proposal": "No changes required."})

    return {
        "project_url": request.project_url,
        "summary": f"Prepared {len(actions)} simulated remediation action(s).",
        "actions": actions,
    }


@app.post("/tools/gitlab/create-issue")
async def create_issue(payload: dict[str, Any]) -> dict[str, Any]:
    issue = {
        "id": STATE.issue_counter,
        "title": payload.get("title", "Untitled issue"),
        "description": payload.get("description", ""),
        "project_url": payload.get("project_url", ""),
        "status": "open",
    }
    STATE.issue_counter += 1
    STATE.issues.append(issue)
    return issue