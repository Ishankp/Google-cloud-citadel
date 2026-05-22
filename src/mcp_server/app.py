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
    selected_folder: str = Field(default="")
    download_path: str = Field(default="")


class RepositoryTreeRequest(BaseModel):
    project_url: str = Field(..., min_length=3)
    path: str = Field(default="")


class RemediationRequest(BaseModel):
    project_url: str = Field(..., min_length=3)
    attack_findings: list[dict[str, Any]] = Field(default_factory=list)


@dataclass
class GitLabState:
    issues: list[dict[str, Any]] = field(default_factory=list)
    issue_counter: int = 1


STATE = GitLabState()


REPOSITORY_LAYOUT: dict[str, dict[str, list[str]]] = {
    "": {
        "folders": ["backend", "docs", "frontend", "scripts", "src", "tests"],
        "files": ["README.md", "docker-compose.yml", "requirements.txt"],
    },
    "backend": {
        "folders": ["api", "services"],
        "files": ["Dockerfile"],
    },
    "backend/api": {
        "folders": [],
        "files": ["routes.py", "auth.py"],
    },
    "backend/services": {
        "folders": [],
        "files": ["gitlab_service.py", "download_service.py"],
    },
    "docs": {
        "folders": [],
        "files": ["setup.md", "architecture.md"],
    },
    "frontend": {
        "folders": ["public", "src"],
        "files": ["index.html"],
    },
    "frontend/public": {
        "folders": [],
        "files": ["favicon.ico"],
    },
    "frontend/src": {
        "folders": ["components", "pages"],
        "files": ["main.tsx"],
    },
    "frontend/src/components": {
        "folders": [],
        "files": ["FolderBrowser.tsx", "PathSelector.tsx"],
    },
    "frontend/src/pages": {
        "folders": [],
        "files": ["Home.tsx"],
    },
    "scripts": {
        "folders": [],
        "files": ["bootstrap.ps1", "bootstrap.sh"],
    },
    "src": {
        "folders": ["backend_app", "mcp_server", "shared"],
        "files": [],
    },
    "src/backend_app": {
        "folders": ["templates"],
        "files": ["app.py", "mcp_client.py"],
    },
    "src/backend_app/templates": {
        "folders": [],
        "files": ["index.html"],
    },
    "src/mcp_server": {
        "folders": [],
        "files": ["app.py"],
    },
    "src/shared": {
        "folders": [],
        "files": ["README.md"],
    },
    "tests": {
        "folders": [],
        "files": ["test_app.py"],
    },
}


def normalize_path(path: str) -> str:
    cleaned = path.strip().strip("/")
    return cleaned


def build_breadcrumb(path: str) -> list[dict[str, str]]:
    normalized = normalize_path(path)
    crumbs = [{"label": "root", "path": ""}]
    if not normalized:
        return crumbs

    parts = normalized.split("/")
    current = []
    for part in parts:
        current.append(part)
        crumbs.append({"label": part, "path": "/".join(current)})
    return crumbs


def build_tree_response(project_url: str, path: str) -> dict[str, Any]:
    normalized = normalize_path(path)
    layout = REPOSITORY_LAYOUT.get(normalized)
    if layout is None:
        layout = {"folders": [], "files": []}

    return {
        "project_url": project_url,
        "path": normalized,
        "breadcrumb": build_breadcrumb(normalized),
        "folders": [
            {
                "name": folder,
                "path": f"{normalized}/{folder}".strip("/"),
                "kind": "folder",
            }
            for folder in layout["folders"]
        ],
        "files": [
            {
                "name": file_name,
                "path": f"{normalized}/{file_name}".strip("/"),
                "kind": "file",
            }
            for file_name in layout["files"]
        ],
        "can_go_up": bool(normalized),
    }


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


@app.post("/tools/gitlab/repository-tree")
async def repository_tree(request: RepositoryTreeRequest) -> dict[str, Any]:
    return build_tree_response(request.project_url, request.path)


@app.post("/tools/gitlab/project-report")
async def project_report(request: ProjectReportRequest) -> dict[str, Any]:
    findings = heuristic_findings(request.project_url, request.application_name, request.goal)
    selected_folder = request.selected_folder or "root"
    download_path = request.download_path or "temp_code/downloads"
    return {
        "project_url": request.project_url,
        "application_name": request.application_name,
        "goal": request.goal,
        "selected_folder": request.selected_folder,
        "download_path": request.download_path,
        "summary": (
            f"Generated {len(findings)} simulated finding(s) for {request.application_name} "
            f"and prepared a plan for {selected_folder} -> {download_path}."
        ),
        "findings": findings,
        "next_actions": [
            f"Download into {download_path}",
            f"Review the selected folder: {selected_folder}",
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