from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
import os
import tarfile
from pathlib import Path
from urllib.parse import urlparse, quote_plus

import httpx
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


class DownloadFolderRequest(BaseModel):
    project_url: str = Field(..., min_length=3)
    path: str = Field(default="")
    download_path: str = Field(default="temp_code/downloads")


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


def _safe_extract_tar(archive_path: Path, destination: Path) -> None:
    destination.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive_path, "r:gz") as archive:
        archive.extractall(destination)


async def fetch_gitlab_archive_and_save(project_url: str, path: str, download_path: str, token: str | None) -> dict[str, Any]:
    parsed = urlparse(project_url)
    project_path = parsed.path.lstrip("/")
    if not project_path:
        raise RuntimeError("Invalid project_url: missing path")

    api_base = f"{parsed.scheme}://{parsed.netloc}/api/v4"
    project_id = quote_plus(project_path)
    endpoint = f"{api_base}/projects/{project_id}/repository/archive"

    params = {"path": path or ""}
    headers = {}
    if token:
        headers["PRIVATE-TOKEN"] = token

    async with httpx.AsyncClient(timeout=120.0) as client:
        resp = await client.get(endpoint, params=params, headers=headers)
        resp.raise_for_status()
        content = resp.content

    # Ensure download directory exists within workspace
    workspace_root = Path(__file__).resolve().parents[2]
    dest_dir = workspace_root / download_path
    dest_dir.mkdir(parents=True, exist_ok=True)

    safe_name = project_path.replace('/', '_')
    part = normalize_path(path) or 'root'
    part_safe = part.replace('/', '_')
    filename = f"{safe_name}__{part_safe}.tar.gz"
    file_path = dest_dir / filename
    file_path.write_bytes(content)

    extracted_dir = dest_dir / filename.removesuffix(".tar.gz")
    _safe_extract_tar(file_path, extracted_dir)

    return {"saved_path": str(file_path), "filename": filename, "extracted_path": str(extracted_dir)}


async def fetch_gitlab_tree(project_url: str, path: str, token: str | None) -> dict[str, Any]:
    """Fetch repository tree from a real GitLab instance. Returns same shape as build_tree_response.

    If token is None or request fails, raise an exception so caller can fallback to mock.
    """
    if not token:
        raise RuntimeError("No GITLAB_API_KEY available")

    parsed = urlparse(project_url)
    project_path = parsed.path.lstrip("/")
    if not project_path:
        raise RuntimeError("Invalid project_url: missing path")

    api_base = f"{parsed.scheme}://{parsed.netloc}/api/v4"
    project_id = quote_plus(project_path)
    endpoint = f"{api_base}/projects/{project_id}/repository/tree"

    params = {"path": path or "", "per_page": 100}
    headers = {"PRIVATE-TOKEN": token}

    async with httpx.AsyncClient(timeout=20.0) as client:
        resp = await client.get(endpoint, params=params, headers=headers)
        resp.raise_for_status()
        items = resp.json()

    # items is a list of dicts with keys: id, name, type ('tree' or 'blob'), path
    folders = [
        {"name": it["name"], "path": it["path"], "kind": "folder"}
        for it in items
        if it.get("type") == "tree"
    ]
    files = [
        {"name": it["name"], "path": it["path"], "kind": "file"}
        for it in items
        if it.get("type") == "blob"
    ]

    breadcrumb = build_breadcrumb(path)

    return {
        "project_url": project_url,
        "path": path or "",
        "breadcrumb": breadcrumb,
        "folders": folders,
        "files": files,
        "can_go_up": bool(path),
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
    token = os.getenv("GITLAB_API_KEY")
    if token:
        token = token.strip().strip('"').strip("'")
    try:
        # Try real GitLab API
        if token:
            return await fetch_gitlab_tree(request.project_url, request.path, token)
        # Otherwise fall back to mock
        return build_tree_response(request.project_url, request.path)
    except Exception:
        # On any failure, return the mock layout so UI remains functional
        return build_tree_response(request.project_url, request.path)


@app.post("/tools/gitlab/download")
async def download_folder(request: DownloadFolderRequest) -> dict[str, Any]:
    token = os.getenv("GITLAB_API_KEY")
    if token:
        token = token.strip().strip('"').strip("'")
    try:
        result = await fetch_gitlab_archive_and_save(request.project_url, request.path, request.download_path, token)
        return {"status": "ok", "result": result}
    except Exception as exc:
        return {"status": "error", "error": str(exc)}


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