"""Minimal MCP service implementation used by the Cloud-Citadel demo.

This module exposes a tiny API that either proxies requests to the GitLab
API (when a `GITLAB_API_KEY` is set) or returns mocked responses so the
frontend remains functional in offline/demo environments.
"""

from __future__ import annotations

from typing import Any
import os
import tarfile
from pathlib import Path
from urllib.parse import urlparse, quote_plus

import httpx
from fastapi import FastAPI
from pydantic import BaseModel, Field


app = FastAPI(title="Cloud-Citadel GitLab MCP (minimal)")


class DownloadFolderRequest(BaseModel):
    project_url: str = Field(..., min_length=3)
    path: str = Field(default="")
    download_path: str = Field(default="temp_code/downloads")



class RepositoryTreeRequest(BaseModel):
    project_url: str = Field(..., min_length=3)
    path: str = Field(default="")


class ProjectReportRequest(BaseModel):
    project_url: str = Field(..., min_length=3)
    application_name: str = Field(default="app")
    goal: str = Field(default="")
    selected_folder: str = Field(default="")
    download_path: str = Field(default="temp_code/downloads")


class RemediationRequest(BaseModel):
    project_url: str = Field(..., min_length=3)
    attack_findings: list[dict[str, Any]] = Field(default_factory=list)


# Simple in-memory state for create-issue
class _State:
    def __init__(self) -> None:
        self.issue_counter = 1
        self.issues: list[dict[str, Any]] = []


STATE = _State()


async def fetch_gitlab_tree(project_url: str, path: str, token: str | None) -> dict[str, Any]:
    """Fetch repository tree from GitLab API and convert to the UI format.

    Returns a dict with keys: path, breadcrumb, folders, files
    """
    parsed = urlparse(project_url)
    project_path = parsed.path.lstrip("/")
    if not project_path:
        raise RuntimeError("Invalid project_url: missing path")

    api_base = f"{parsed.scheme}://{parsed.netloc}/api/v4"
    project_id = quote_plus(project_path)
    endpoint = f"{api_base}/projects/{project_id}/repository/tree"

    params = {"path": path or "", "per_page": 100}
    headers = {}
    if token:
        headers["PRIVATE-TOKEN"] = token

    async with httpx.AsyncClient(timeout=30.0) as client:
        resp = await client.get(endpoint, params=params, headers=headers)
        resp.raise_for_status()
        items = resp.json()

    folders = []
    files = []
    for item in items:
        if item.get("type") == "tree":
            folders.append({"name": item.get("name"), "path": item.get("path")})
        else:
            files.append({"name": item.get("name"), "path": item.get("path")})

    # Build breadcrumb
    parts = [p for p in (path or "").split("/") if p]
    breadcrumb = [{"label": "root", "path": ""}]
    cur = ""
    for part in parts:
        cur = f"{cur}/{part}".lstrip("/")
        breadcrumb.append({"label": part, "path": cur})

    return {"path": path or "", "breadcrumb": breadcrumb, "folders": folders, "files": files}


def build_tree_response(project_url: str, path: str) -> dict[str, Any]:
    """Return a simple mocked tree response when GitLab API is unavailable."""
    # Simple mock shows a few common folder names and no files
    parts = [p for p in (path or "").split("/") if p]
    breadcrumb = [{"label": "root", "path": ""}]
    cur = ""
    for part in parts:
        cur = f"{cur}/{part}".lstrip("/")
        breadcrumb.append({"label": part, "path": cur})

    folders = [
        {"name": "src", "path": (f"{path}/src".lstrip("/")) if path else "src"},
        {"name": "tests", "path": (f"{path}/tests".lstrip("/")) if path else "tests"},
    ]
    files = []
    return {"path": path or "", "breadcrumb": breadcrumb, "folders": folders, "files": files}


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
    part = (path or 'root').replace('/', '_')
    filename = f"{safe_name}__{part}.tar.gz"
    file_path = dest_dir / filename
    file_path.write_bytes(content)

    extracted_dir = dest_dir / filename.removesuffix(".tar.gz")
    _safe_extract_tar(file_path, extracted_dir)

    return {"saved_path": str(file_path), "filename": filename, "extracted_path": str(extracted_dir)}


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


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