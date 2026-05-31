from __future__ import annotations

import os
import tarfile
from pathlib import Path
from typing import Any
from urllib.parse import quote_plus, urlparse

import httpx
from fastapi import FastAPI
from pydantic import BaseModel, Field


app = FastAPI(title="Cloud-Citadel GitLab MCP")


class RepositoryTreeRequest(BaseModel):
    project_url: str = Field(..., min_length=3)
    path: str = Field(default="")


class DownloadFolderRequest(BaseModel):
    project_url: str = Field(..., min_length=3)
    path: str = Field(default="")
    download_path: str = Field(default="temp_code/downloads")


def _workspace_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _clean_token(token: str | None) -> str | None:
    if not token:
        return None
    cleaned = token.strip().strip('"').strip("'")
    return cleaned or None


def _project_context(project_url: str) -> tuple[str, str, str]:
    parsed = urlparse(project_url)
    project_path = parsed.path.lstrip("/")
    if not project_path:
        raise RuntimeError("Invalid project_url: missing path")

    api_base = f"{parsed.scheme}://{parsed.netloc}/api/v4"
    project_id = quote_plus(project_path)
    return api_base, project_id, project_path


def _safe_extract_tar(archive_path: Path, destination: Path) -> None:
    destination.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive_path, "r:gz") as archive:
        archive.extractall(destination)


async def fetch_gitlab_tree(project_url: str, path: str, token: str | None) -> dict[str, Any]:
    api_base, project_id, project_path = _project_context(project_url)
    endpoint = f"{api_base}/projects/{project_id}/repository/tree"
    params = {"path": path or "", "per_page": 100}
    headers: dict[str, str] = {}
    if token:
        headers["PRIVATE-TOKEN"] = token

    async with httpx.AsyncClient(timeout=60.0) as client:
        response = await client.get(endpoint, params=params, headers=headers)
        response.raise_for_status()
        tree = response.json()

    return {
        "project_url": project_url,
        "project_path": project_path,
        "path": path,
        "tree": tree,
    }


async def fetch_gitlab_archive_and_save(project_url: str, path: str, download_path: str, token: str | None) -> dict[str, Any]:
    api_base, project_id, project_path = _project_context(project_url)
    endpoint = f"{api_base}/projects/{project_id}/repository/archive"

    params = {"path": path or ""}
    headers: dict[str, str] = {}
    if token:
        headers["PRIVATE-TOKEN"] = token

    async with httpx.AsyncClient(timeout=120.0) as client:
        response = await client.get(endpoint, params=params, headers=headers)
        response.raise_for_status()
        content = response.content

    dest_dir = _workspace_root() / download_path
    dest_dir.mkdir(parents=True, exist_ok=True)

    safe_name = project_path.replace("/", "_")
    part = (path or "root").replace("/", "_")
    filename = f"{safe_name}__{part}.tar.gz"
    file_path = dest_dir / filename
    file_path.write_bytes(content)

    extracted_dir = dest_dir / filename.removesuffix(".tar.gz")
    _safe_extract_tar(file_path, extracted_dir)

    return {"saved_path": str(file_path), "filename": filename, "extracted_path": str(extracted_dir)}


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/tools/gitlab/repository-tree")
async def repository_tree(request: RepositoryTreeRequest) -> dict[str, Any]:
    token = _clean_token(os.getenv("GITLAB_API_KEY"))
    try:
        result = await fetch_gitlab_tree(request.project_url, request.path, token)
        return {"status": "ok", "result": result}
    except Exception as exc:
        return {"status": "error", "error": str(exc)}


@app.post("/tools/gitlab/download")
async def download_folder(request: DownloadFolderRequest) -> dict[str, Any]:
    token = _clean_token(os.getenv("GITLAB_API_KEY"))
    try:
        result = await fetch_gitlab_archive_and_save(request.project_url, request.path, request.download_path, token)
        return {"status": "ok", "result": result}
    except Exception as exc:
        return {"status": "error", "error": str(exc)}