"""Backend FastAPI application for Cloud-Citadel.

This module exposes the UI endpoints and API routes used by the frontend
to query repository trees, prepare downloads, and run the static attacker
scanner. The implementation delegates GitLab-specific requests to the MCP
service via `MCPClient`.
"""

from __future__ import annotations

import os
from pathlib import Path

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field

from backend_app.mcp_client import MCPClient
from backend_app.pipeline.attacker_bot import (
    load_repo_for_review,
    run_attacker_scan,
    export_review_report,
)

from attacker.agent import (
    get_repo_files_for_review,
    run_attacker_scan,
    export_review_report,
)

print("import works")
app = FastAPI(title="Cloud-Citadel Backend")
templates = Jinja2Templates(directory=str(Path(__file__).resolve().parent / "templates"))

# Directory where downloaded archives will be extracted for scanning
SCRATCH_DOWNLOAD_DIR = Path(__file__).resolve().parents[2] / "temp_code" / "downloads"


def get_mcp_client() -> MCPClient:
    """Create an MCPClient instance using the configured MCP server URL.

    The environment variable `MCP_SERVER_URL` may be set in Docker compose
    or the shell; otherwise the default service host is used.
    """
    return MCPClient(os.getenv("MCP_SERVER_URL", "http://gitlab-mcp:8081"))


@app.on_event("startup")
async def ensure_scratch_directory() -> None:
    # Ensure the local download directory exists at startup so later
    # download/extraction operations do not fail due to missing folders.
    SCRATCH_DOWNLOAD_DIR.mkdir(parents=True, exist_ok=True)


class TreeRequest(BaseModel):
    project_url: str = Field(..., min_length=3)
    path: str = Field(default="")


class DownloadRequest(BaseModel):
    project_url: str = Field(..., min_length=3)
    selected_folder: str = Field(default="")
    download_path: str = Field(default="temp_code/downloads")


@app.get("/", response_class=HTMLResponse)
async def index(request: Request) -> HTMLResponse:
    context = {
        "request": request,
        "default_project_url": "https://gitlab.example.com/cloud-citadel/demo",
    }
    return templates.TemplateResponse(request, "index.html", context)


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/api/tree")
async def tree(request: TreeRequest) -> JSONResponse:
    """Return a repository tree payload for the frontend explorer.

    Errors are normalized to JSON so the frontend can handle error bodies
    without attempting to parse HTML error pages.
    """
    try:
        client = get_mcp_client()
        repository_tree = await client.project_tree(request.project_url, request.path)
        payload = {
            "project_url": request.project_url,
            "path": request.path,
            "tree": repository_tree,
        }
        return JSONResponse(payload)
    except Exception as exc:
        # Return structured JSON for errors to avoid HTML error bodies
        # causing JSON parse failures in the frontend.
        return JSONResponse({"status": "error", "error": str(exc)}, status_code=500)


@app.post("/api/run")
async def run_report(
    project_url: str = Form(...),
    selected_folder: str = Form(default=""),
    download_path: str = Form(default="temp_code/downloads"),
) -> JSONResponse:
    client = get_mcp_client()

    review_data = await get_repo_files_for_review(
        client=client,
        project_url=project_url,
        selected_folder=selected_folder,
        download_path=download_path,
    )

    run_attacker_scan(review_data)
    report = export_review_report(review_data)

    payload = {
        "project_url": project_url,
        "selected_folder": selected_folder,
        "download_path": download_path,
        "report": report,
        "download": review_data.get("download"),
    }

    return JSONResponse(payload)


@app.post("/api/scan")
async def scan_project(
    project_url: str = Form(...),
    selected_folder: str = Form(default=""),
    download_path: str = Form(default="temp_code/downloads"),
) -> JSONResponse:
    """Download the selected folder, run the attacker scanner, and return findings."""
    try:
        client = get_mcp_client()

        # Download the selected folder via the MCP service; this returns
        # the path where the archive was extracted inside the workspace.
        download_resp = await client.download_folder(project_url, selected_folder, download_path)
        extracted_path = download_resp.get("result", {}).get("extracted_path")

        if not extracted_path:
            return JSONResponse({"status": "error", "error": "Failed to download or extract repository."}, status_code=502)

        # Run the local static scanner against the extracted repository files
        review_data = load_repo_for_review(extracted_path)
        scanned = run_attacker_scan(review_data)
        report = export_review_report(scanned)

        payload = {
            "project_url": project_url,
            "selected_folder": selected_folder,
            "download_path": download_path,
            "download": download_resp,
            "review": scanned,
            "report": report,
        }
        return JSONResponse(payload)
    except Exception as exc:
        # Normalize exceptions into JSON for the frontend
        return JSONResponse({"status": "error", "error": str(exc)}, status_code=500)
