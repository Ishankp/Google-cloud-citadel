from __future__ import annotations

import os
from pathlib import Path

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field

from backend_app.mcp_client import MCPClient

from attacker.agent import (
    get_repo_files_for_review,
    run_attacker_scan,
    export_review_report,
)

print("import works")
app = FastAPI(title="Cloud-Citadel Backend")
templates = Jinja2Templates(directory=str(Path(__file__).resolve().parent / "templates"))
SCRATCH_DOWNLOAD_DIR = Path(__file__).resolve().parents[2] / "temp_code" / "downloads"


def get_mcp_client() -> MCPClient:
    return MCPClient(os.getenv("MCP_SERVER_URL", "http://gitlab-mcp:8081"))


@app.on_event("startup")
async def ensure_scratch_directory() -> None:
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
    client = get_mcp_client()
    repository_tree = await client.project_tree(request.project_url, request.path)
    payload = {
        "project_url": request.project_url,
        "path": request.path,
        "tree": repository_tree,
    }
    return JSONResponse(payload)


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
