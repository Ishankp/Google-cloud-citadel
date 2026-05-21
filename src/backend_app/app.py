from __future__ import annotations

import os
from pathlib import Path

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates

from backend_app.mcp_client import MCPClient


app = FastAPI(title="Cloud-Citadel Backend")
templates = Jinja2Templates(directory=str(Path(__file__).resolve().parent / "templates"))


def get_mcp_client() -> MCPClient:
    return MCPClient(os.getenv("MCP_SERVER_URL", "http://gitlab-mcp:8081"))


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


@app.post("/api/run")
async def run_report(project_url: str = Form(...)) -> JSONResponse:
    client = get_mcp_client()
    report = await client.project_report(project_url)
    payload = {
        "project_url": project_url,
        "report": report,
    }
    return JSONResponse(payload)
