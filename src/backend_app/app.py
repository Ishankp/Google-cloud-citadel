from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Form
from fastapi.responses import HTMLResponse, JSONResponse

from backend_app.agents import AttackerAgent, DefenderAgent, MCPClient


app = FastAPI(title="Cloud-Citadel Backend")


def get_mcp_client() -> MCPClient:
    return MCPClient(os.getenv("MCP_SERVER_URL", "http://gitlab-mcp:8081"))


def build_page(result: dict[str, Any] | None = None) -> str:
    result_json = json.dumps(result or {}, indent=2)
    return f"""<!doctype html>
<html lang=\"en\">
<head>
  <meta charset=\"utf-8\" />
  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\" />
  <title>Cloud-Citadel</title>
  <style>
    :root {{ color-scheme: dark; --bg: #0c1220; --panel: #121a2b; --line: #24314a; --text: #e7edf7; --muted: #9fb0c9; --accent: #63d2ff; }}
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; font-family: Arial, sans-serif; background: radial-gradient(circle at top, #18233a, var(--bg)); color: var(--text); }}
    .wrap {{ max-width: 1100px; margin: 0 auto; padding: 32px 20px 48px; }}
    .hero {{ display: grid; gap: 12px; margin-bottom: 24px; }}
    .hero h1 {{ margin: 0; font-size: 40px; }}
    .hero p {{ margin: 0; color: var(--muted); max-width: 900px; line-height: 1.5; }}
    .grid {{ display: grid; grid-template-columns: 1.1fr 0.9fr; gap: 20px; }}
    .card {{ background: rgba(18, 26, 43, 0.92); border: 1px solid var(--line); border-radius: 18px; padding: 20px; box-shadow: 0 20px 80px rgba(0,0,0,0.3); }}
    label {{ display: block; font-size: 14px; margin-bottom: 8px; color: var(--muted); }}
    input, textarea {{ width: 100%; background: #0b1020; color: var(--text); border: 1px solid var(--line); border-radius: 12px; padding: 12px 14px; margin-bottom: 16px; }}
    textarea {{ min-height: 120px; resize: vertical; }}
    button {{ background: linear-gradient(135deg, #63d2ff, #7b8cff); color: #08111f; border: 0; border-radius: 12px; padding: 12px 18px; font-weight: 700; cursor: pointer; }}
    pre {{ white-space: pre-wrap; word-break: break-word; background: #09101c; border: 1px solid var(--line); border-radius: 14px; padding: 16px; overflow-x: auto; }}
    .meta {{ display: flex; gap: 12px; flex-wrap: wrap; margin-bottom: 16px; }}
    .chip {{ padding: 8px 12px; border-radius: 999px; background: #0b1020; border: 1px solid var(--line); color: var(--muted); font-size: 13px; }}
    @media (max-width: 900px) {{ .grid {{ grid-template-columns: 1fr; }} .hero h1 {{ font-size: 32px; }} }}
  </style>
</head>
<body>
  <div class=\"wrap\">
    <section class=\"hero\">
      <div class=\"meta\">
        <span class=\"chip\">Backend/frontend service</span>
        <span class=\"chip\">GitLab MCP service via Docker network</span>
      </div>
      <h1>Cloud-Citadel</h1>
      <p>This frontend asks the backend to run an attacker agent and a defender agent. The backend then talks to the GitLab MCP service over `MCP_SERVER_URL` so the MCP service can be swapped without changing the UI.</p>
    </section>
    <div class=\"grid\">
      <section class=\"card\">
        <form id=\"run-form\">
          <label>Project URL</label>
          <input name=\"project_url\" value=\"https://gitlab.example.com/cloud-citadel/demo\" />
          <label>Application Name</label>
          <input name=\"application_name\" value=\"demo-gcp-app\" />
          <label>Goal</label>
          <textarea name=\"goal\">Assess the target and propose simulated remediations.</textarea>
          <button type=\"submit\">Run Agents</button>
        </form>
      </section>
      <section class=\"card\">
        <h2 style=\"margin-top:0\">Latest Result</h2>
        <pre id=\"result\">{result_json}</pre>
      </section>
    </div>
  </div>
  <script>
    const form = document.getElementById('run-form');
    const result = document.getElementById('result');
    form.addEventListener('submit', async (event) => {{
      event.preventDefault();
      const data = Object.fromEntries(new FormData(form).entries());
      const response = await fetch('/api/run', {{
        method: 'POST',
        headers: {{ 'Content-Type': 'application/x-www-form-urlencoded' }},
        body: new URLSearchParams(data),
      }});
      const payload = await response.json();
      result.textContent = JSON.stringify(payload, null, 2);
    }});
  </script>
</body>
</html>"""


@app.get("/", response_class=HTMLResponse)
async def index() -> HTMLResponse:
    return HTMLResponse(build_page())


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/api/run")
async def run_agents(
    project_url: str = Form(...),
    application_name: str = Form(...),
    goal: str = Form(...),
) -> JSONResponse:
    client = get_mcp_client()
    attacker = AttackerAgent(client)
    defender = DefenderAgent(client)

    attack_result = await attacker.run(project_url, application_name, goal)
    defense_result = await defender.run(project_url, attack_result)

    payload = {
        "project_url": project_url,
        "application_name": application_name,
        "goal": goal,
        "attack": attack_result.details,
        "defense": defense_result.details,
    }
    return JSONResponse(payload)
