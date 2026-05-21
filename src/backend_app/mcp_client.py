from __future__ import annotations

from typing import Any

import httpx


class MCPClient:
    def __init__(self, base_url: str) -> None:
        self.base_url = base_url.rstrip("/")

    async def project_report(self, project_url: str) -> dict[str, Any]:
        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.post(
                f"{self.base_url}/tools/gitlab/project-report",
                json={
                    "project_url": project_url,
                    "application_name": "gitlab-repo",
                    "goal": "Fetch a simulated report for this GitLab repository.",
                },
            )
            response.raise_for_status()
            return response.json()