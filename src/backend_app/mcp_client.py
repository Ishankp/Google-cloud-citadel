"""Minimal MCP client used by the backend to talk to the MCP service.

This small wrapper centralizes the HTTP interactions and ensures the
backend uses consistent timeouts and payload shapes when calling the
MCP service endpoints.
"""

from __future__ import annotations

from typing import Any

import httpx


class MCPClient:
    """HTTP client for communicating with the MCP service.

    The client expects MCP endpoints to accept JSON payloads and return
    JSON responses. Methods raise on non-2xx responses via httpx.
    """

    def __init__(self, base_url: str) -> None:
        self.base_url = base_url.rstrip("/")

    async def project_tree(self, project_url: str, path: str = "") -> dict[str, Any]:
        """Request a repository tree from the MCP service.

        Returns the parsed JSON response as a Python dict.
        """
        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.post(
                f"{self.base_url}/tools/gitlab/repository-tree",
                json={"project_url": project_url, "path": path},
            )
            response.raise_for_status()
            return response.json()

    async def project_report(
        self,
        project_url: str,
        selected_folder: str = "",
        download_path: str = "",
    ) -> dict[str, Any]:
        """Request a simulated project report from the MCP service."""
        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.post(
                f"{self.base_url}/tools/gitlab/project-report",
                json={
                    "project_url": project_url,
                    "application_name": "gitlab-repo",
                    "goal": "Prepare a download plan for this GitLab repository.",
                    "selected_folder": selected_folder,
                    "download_path": download_path,
                },
            )
            response.raise_for_status()
            return response.json()

    async def download_folder(self, project_url: str, path: str = "", download_path: str = "temp_code/downloads") -> dict[str, Any]:
        """Ask the MCP service to download and extract an archive for a path."""
        async with httpx.AsyncClient(timeout=120.0) as client:
            response = await client.post(
                f"{self.base_url}/tools/gitlab/download",
                json={"project_url": project_url, "path": path, "download_path": download_path},
            )
            response.raise_for_status()
            return response.json()