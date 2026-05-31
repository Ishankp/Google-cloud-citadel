from __future__ import annotations

from typing import Any

import httpx


class MCPClient:
    def __init__(self, base_url: str) -> None:
        self.base_url = base_url.rstrip("/")

    async def project_tree(self, project_url: str, path: str = "") -> dict[str, Any]:
        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.post(
                f"{self.base_url}/tools/gitlab/repository-tree",
                json={
                    "project_url": project_url,
                    "path": path,
                },
            )
            response.raise_for_status()
            return response.json()

    async def project_report(
        self,
        project_url: str,
        selected_folder: str = "",
        download_path: str = "",
    ) -> dict[str, Any]:
        tree = await self.project_tree(project_url, selected_folder)
        selected = selected_folder or "root"
        target_download_path = download_path or "temp_code/downloads"
        return {
            "project_url": project_url,
            "selected_folder": selected_folder,
            "download_path": target_download_path,
            "summary": f"Fetched repository tree for {selected} and prepared {target_download_path}.",
            "tree": tree,
            "next_actions": [
                f"Review the selected folder: {selected}",
                f"Download into {target_download_path}",
            ],
        }

    async def download_folder(self, project_url: str, path: str = "", download_path: str = "temp_code/downloads") -> dict[str, Any]:
        async with httpx.AsyncClient(timeout=120.0) as client:
            response = await client.post(
                f"{self.base_url}/tools/gitlab/download",
                json={
                    "project_url": project_url,
                    "path": path,
                    "download_path": download_path,
                },
            )
            response.raise_for_status()
            return response.json()