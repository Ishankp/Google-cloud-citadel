# Cloud-Citadel

Cloud-Citadel is built as two Docker services:

1. A backend/frontend service that hosts the UI and forwards GitLab repository URLs from the same container.
2. A GitLab MCP service that answers backend requests with GitLab repository tree and download operations.

The backend only talks to the MCP service URL, so you can swap the GitLab MCP container later without rewriting the frontend or orchestration layer.

## Project Layout

- `src/backend_app`: FastAPI backend/frontend and MCP request forwarding.
- `src/mcp_server`: GitLab MCP service implementation.
- `docker-compose.yml`: wires both services together on one network.
- `temp_code/downloads`: local scratch area where downloaded archives are saved and extracted.

## Build

From the project root, build both containers:

```bash
docker compose up --build -d
```

## Run

After the build finishes, the services stay running in the background. You can check the backend with:

```bash
curl http://localhost:8080/health
```

The backend UI is served from port `8080` and the MCP service listens on port `8081`.

## Open The UI

Open this in your browser:

```text
http://localhost:8080/
```

From there you can paste a GitLab repo URL, browse folders, and prepare a download.

## Swapping The MCP Server

Set `MCP_SERVER_URL` in the backend container to point at another MCP-compatible service.

Example:

```powershell
$env:MCP_SERVER_URL = "http://gitlab-mcp:8081"
```

Example GitLab repository:

https://gitlab.com/cloud-citadel/online-boutique-clean
