# Cloud-Citadel

Cloud-Citadel is built as two Docker services:

1. A backend/frontend service that hosts the UI and forwards GitLab repository URLs from the same container.
2. A GitLab MCP service that answers backend requests with simulated GitLab operations.

The important design rule is that the backend never depends on a single MCP implementation. It only talks to the MCP service URL, so you can swap the GitLab MCP container later without rewriting the frontend or orchestration layer.

## How It Is Structured

- `backend_app`: FastAPI backend/frontend and MCP request forwarding.
- `mcp_server`: GitLab MCP service implementation.
- `backend/Dockerfile`: Dockerfile for the backend/frontend container.
- `mcp-server/Dockerfile`: Dockerfile for the GitLab MCP container.
- `docker-compose.yml`: wires both services together on one network.

## Swapping The MCP Server

Set `MCP_SERVER_URL` in the backend container to point at another MCP-compatible service.

Example:

```bash
set MCP_SERVER_URL=http://gitlab-mcp:8081
```

## Running

```bash
docker compose up --build
```

The backend frontend is available on port `8080` and the MCP server listens on port `8081`.
