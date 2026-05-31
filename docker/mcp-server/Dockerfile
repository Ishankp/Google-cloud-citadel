# Use an official, lightweight Python image
FROM python:3.11-slim

# Set the working directory inside the container
WORKDIR /workspace

# Install basic system tools if needed
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    git \
    && rm -rf /var/lib/apt/lists/*

# Copy dependencies first to leverage Docker's caching mechanism
COPY requirements.txt .

# Install dependencies directly into the global container environment
RUN pip install --no-cache-dir -r requirements.txt

# Make the source tree importable without packaging it first
COPY src ./src
ENV PYTHONPATH=/workspace/src

# Expose the MCP service port
EXPOSE 8081

# Start the MCP server
CMD ["uvicorn", "mcp_server.app:app", "--host", "0.0.0.0", "--port", "8081"]
