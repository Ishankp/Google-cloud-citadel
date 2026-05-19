# Use an official, lightweight Python image
FROM python:3.11-slim

# Set the working directory inside the container
WORKDIR /workspace

# Install basic system tools if needed (like curl or git)
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    git \
    && rm -rf /var/lib/apt/lists/*

# Copy dependencies first to leverage Docker's caching mechanism
COPY requirements.txt .

# Install dependencies directly into the global container environment
RUN pip install --no-cache-dir -r requirements.txt

# Expose the port where the ADK Web Playground runs
EXPOSE 8080

# The command keeps the container active or starts your playground launcher
CMD ["python", "-m", "google_agents_cli", "run"]