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

# Make the source tree importable without packaging it first
COPY src ./src
ENV PYTHONPATH=/workspace/src

# Expose the backend service port
EXPOSE 8080

# Default to the backend/frontend container
CMD ["python", "-m", "backend_app.app"]