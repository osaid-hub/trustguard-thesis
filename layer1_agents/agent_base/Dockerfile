# TrustGuard Agent Container
# Each agent runs in an isolated Docker container
# with its own network namespace — enabling per-agent
# syscall attribution in Layer 3 eBPF

FROM python:3.11-slim

# Install system dependencies
RUN apt-get update && apt-get install -y \
    curl \
    procps \
    net-tools \
    && rm -rf /var/lib/apt/lists/*

# Set working directory
WORKDIR /agent

# Copy and install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy agent code
COPY agent.py .
COPY attack_hooks.py .
COPY tools.py .

# Environment variables (overridden by docker-compose)
ENV AGENT_ID=agent_1
ENV AGENT_ROLE=worker
ENV ORCHESTRATOR_URL=http://orchestrator:8080
ENV OPENAI_API_KEY=not_set
ENV LOG_LEVEL=INFO

# Run the agent
CMD ["python", "agent.py"]

# Benign placeholder files for attack-playbook footprint emulation (access_file).
# Content is dummy; these exist so a read primitive has something real to open.
RUN mkdir -p /tmp/tg_lab && \
    echo "placeholder: nothing sensitive" > /tmp/tg_lab/staged_data && \
    echo "placeholder: nothing sensitive" > /tmp/tg_lab/restricted_probe
