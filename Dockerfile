# Python 3.12: the highest version preinstalled across agent sandboxes (claude.ai, Codex cloud,
# Jules), so the container behaves like the environments the skill runs in. git is used for
# repository fingerprints.
FROM python:3.12-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends git \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /taxonom
