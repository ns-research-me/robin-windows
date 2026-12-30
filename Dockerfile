# F-10: base image pinned by tag AND digest (Docker Hub manifest list digest
# for python:3.11-slim-bookworm, 2026-12-23). apt packages stay at the
# distribution's current patch level; requirements.txt pins direct Python
# dependencies to audited versions.
FROM python:3.11-slim-bookworm@sha256:239247b4474bd06f64928957080b8b3f0e6b889288c1d1c9cbe77ad489628254 AS builder

# The MCP registry reads this label off the published image to confirm it
# belongs to the io.github.apurvsinghgautam/robin server entry.
LABEL io.modelcontextprotocol.server.name="io.github.apurvsinghgautam/robin"

# hadolint ignore=DL3008
RUN DEBIAN_FRONTEND="noninteractive" apt-get update && \
    apt-get install -y --no-install-recommends \
      tor \
      build-essential \
      curl \
      libssl-dev \
      libffi-dev && \
    rm -rf /var/lib/apt/lists/*

# Everything past the install runs as this user. UID/GID 1000 is the first
# non-system id on Linux, so a bind mount created by a typical desktop user is
# already writable without anyone passing --user.
RUN groupadd --gid 1000 robin && \
    useradd --uid 1000 --gid 1000 --create-home --home-dir /home/robin robin

ENV HOME=/home/robin \
    PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app

COPY requirements.txt .

# hadolint ignore=DL3013
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

COPY --chown=robin:robin . .

# Pre-create these directories robin-owned. Tor requires 0700 on $HOME/.tor,
# and a named volume takes its owner from the image directory it mounts over,
# or root when the image has none, which leaves it unwritable to UID 1000.
RUN chmod +x /app/entrypoint.sh && \
    install -d -m 0700 -o robin -g robin /home/robin/.tor && \
    install -d -m 0700 -o robin -g robin /home/robin/.robin && \
    install -d -m 0755 -o robin -g robin /app/investigations && \
    chown robin:robin /app

# 8501 is the Streamlit UI. The MCP server speaks over stdio and needs no port.
# Tor's SOCKS port stays unpublished on purpose: it is an internal proxy, and
# exposing it would turn the container into an open proxy on the host network.
EXPOSE 8501

USER 1000:1000

ENTRYPOINT ["/app/entrypoint.sh"]
