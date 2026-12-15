# =============================================================================
# Fackel — Multi-stage Docker build
# =============================================================================
# Builds a production image with every external tool dependency pre-installed,
# at pinned versions, and the Python dependencies taken from uv.lock.
#
# Usage:
#   docker build -t fackel .
#   docker run --rm --env-file .env fackel scan example.com
#
# Minimal build (core tools only — nmap, subfinder, naabu, nuclei, httpx,
# katana, dnsx):
#   docker build --build-arg INSTALL_MODE=minimal -t fackel:minimal .
#
# Verify the result (also run by CI):
#   docker run --rm -v ./scripts:/scripts:ro --entrypoint python fackel \
#     /scripts/verify-image.py --mode full
#
# Stages:
#   1. go-builder   — compiles Go-based CLI tools
#   2. rust-builder — compiles feroxbuster (full mode)
#   3. venv-builder — resolves Python dependencies from uv.lock
#   4. runtime      — slim final image with Python + all binaries, non-root
#
# Reproducibility: every tool is pinned (Go modules, crates, gems, pip
# packages, git commits). To bump one, change its ARG below, rebuild, and run
# scripts/verify-image.py. Do not use @latest / @master here — a test enforces it.
# =============================================================================

# ---------------------------------------------------------------------------
# Args
# ---------------------------------------------------------------------------
ARG PYTHON_VERSION=3.13
ARG GO_VERSION=1.27
ARG RUST_VERSION=1.100
ARG UV_VERSION=0.13.15
ARG INSTALL_MODE=full

# Go tools (core: always installed)
ARG SUBFINDER_VERSION=v2.17.0
ARG NAABU_VERSION=v2.8.0
ARG NUCLEI_VERSION=v3.11.1
ARG HTTPX_VERSION=v1.13.1
ARG KATANA_VERSION=v1.9.0
ARG DNSX_VERSION=v1.3.1
# Go tools (full mode)
ARG GAU_VERSION=v2.2.4
ARG DALFOX_VERSION=v2.13.1
ARG AMASS_VERSION=v4.2.0
ARG SUBZY_VERSION=v1.2.1
ARG CLOUDBRUTE_VERSION=v1.0.7
ARG S3SCANNER_VERSION=v0.0.0-20260714034206-64a00e2f7668
ARG FFUF_VERSION=v2.3.0
# Rust (full mode)
ARG FEROXBUSTER_VERSION=2.14.0

# ===========================================================================
# Stage 1 — Go tool compilation
# ===========================================================================
FROM golang:${GO_VERSION}-trixie AS go-builder

ARG INSTALL_MODE
ARG SUBFINDER_VERSION NAABU_VERSION NUCLEI_VERSION HTTPX_VERSION KATANA_VERSION DNSX_VERSION
ARG GAU_VERSION DALFOX_VERSION AMASS_VERSION SUBZY_VERSION CLOUDBRUTE_VERSION
ARG S3SCANNER_VERSION FFUF_VERSION

ENV CGO_ENABLED=0 \
    GOBIN=/out/tools

RUN mkdir -p "$GOBIN"

# Core tools (always installed)
RUN go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@${SUBFINDER_VERSION} \
 && go install github.com/projectdiscovery/naabu/v2/cmd/naabu@${NAABU_VERSION} \
 && go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@${NUCLEI_VERSION} \
 && go install github.com/projectdiscovery/httpx/cmd/httpx@${HTTPX_VERSION} \
 && go install github.com/projectdiscovery/katana/cmd/katana@${KATANA_VERSION} \
 && go install github.com/projectdiscovery/dnsx/cmd/dnsx@${DNSX_VERSION}

# Extended tools (full mode only). Module paths are lower-case: the upstream
# go.mod files declare them that way and `go install` rejects other casings.
RUN if [ "$INSTALL_MODE" = "full" ]; then \
      go install github.com/lc/gau/v2/cmd/gau@${GAU_VERSION} \
   && go install github.com/hahwul/dalfox/v2@${DALFOX_VERSION} \
   && go install github.com/owasp-amass/amass/v4/...@${AMASS_VERSION} \
   && go install github.com/PentestPad/subzy@${SUBZY_VERSION} \
   && go install github.com/0xsha/cloudbrute@${CLOUDBRUTE_VERSION} \
   && go install github.com/sa7mon/s3scanner@${S3SCANNER_VERSION} \
   && go install github.com/ffuf/ffuf/v2@${FFUF_VERSION}; \
    fi

# ===========================================================================
# Stage 2 — Rust tool compilation (full mode only)
# ===========================================================================
FROM rust:${RUST_VERSION}-trixie AS rust-builder

ARG INSTALL_MODE
ARG FEROXBUSTER_VERSION

RUN mkdir -p /out/tools \
 && if [ "$INSTALL_MODE" = "full" ]; then \
      cargo install feroxbuster --version "${FEROXBUSTER_VERSION}" --locked --root /out/cargo \
   && cp /out/cargo/bin/feroxbuster /out/tools/; \
    fi

# ===========================================================================
# Stage 3 — Python environment from uv.lock
# ===========================================================================
# `COPY --from` does not expand build args, hence the named stage.
FROM ghcr.io/astral-sh/uv:${UV_VERSION} AS uv

FROM python:${PYTHON_VERSION}-slim-trixie AS venv-builder

COPY --from=uv /uv /usr/local/bin/uv

ENV UV_PROJECT_ENVIRONMENT=/opt/venv \
    UV_PYTHON_DOWNLOADS=never \
    UV_LINK_MODE=copy \
    UV_COMPILE_BYTECODE=1

WORKDIR /app
COPY pyproject.toml uv.lock README.md LICENSE ./

# Install third-party deps first so src/ edits do not invalidate the dependency layer.
# --frozen keeps the string that tests/tooling/test_docker_image.py asserts.
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-install-project

COPY src/ src/

RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-editable

# ===========================================================================
# Stage 4 — Runtime
# ===========================================================================
FROM python:${PYTHON_VERSION}-slim-trixie AS runtime

ARG INSTALL_MODE
ARG TRUFFLEHOG_VERSION=v3.100.1
ARG WPSCAN_VERSION=4.2.1
ARG WAFW00F_VERSION=2.4.2
ARG SQLMAP_VERSION=1.10.12
ARG MAIGRET_VERSION=0.6.7
# Git-pinned (no release tags): full commit SHAs
ARG PARAMSPIDER_COMMIT=c44bdaae54789b237028e309b603d1aa5ad52e5e
ARG LINKFINDER_COMMIT=1debac5dace4724fd6187c06f133578dae51c86f
ARG CORSY_COMMIT=2985ae24da524ba6905d36bfbadca7fe71a9f199
ARG TESTSSL_COMMIT=f14f6610b86fa76735ec935a9b9d165e1eec51ee
ARG WHATWEB_COMMIT=d279d93042d034f3fd29d5a893d44ccc0595d3f8

LABEL maintainer="Fackel Team" \
      description="Fackel — Autonomous OSINT and security intelligence agent" \
      org.opencontainers.image.source="https://github.com/flaviomilan/fackel"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# ---------------------------------------------------------------------------
# System packages
#   nmap/whois          — wrapped CLIs
#   libpcap0.8t64          — naabu / nmap raw scanning
#   ruby + libcurl4t64  — wpscan and whatweb runtime
#   openssl, bsdextrautils (hexdump), procps (ps), bind9-dnsutils (dig)
#                       — testssl.sh refuses to start without them
# SecLists is not packaged for Debian trixie; the tools fall back to the
# bundled wordlist in fackel.tools.scanning.wordlists.
# ---------------------------------------------------------------------------
RUN apt-get update && apt-get install -y --no-install-recommends \
        nmap \
        whois \
        git \
        curl \
        ca-certificates \
        libpcap0.8t64 \
        ruby \
        libcurl4t64 \
        openssl \
        bsdextrautils \
        procps \
        bind9-dnsutils \
    && rm -rf /var/lib/apt/lists/*

# ---------------------------------------------------------------------------
# Compiled tools — kept in their own directory, ahead of everything on PATH.
# The Python `httpx` package installs an `httpx` script too; fackel needs the
# ProjectDiscovery binary, so it must never share a directory with pip scripts.
# ---------------------------------------------------------------------------
COPY --from=go-builder /out/tools/ /opt/tools/bin/
COPY --from=rust-builder /out/tools/ /opt/tools/bin/

ENV PATH=/opt/tools/bin:/opt/venv/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

# ---------------------------------------------------------------------------
# Git-pinned tools (testssl.sh, whatweb, linkfinder, corsy)
# ---------------------------------------------------------------------------
RUN set -eu; \
    git_pin() { \
      git init -q "$2" && git -C "$2" fetch -q --depth 1 "$1" "$3" && git -C "$2" checkout -q FETCH_HEAD; \
    }; \
    if [ "$INSTALL_MODE" = "full" ]; then \
      git_pin https://github.com/drwetter/testssl.sh.git /opt/testssl "$TESTSSL_COMMIT" \
   && ln -s /opt/testssl/testssl.sh /opt/tools/bin/testssl.sh \
   && git_pin https://github.com/urbanadventurer/WhatWeb.git /opt/whatweb "$WHATWEB_COMMIT" \
   && ln -s /opt/whatweb/whatweb /opt/tools/bin/whatweb \
   && git_pin https://github.com/GerbenJavado/LinkFinder.git /opt/linkfinder "$LINKFINDER_COMMIT" \
   && git_pin https://github.com/s0md3v/Corsy.git /opt/corsy "$CORSY_COMMIT"; \
    fi

# ---------------------------------------------------------------------------
# Python tools (isolated from the fackel venv; installed into system python).
# Wrappers must call /usr/local/bin/python3 explicitly: plain `python3` resolves
# to the fackel venv, which does not have these tools' dependencies.
# ---------------------------------------------------------------------------
RUN if [ "$INSTALL_MODE" = "full" ]; then \
      pip install --no-cache-dir \
        "wafw00f==${WAFW00F_VERSION}" \
        "sqlmap==${SQLMAP_VERSION}" \
        "maigret==${MAIGRET_VERSION}" \
        "git+https://github.com/devanshbatham/ParamSpider.git@${PARAMSPIDER_COMMIT}" \
        -r /opt/linkfinder/requirements.txt \
        requests \
   && printf '#!/usr/bin/env bash\nexec /usr/local/bin/python3 /opt/linkfinder/linkfinder.py "$@"\n' \
        > /opt/tools/bin/linkfinder \
   && printf '#!/usr/bin/env bash\nexec /usr/local/bin/python3 /opt/corsy/corsy.py "$@"\n' \
        > /opt/tools/bin/corsy \
   && chmod +x /opt/tools/bin/linkfinder /opt/tools/bin/corsy; \
    fi

# ---------------------------------------------------------------------------
# Ruby tools (wpscan) — native extensions need a toolchain, removed afterwards
# ---------------------------------------------------------------------------
RUN if [ "$INSTALL_MODE" = "full" ]; then \
      apt-get update \
   && apt-get install -y --no-install-recommends \
        build-essential ruby-dev libcurl4-openssl-dev zlib1g-dev libyaml-dev \
   && gem install wpscan --version "${WPSCAN_VERSION}" --no-document \
   && apt-get purge -y build-essential ruby-dev libcurl4-openssl-dev zlib1g-dev libyaml-dev \
   && apt-get autoremove -y \
   && rm -rf /var/lib/apt/lists/* /root/.gem; \
    fi

# ---------------------------------------------------------------------------
# TruffleHog (installer script taken from the same release tag)
# ---------------------------------------------------------------------------
RUN if [ "$INSTALL_MODE" = "full" ]; then \
      curl -sSfL "https://raw.githubusercontent.com/trufflesecurity/trufflehog/${TRUFFLEHOG_VERSION}/scripts/install.sh" \
        | sh -s -- -b /opt/tools/bin "${TRUFFLEHOG_VERSION}"; \
    fi

# ---------------------------------------------------------------------------
# Fackel (prebuilt virtualenv from uv.lock) and non-root runtime user
# ---------------------------------------------------------------------------
COPY --from=venv-builder /opt/venv /opt/venv

RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin fackel \
 && mkdir -p /data /app/reports \
 && chown -R fackel:fackel /data /app

# Persistent state lives under /data so a single volume keeps it all.
ENV HOME=/home/fackel \
    FACKEL_CHECKPOINT_DB=/data/checkpoints.db \
    FACKEL_DATA_DIR=/data/store

USER fackel
WORKDIR /app

# Bake a nuclei template snapshot so a scan does not depend on GitHub being
# reachable (or on a writable home) the first time nuclei runs.
RUN nuclei -update-templates -silent \
 || nuclei -update-templates -silent

VOLUME ["/data", "/app/reports"]

ENTRYPOINT ["fackel"]
CMD ["--help"]
