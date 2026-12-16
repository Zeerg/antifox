# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
#
# Runtime image (no in-image compilation): installs the usual tools and drops in
# a PRE-BUILT Linux single binary. The binary is cross-compiled by CI's binaries
# job (pure Go, no QEMU) and placed in the build context at
# dist/<TARGETARCH>/antifox. For multi-arch builds, arm64 only has to emulate the
# apt layers, not the Next/Go builds — much faster.
#
# To build this image locally, produce the binary first:
#   cd web && npm run build:static && cd ..
#   cp -r web/out server/webui/dist
#   CGO_ENABLED=0 GOARCH=amd64 go build -tags embedui -o dist/amd64/antifox ./cmd/antifox
#   docker build -t antifox:local .
#
# The base image and the syntax line are pinned to the multi-arch index digests
# their tags resolved to on 2026-12-08 (Python 3.12.16, dockerfile 1.29.0).
FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64
ARG TARGETARCH
# Usual tools: ripgrep / curl / vim, plus a set of standard recon utilities
# (add/remove as needed).
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates ripgrep curl wget vim git jq unzip \
      dnsutils iputils-ping netcat-openbsd whois nmap \
    && rm -rf /var/lib/apt/lists/*
# Node.js comes from the official release tarball: bookworm's apt nodejs is 18,
# and Playwright requires >= 20. The SHA-256 values are the ones nodejs.org
# publishes in SHASUMS256.txt for this version; update them with NODE_VERSION.
ARG NODE_VERSION=20.20.2
RUN case "$TARGETARCH" in \
      amd64) arch=x64   sha256=19e56f0825510207dd904f087fe52faa0a4eb6b2aab5f0ea7a33830d04888b8b ;; \
      arm64) arch=arm64 sha256=47ef73d543ecf6eb19435f6c03a0ac4809b3bf0dd6b26c7c571efc2a6572a74d ;; \
      *) echo "unsupported TARGETARCH: $TARGETARCH" >&2; exit 1 ;; \
    esac \
    && curl -fsSLo /tmp/node.tar.gz "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-${arch}.tar.gz" \
    && echo "${sha256}  /tmp/node.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/node.tar.gz -C /usr/local --strip-components=1 --no-same-owner \
    && rm /tmp/node.tar.gz \
    && node --version && npm --version
# Preinstall Playwright MCP/CLI + Chromium so the browser MCP works out of the
# box in the container. Note: the previous layer removed the apt lists, and
# `--with-deps` needs apt to install Chromium's system dependencies, so this
# layer rebuilds them with apt-get update first — otherwise `playwright install`
# fails with exit 100. Keep @playwright/mcp at the version db/db.go seeds
# (browserMCPPackage) so the browser MCP's npx runs this preinstalled copy.
RUN apt-get update \
    && npm install -g @playwright/mcp@0.0.86 @playwright/cli@0.1.25 playwright@1.65.2 \
    && playwright-cli --help \
    && playwright install --with-deps chromium \
    && rm -rf /var/lib/apt/lists/*
# Report generation depends on python-docx (invoked by the Go side as a
# subprocess via report_builder.py when rendering .docx), pinned with its
# dependencies in report/pybuilder/requirements.txt
COPY report/pybuilder/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt && rm /tmp/requirements.txt
WORKDIR /app
# Prebuilt binary for the target arch (dist/amd64/antifox or dist/arm64/antifox)
COPY dist/${TARGETARCH}/antifox /app/antifox
RUN chmod +x /app/antifox
COPY skills/ /app/skills/
# data/ holds the database-adjacent state; notification encryption keys live in
# a separate volume so a data-dir reset cannot destroy them.
VOLUME ["/app/data", "/app/antifox-secrets"]
EXPOSE 8787
ENTRYPOINT ["/app/antifox"]
CMD ["-addr", ":8787", "-proxy", "127.0.0.1:8788"]
