# syntax=docker/dockerfile:1.29.0@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
#
# Self-contained, pinned build. Every external input is fixed by digest, lockfile
# hash, or snapshot timestamp:
#   base images         tag + sha256 digest
#   web + Go deps       web/package-lock.json, go.sum (verified)
#   Debian packages     snapshot.debian.org at DEBIAN_SNAPSHOT (GPG-verified)
#   Node runtime        copied from the pinned node image (no NodeSource script)
#   npm                 registry tarball checked by sha256
#   npm tools           docker/npm-tools/package-lock.json via npm ci
#   Python packages     docker/python/requirements.txt with --require-hashes
#   Chromium            the revision pinned by the locked playwright-core
#
# Build:  docker build --build-arg VERSION=<git sha> -t antifox:<git sha> .
# Bump a pin deliberately, then rebuild and re-run the scans in docker/SUPPLY_CHAIN.md.

ARG NODE_IMAGE=node:24.22.3-bookworm-slim@sha256:dc26ae92c9fb15cf6b1d63e20f0944b2efe0f115b20e00be48fb23fceb061c54
ARG GO_IMAGE=golang:1.27.4-bookworm@sha256:4fa7c968ba93f1635670522dbb01a2c78150443e1385746924566079f36570ea
ARG RUNTIME_IMAGE=python:3.13.18-slim-bookworm@sha256:a5a7017efc5969e00ae2b91c8eb0631049a569652aa4ffc4501769049ae45c72

# ── frontend static export ─────────────────────────────────────────────────────
FROM --platform=$BUILDPLATFORM ${NODE_IMAGE} AS web
ENV NEXT_TELEMETRY_DISABLED=1
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY web/ ./
RUN NEXT_EXPORT=1 npx --no-install next build

# ── Go binary (cross-compiled, pure Go) ────────────────────────────────────────
FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS gobuild
ENV CGO_ENABLED=0 GOFLAGS=-mod=readonly GOTOOLCHAIN=local
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY . .
COPY --from=web /web/out/ ./server/webui/dist/
# report-generation is regenerated from Go defaults, so it is not embedded.
RUN rm -rf server/skillsdist && mkdir -p server/skillsdist \
 && cp -r skills/. server/skillsdist/ && rm -rf server/skillsdist/report-generation
ARG TARGETOS TARGETARCH VERSION=dev
RUN GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -tags embedui \
      -ldflags "-X main.version=${VERSION}" -o /out/antifox ./cmd/antifox

# ── runtime ────────────────────────────────────────────────────────────────────
FROM ${NODE_IMAGE} AS node

FROM ${RUNTIME_IMAGE}
ARG DEBIAN_SNAPSHOT=20261119T000000Z
# Point apt at a fixed Debian snapshot. Packages stay GPG-verified against the
# base image's keyring; Check-Valid-Until is off because snapshot Release files expire.
RUN rm -f /etc/apt/sources.list.d/debian.sources /etc/apt/sources.list \
 && printf '%s\n' \
    'Types: deb' \
    "URIs: http://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT}" \
    'Suites: bookworm bookworm-updates' \
    'Components: main' \
    'Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg' \
    '' \
    'Types: deb' \
    "URIs: http://snapshot.debian.org/archive/debian-security/${DEBIAN_SNAPSHOT}" \
    'Suites: bookworm-security' \
    'Components: main' \
    'Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg' \
    > /etc/apt/sources.list.d/debian-snapshot.sources \
 && echo 'Acquire::Check-Valid-Until "false";' > /etc/apt/apt.conf.d/99snapshot
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates ripgrep curl wget vim git jq unzip \
      dnsutils iputils-ping netcat-openbsd whois nmap \
 && rm -rf /var/lib/apt/lists/*

# Node from the pinned node image. npm comes from its registry tarball instead of
# the image's bundled copy, which lags on fixes; the tarball bundles all its deps.
ARG NPM_VERSION=11.21.2
COPY --from=node /usr/local/bin/node /usr/local/bin/node
ADD --checksum=sha256:8ad8563b81e71b90ef405b140bccf3ba9b5e7884ab210bd49ee4e2f4bc6f61f5 \
    https://registry.npmjs.org/npm/-/npm-${NPM_VERSION}.tgz /tmp/npm.tgz
RUN mkdir -p /usr/local/lib/node_modules/npm \
 && tar xzf /tmp/npm.tgz --strip-components=1 -C /usr/local/lib/node_modules/npm \
 && rm /tmp/npm.tgz \
 && ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
 && ln -s ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx \
 && node --version && npm --version

# Playwright MCP/CLI and the filesystem MCP server, installed from the lockfile.
# db/db.go seeds launch the MCP servers as `npx <package>@<exact version>`.
# NPM_CONFIG_PREFIX makes this locked tree npm's global install, and npx runs a
# global package of the requested version from {prefix}/bin instead of
# downloading it. Keep docker/npm-tools/package.json at the versions db/db.go
# seeds (db/mcp_pins_test.go checks this). The image ships Playwright's
# Chromium, not Google Chrome, which @playwright/mcp would otherwise launch.
ENV PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright \
    PLAYWRIGHT_MCP_BROWSER=chromium \
    NPM_CONFIG_PREFIX=/opt/npm-tools \
    PATH=/opt/npm-tools/bin:$PATH
WORKDIR /opt/npm-tools/lib
COPY docker/npm-tools/package.json docker/npm-tools/package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund \
 && ln -s lib/node_modules/.bin /opt/npm-tools/bin \
 && apt-get update \
 && playwright install --with-deps chromium \
 && playwright-cli --help >/dev/null \
 && rm -rf /var/lib/apt/lists/*

# pip itself, then python-docx for .docx report rendering, both hash-locked.
COPY docker/python/pip.txt docker/python/requirements.txt /tmp/
RUN pip install --no-cache-dir --require-hashes --only-binary=:all: -r /tmp/pip.txt \
 && pip install --no-cache-dir --require-hashes --only-binary=:all: -r /tmp/requirements.txt \
 && rm /tmp/pip.txt /tmp/requirements.txt

# Runtime guardrails for anything installed after the build:
#   NORMA_RIPGREP_NO_INSTALL  never `npm install -g @vscode/ripgrep` (rg comes from apt)
#   NPM_CONFIG_MIN_RELEASE_AGE  npm/npx refuse versions published < 7 days ago
#   PIP_ONLY_BINARY  pip never runs a source build's setup.py
ENV NORMA_RIPGREP_NO_INSTALL=1 \
    NPM_CONFIG_MIN_RELEASE_AGE=7 \
    NPM_CONFIG_IGNORE_SCRIPTS=true \
    NPM_CONFIG_AUDIT=false \
    NPM_CONFIG_FUND=false \
    PIP_ONLY_BINARY=:all:

WORKDIR /app
COPY --from=gobuild /out/antifox /app/antifox
COPY skills/ /app/skills/
# data/ (SQLite + jwt.key) is the persistence point
VOLUME ["/app/data"]
EXPOSE 8787
ENTRYPOINT ["/app/antifox"]
CMD ["-addr", ":8787", "-proxy", "127.0.0.1:8788"]
