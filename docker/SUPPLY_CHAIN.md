# Supply chain pins

Every external input to the images is fixed by digest, hash, or snapshot timestamp. Bump a pin on purpose, rebuild, and re-run the scans below before deploying.

## Where each pin lives

| Input | Pin | File |
| --- | --- | --- |
| Dockerfile frontend | `docker/dockerfile:1.29.0@sha256:...` | `Dockerfile`, `Dockerfile.postgres` (line 1) |
| Node, Go, Python base images | tag + `sha256` digest | `Dockerfile` (`NODE_IMAGE`, `GO_IMAGE`, `RUNTIME_IMAGE`) |
| Postgres base image | tag + `sha256` digest | `Dockerfile.postgres` (`PG_IMAGE`) |
| Debian packages | `snapshot.debian.org` timestamp, GPG-verified | `Dockerfile` (`DEBIAN_SNAPSHOT`) |
| Alpine packages | exact `pkg=version` | `Dockerfile.postgres` |
| pgvector source | `ADD --checksum=sha256:...` | `Dockerfile.postgres` |
| npm | registry tarball, `ADD --checksum=sha256:...` | `Dockerfile` (`NPM_VERSION`) |
| Playwright MCP/CLI, filesystem MCP | lockfile with integrity hashes | `docker/npm-tools/package-lock.json` |
| Chromium | revision fixed by the locked `playwright-core` | `docker/npm-tools/package-lock.json` |
| pip, python-docx | `--require-hashes` | `docker/python/pip.txt`, `docker/python/requirements.txt` |
| Web build deps | lockfile with integrity hashes | `web/package-lock.json` |
| Go modules | `go.sum`, `go mod verify` in the build | `go.mod`, `go.sum` |

Fonts from `next/font/google` are downloaded by the web build and are not pinned. They are font files only and end up as static assets.

## Version policy

Take versions published at least 7 days ago. Malicious releases are usually caught and pulled within that window.

```bash
# npm (npm >= 11.10)
npm install --package-lock-only --ignore-scripts --min-release-age=7
# Python
uv pip compile docker/python/requirements.in --universal --python-version 3.13 \
  --generate-hashes --exclude-newer <YYYY-MM-DD, 7 days ago> -o docker/python/requirements.txt
# Image digest for a tag
docker buildx imagetools inspect <image>:<exact-tag> --format '{{json .Manifest.Digest}}'
```

Moving `DEBIAN_SNAPSHOT` forward is how the image picks up Debian security updates.

## Runtime controls

The image ships every tool antifox needs, so no package is downloaded at startup:

- The `browser` and `filesystem` MCP servers are seeded as `npx <package>@<exact version>`. `NPM_CONFIG_PREFIX=/opt/npm-tools` makes the locked tree npm's global install, so npx runs the baked copy of a matching version instead of downloading it (it still reads registry metadata to resolve the version). `db/mcp_pins_test.go` fails when `docker/npm-tools/package.json` and the `db/db.go` seeds drift apart. Seeds apply to a fresh database only.
- `NORMA_RIPGREP_NO_INSTALL=1` stops the Grep tool from running `npm install -g @vscode/ripgrep`.
- `NPM_CONFIG_MIN_RELEASE_AGE=7`, `NPM_CONFIG_IGNORE_SCRIPTS=true`, and `PIP_ONLY_BINARY=:all:` apply to any install an agent runs.
- The intercept rule `[builtin] package install or remote script execution` holds package installs and `curl | sh` for human approval.

## Scans

Run against the built images and lockfiles. Scanner images are pinned by digest.

```bash
# Lockfiles
docker run --rm -v "$PWD:/src:ro" \
  ghcr.io/google/osv-scanner@sha256:4f3b7e2c64b9d38a5febc5a7e4a3dfef1d1362f726dea7a2ef4762b46469fcd0 \
  scan source -L /src/web/package-lock.json -L /src/docker/npm-tools/package-lock.json \
  -L requirements.txt:/src/docker/python/requirements.txt -L /src/go.mod

# npm registry signatures and provenance
(cd web && npm audit signatures) && (cd docker/npm-tools && npm audit signatures)

# Images (OS packages, binaries, bundled language packages)
docker save antifox:<tag> -o /tmp/antifox.tar
docker run --rm -v /tmp:/img:ro \
  anchore/grype@sha256:6b06708b036f74b2cd70e94b706b4586af96d1932e6ac46255940b2e39dd44a9 \
  docker-archive:/img/antifox.tar --only-fixed
```
