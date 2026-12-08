#!/usr/bin/env bash
# AntiFox installer: (1) all-Docker  (2) build & run locally
set -euo pipefail
cd "$(cd "$(dirname "$0")" && pwd)"

info(){ printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok(){   printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn(){ printf '\033[33m[!]\033[0m %s\n' "$*"; }
die(){  printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }
ask(){  local p="$1" d="${2:-}" a; read -rp "$p${d:+ [$d]}: " a; echo "${a:-$d}"; }
rand(){ head -c 18 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24; }

# ── docker detection / auto install ────────────────────────────────
ensure_docker(){
  if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    ok "docker and docker compose detected"; return
  fi
  warn "docker / docker compose not found"
  case "$(uname -s)" in
    Linux)
      if [ "$(ask 'Install Docker automatically? (y/n)' y)" = y ]; then
        # Docker's convenience script (what get.docker.com serves) at a fixed
        # docker/docker-install commit, checked against its SHA-256 before it runs.
        local script; script="$(mktemp)"
        curl -fsSLo "$script" https://raw.githubusercontent.com/docker/docker-install/8ad27bd3ac871feabe62f1d926c4067800c1732f/install.sh
        echo "77f623a9f23857ebc45a50e37696fc406e3a60bda4ef17399444f792ecf8895d  $script" | sha256sum -c - >/dev/null \
          || die "Docker install script checksum mismatch"
        sh "$script"
        rm -f "$script"
        sudo usermod -aG docker "$USER" || true
        ok "Docker installed (group change takes effect after re-login for sudo-free docker)"
      else
        die "Please install docker yourself and retry"
      fi ;;
    Darwin) die "On macOS install Docker Desktop: https://www.docker.com/products/docker-desktop/" ;;
    *)      die "Please install docker yourself and retry" ;;
  esac
}

# ── (1) all-Docker ─────────────────────────────────────────────────
install_docker(){
  ensure_docker
  if [ ! -f .env ]; then
    cp .env.example .env 2>/dev/null || true
    local pw key
    pw="$(ask 'Postgres password (Enter for random)' "$(rand)")"
    key="$(ask 'ANTHROPIC_API_KEY (may leave empty, configure later in the UI)' '')"
    sed -i.bak "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=${pw}|" .env
    sed -i.bak "s|^ANTHROPIC_API_KEY=.*|ANTHROPIC_API_KEY=${key}|" .env
    rm -f .env.bak
    ok ".env generated (POSTGRES_PASSWORD set)"
  else
    info "Reusing existing .env"
  fi
  info "Pulling images and starting…"
  docker compose pull || true
  docker compose up -d
  ok "Started → http://localhost:8787"
  info "Logs: docker compose logs -f antifox"
}

# ── (2) local build & run ─────────────────────────────────────────
install_local(){
  echo "Database setup:"
  echo "  1) Connect to an existing PostgreSQL"
  echo "  2) Run PostgreSQL in Docker (requires docker)"
  case "$(ask 'Choose' 1)" in
    2)
      ensure_docker
      local pw; pw="$(ask 'Postgres password (Enter for random)' "$(rand)")"
      docker run -d --name antifox-pg -p 5432:5432 \
        -e POSTGRES_USER=antifox -e POSTGRES_PASSWORD="$pw" -e POSTGRES_DB=antifox \
        -v antifox-pg:/var/lib/postgresql/data postgres:16-alpine@sha256:a0aa83bb6b608d6d3471e79745b6be0fd25f09d1ae6a2ad87bb4b0074816ffbf
      DB_HOST=127.0.0.1 DB_PORT=5432 DB_USER=antifox DB_PASS="$pw" DB_NAME=antifox DB_SSL=disable ;;
    *)
      DB_HOST="$(ask 'Database host' 127.0.0.1)"
      DB_PORT="$(ask 'Port' 5432)"
      DB_USER="$(ask 'User' antifox)"
      DB_PASS="$(ask 'Password' '')"
      DB_NAME="$(ask 'Database name' antifox)"
      DB_SSL="$(ask 'sslmode (disable/require)' disable)" ;;
  esac

  # Write config.json
  cat > config.json <<JSON
{
  "database": {
    "host": "${DB_HOST}",
    "port": ${DB_PORT},
    "user": "${DB_USER}",
    "password": "${DB_PASS}",
    "dbname": "${DB_NAME}",
    "sslmode": "${DB_SSL}"
  }
}
JSON
  ok "config.json written"

  # go toolchain check
  command -v go >/dev/null 2>&1 || die "Go not found, install Go (>=1.26) first: https://go.dev/dl/"
  # Build with exactly the toolchain go.mod pins; go downloads it (checksum-
  # verified) when the local go is a different version.
  GOTOOLCHAIN="$(sed -n 's/^toolchain //p' go.mod)"
  export GOTOOLCHAIN
  ok "Go: $(go version)"

  # The embedded frontend needs node to produce the static export
  if command -v npm >/dev/null 2>&1; then
    info "Building frontend static export…"
    ( cd web && npm ci && npm run build:static )
    rm -rf server/webui/dist && mkdir -p server/webui/dist && cp -r web/out/. server/webui/dist/
    info "Compiling embedded single binary…"
    CGO_ENABLED=0 go build -tags embedui -trimpath -o antifox ./cmd/antifox
  else
    warn "npm not found: building a backend WITHOUT the embedded frontend (run 'npm run dev' separately for the UI)"
    CGO_ENABLED=0 go build -o antifox ./cmd/antifox
  fi
  ok "Built → ./antifox"

  info "Starting… (Ctrl-C to exit)"
  ./antifox
}

echo "=============================="
echo "  AntiFox install"
echo "  1) All-Docker install"
echo "  2) Run locally (go build)"
echo "=============================="
case "$(ask 'Choose' 1)" in
  1) install_docker ;;
  2) install_local ;;
  *) die "Invalid choice" ;;
esac
