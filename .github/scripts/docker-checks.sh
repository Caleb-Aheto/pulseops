#!/usr/bin/env bash
# Container checks for the CI `docker` job (BACKLOG #14). Also runnable locally.
#
#   .github/scripts/docker-checks.sh image pulseops:local
#       Size budget, non-root user, read-only venv, nothing that must not ship, and the
#       ARCHITECTURE §15 guard: no token -> `serve` refuses 0.0.0.0 and exits non-zero.
#
#   .github/scripts/docker-checks.sh config
#       `docker compose config` must fail, with the explanatory message, without a token.
#
#   PULSEOPS_API_TOKEN=<token from .env> .github/scripts/docker-checks.sh stack
#       Smoke test against a stack started with `docker compose up -d --wait`: health, auth, a
#       monitor on http://api:8000/healthz that records a `success` run, then graceful stops.
#       Stops worker and api, so run `docker compose down -v` afterwards.
set -euo pipefail

fail() {
  echo "::error::$*" >&2
  exit 1
}

ok() {
  echo "ok   $*"
}

check_image() {
  local image="${1:?usage: docker-checks.sh image <image>}"
  local budget_mb="${IMAGE_BUDGET_MB:-300}"

  # Sum of uncompressed layer sizes: the same on the classic and the containerd image store.
  local bytes size_mb
  bytes="$(docker history --human=false --format '{{.Size}}' "$image" | awk '{s += $1} END {print s}')"
  size_mb=$((bytes / 1000000))
  ((size_mb <= budget_mb)) || fail "runtime image is ${size_mb} MB, over the ${budget_mb} MB budget"
  ok "image size ${size_mb} MB (budget ${budget_mb} MB)"

  docker run --rm --entrypoint sh "$image" -euc '
    [ "$(id -un) $(id -u):$(id -g)" = "pulseops 10001:10001" ] || { echo "runs as $(id)"; exit 1; }
    if touch /app/.venv/.write-probe 2>/dev/null; then echo "/app/.venv is writable"; exit 1; fi
    if command -v uv >/dev/null || [ -n "$(find / -xdev -type f -name uv 2>/dev/null)" ]; then
      echo "uv binary present"; exit 1
    fi
    for path in /app/tests /app/src /app/.git /app/.env /home/pulseops/.env; do
      if [ -e "$path" ]; then echo "$path present"; exit 1; fi
    done
  ' || fail "runtime image contents check failed"
  ok "runs as pulseops (10001:10001), read-only venv, no uv, tests, .git or .env"

  local output status=0
  output="$(docker run --rm "$image" 2>&1)" || status=$?
  ((status != 0)) || fail "serve bound 0.0.0.0 without a token"
  grep -q "Refusing to bind '0.0.0.0' without PULSEOPS_API_TOKEN" <<<"$output" ||
    fail "serve exited ${status} without the §15 message: ${output}"
  ok "docker run without a token refuses 0.0.0.0 (exit ${status})"
}

check_config() {
  local output status=0
  # An empty --env-file keeps a local .env out of the check.
  output="$(env -u PULSEOPS_API_TOKEN POSTGRES_PASSWORD=unused \
    docker compose --env-file /dev/null config --quiet 2>&1)" || status=$?
  ((status != 0)) || fail "docker compose config accepted a missing PULSEOPS_API_TOKEN"
  grep -q "set PULSEOPS_API_TOKEN in .env" <<<"$output" ||
    fail "docker compose config failed without the explanatory message: ${output}"
  ok "docker compose config refuses a missing PULSEOPS_API_TOKEN (exit ${status})"
}

http_status() {
  curl --silent --output /dev/null --write-out '%{http_code}' "$@"
}

expect_status() {
  local want="$1" label="$2" got
  shift 2
  got="$(http_status "$@")"
  [[ "$got" == "$want" ]] || fail "${label}: expected HTTP ${want}, got ${got}"
  ok "${label} -> ${got}"
}

check_stack() {
  : "${PULSEOPS_API_TOKEN:?export PULSEOPS_API_TOKEN (the value in .env)}"
  local base_url="${SMOKE_BASE_URL:-http://127.0.0.1:8000}"
  local probe_deadline_s="${SMOKE_PROBE_DEADLINE_SECONDS:-90}"
  local stop_budget_ms=10000
  local auth="Authorization: Bearer ${PULSEOPS_API_TOKEN}"

  expect_status 200 "GET /healthz" "${base_url}/healthz"
  expect_status 401 "GET /api/v1/monitors without a token" "${base_url}/api/v1/monitors"
  expect_status 200 "GET /api/v1/monitors with the token" -H "$auth" "${base_url}/api/v1/monitors"

  local created monitor_id
  created="$(curl --silent --fail-with-body -H "$auth" -H 'Content-Type: application/json' \
    --data '{"name": "smoke-api-healthz", "url": "http://api:8000/healthz",
             "interval_seconds": 10, "timeout_seconds": 5}' \
    "${base_url}/api/v1/monitors")" || fail "POST /api/v1/monitors failed: ${created:-}"
  monitor_id="$(grep -o '"id":"[^"]*"' <<<"$created" | head -n 1 | cut -d '"' -f 4)"
  [[ -n "$monitor_id" ]] || fail "no monitor id in: ${created}"
  ok "POST /api/v1/monitors -> ${monitor_id}"

  local started=$SECONDS runs=""
  until runs="$(curl --silent --fail -H "$auth" \
    "${base_url}/api/v1/monitors/${monitor_id}/probe-runs?outcome=success&limit=1")" &&
    ! grep -q '"total":0,' <<<"$runs"; do
    ((SECONDS - started < probe_deadline_s)) ||
      fail "no success probe run within ${probe_deadline_s}s; last response: ${runs}"
    sleep 3
  done
  ok "worker recorded a success probe run after $((SECONDS - started))s"

  # The worker exits 0. uvicorn re-raises SIGTERM after a clean shutdown, so the api exits 143.
  # 137 would mean Docker had to SIGKILL the process after the grace period.
  local service allowed elapsed_ms started_ms container exit_code
  for service in worker:0 api:0,143; do
    allowed="${service#*:}"
    service="${service%%:*}"
    started_ms="$(date +%s%3N)"
    docker compose stop "$service" || fail "docker compose stop ${service} failed"
    elapsed_ms=$(($(date +%s%3N) - started_ms))
    container="$(docker compose ps --all --quiet "$service")"
    exit_code="$(docker inspect --format '{{.State.ExitCode}}' "$container")"
    ((elapsed_ms < stop_budget_ms)) ||
      fail "docker compose stop ${service} took ${elapsed_ms} ms (budget ${stop_budget_ms} ms)"
    [[ ",${allowed}," == *",${exit_code},"* ]] ||
      fail "${service} exited ${exit_code} on stop (expected ${allowed})"
    ok "docker compose stop ${service}: ${elapsed_ms} ms, exit code ${exit_code}"
  done
}

case "${1:-}" in
  image) check_image "${2:-}" ;;
  config) check_config ;;
  stack) check_stack ;;
  *) fail "usage: docker-checks.sh image <image> | config | stack" ;;
esac
