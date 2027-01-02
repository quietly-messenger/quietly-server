#!/usr/bin/env bash
# Runs a throwaway home server for client development: plain HTTP on loopback,
# cheap proofs of work, high limits, open registration, and local push endpoints.
#
#   scripts/dev-server.sh            listens on 127.0.0.1:8080
#   PORT=9000 scripts/dev-server.sh
#   REGISTRATION=invite scripts/dev-server.sh
#
# With DATABASE_URL it uses that database, which must be empty or a development
# database. Otherwise it starts its own PostgreSQL from the locally installed
# binaries in a temporary directory and deletes it on exit.
set -euo pipefail
cd "$(dirname "$0")/.."

port="${PORT:-8080}"
tmp="$(mktemp -d)"
chmod 755 "$tmp"
pg=""

# initdb refuses to run as root, so containers use another account for it.
as_db_user() {
  if [ "$(id -u)" = 0 ]; then
    su "${DEV_DB_USER:-nobody}" -s /bin/bash -c "$(printf '%q ' "$@")"
  else
    "$@"
  fi
}

stop() {
  [ -n "$pg" ] && as_db_user "$pg/pg_ctl" -D "$tmp/db/data" -m immediate stop >/dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap stop EXIT

if [ -z "${DATABASE_URL:-}" ]; then
  for d in "$(pg_config --bindir 2>/dev/null || true)" /usr/lib/postgresql/*/bin /opt/homebrew/opt/postgresql*/bin; do
    [ -x "$d/initdb" ] && pg="$d"
  done
  [ -n "$pg" ] || { echo "PostgreSQL is not installed: set DATABASE_URL to an empty database" >&2; exit 1; }
  db_port="${DB_PORT:-54329}"
  mkdir "$tmp/db"
  [ "$(id -u)" = 0 ] && chown "${DEV_DB_USER:-nobody}" "$tmp/db"
  as_db_user "$pg/initdb" -D "$tmp/db/data" -U quietly --auth=trust >/dev/null
  as_db_user "$pg/pg_ctl" -D "$tmp/db/data" -l "$tmp/db/log" -w \
    -o "-p $db_port -k $tmp/db -c listen_addresses=127.0.0.1" start >/dev/null
  export DATABASE_URL="postgresql://quietly@127.0.0.1:$db_port/postgres?sslmode=disable"
fi

if [ -z "$(psql "$DATABASE_URL" -Atc "SELECT to_regclass('accounts')")" ]; then
  for f in migrations/*.up.sql; do
    psql "$DATABASE_URL" -q -v ON_ERROR_STOP=1 -f "$f"
  done
fi

go build -o "$tmp/quietly-server" ./cmd/server
"$tmp/quietly-server" admin registration "${REGISTRATION:-open}"

# The names under which clients reach this server. 10.0.2.2 is the host as the
# Android emulator sees it; with "adb reverse" a phone uses localhost.
export SERVER_HOSTS="${SERVER_HOSTS:-localhost:$port,127.0.0.1:$port,10.0.2.2:$port}"
export SERVER_ADDR="127.0.0.1:$port"
if [ -n "$pg" ]; then journal="$tmp/journal"; else journal=off; fi # a database that stays needs one that stays
export JOURNAL_FILE="${JOURNAL_FILE:-$journal}"
export ATTACHMENT_DIR="${ATTACHMENT_DIR:-$tmp/attachments}"
export PUSH_ALLOW_INSECURE_DEV="${PUSH_ALLOW_INSECURE_DEV:-true}"
export POW_DIFFICULTY="${POW_DIFFICULTY:-8}"
export INTRO_POW_BITS="${INTRO_POW_BITS:-8}"
export INTRO_PER_HOUR="${INTRO_PER_HOUR:-100000}"
export CONTACT_PER_MINUTE="${CONTACT_PER_MINUTE:-100000}"
export REQUESTS_PER_MINUTE="${REQUESTS_PER_MINUTE:-100000}"
export BUNDLE_FETCH_PER_HOUR="${BUNDLE_FETCH_PER_HOUR:-100000}"
"$tmp/quietly-server" &
server=$!
echo "operator commands: DATABASE_URL='$DATABASE_URL' SERVER_HOSTS='$SERVER_HOSTS' go run ./cmd/server admin invite create"
trap 'kill $server 2>/dev/null; wait $server 2>/dev/null; stop' EXIT
trap 'exit 0' INT TERM
wait $server
