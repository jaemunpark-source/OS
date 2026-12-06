#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
PGDATA="$ROOT_DIR/.pgdata"
PGLOG="$ROOT_DIR/.pg18.log"
PGPORT="${OS_PG_PORT:-55455}"
PGHOST="${OS_PG_HOST:-127.0.0.1}"
PGDB="${OS_PG_DB:-os_layer0_test}"
PGSUPER="${OS_PG_ADMIN_USER:-${USER:-postgres}}"

PG_BIN=""
for cand in "/opt/homebrew/opt/postgresql@18/bin" "/usr/lib/postgresql/18/bin"; do
  if [ -x "$cand/pg_ctl" ]; then
    PG_BIN="$cand"
    break
  fi
done
if [ -z "$PG_BIN" ] && command -v pg_ctl >/dev/null 2>&1; then
  PG_BIN="$(dirname "$(command -v pg_ctl)")"
fi
if [ -z "$PG_BIN" ] || [ ! -x "$PG_BIN/pg_ctl" ]; then
  echo "ERROR: PostgreSQL 18 pg_ctl binary not found" >&2
  exit 1
fi

cmd="${1:-status}"

run_pg() {
  if [ "$(id -u)" -eq 0 ]; then
    if ! id postgres >/dev/null 2>&1; then
      echo "ERROR: PostgreSQL refuses to run as root and 'postgres' OS user was not found." >&2
      exit 1
    fi
    su -s /bin/sh postgres -c "$*"
  else
    sh -c "$*"
  fi
}

ensure_init() {
  if [ ! -d "$PGDATA" ]; then
    if [ "$(id -u)" -eq 0 ]; then
      install -d -m 0700 -o postgres -g postgres "$PGDATA"
      touch "$PGLOG"
      chown postgres:postgres "$PGLOG"
    fi
    run_pg "\"$PG_BIN/initdb\" -D \"$PGDATA\" --auth=trust --encoding=UTF8 --locale=C -U \"$PGSUPER\" >/dev/null"
    cat >> "$PGDATA/postgresql.conf" <<EOF
listen_addresses = '127.0.0.1'
port = $PGPORT
unix_socket_directories = '/tmp'
max_connections = 120
shared_buffers = 256MB
log_lock_waits = on
deadlock_timeout = '500ms'
log_min_duration_statement = -1
synchronous_commit = on
EOF
  fi
}

case "$cmd" in
  start)
    ensure_init
    if run_pg "\"$PG_BIN/pg_ctl\" -D \"$PGDATA\" status >/dev/null 2>&1"; then
      echo "PG 18 already running on $PGHOST:$PGPORT"
    else
      run_pg "\"$PG_BIN/pg_ctl\" -D \"$PGDATA\" -l \"$PGLOG\" -w start >/dev/null"
    fi
    "$PG_BIN/psql" -h "$PGHOST" -p "$PGPORT" -U "$PGSUPER" -d postgres -tAc "SELECT 1 FROM pg_database WHERE datname = '$PGDB'" | grep -q 1 || \
      "$PG_BIN/createdb" -h "$PGHOST" -p "$PGPORT" -U "$PGSUPER" "$PGDB"
    echo "PG_READY host=$PGHOST port=$PGPORT db=$PGDB"
    ;;
  reset)
    "$0" stop || true
    rm -rf "$PGDATA" "$PGLOG"
    "$0" start
    ;;
  doctor)
    "$PG_BIN/psql" -h "$PGHOST" -p "$PGPORT" -U "$PGSUPER" -d "$PGDB" -v ON_ERROR_STOP=1 -c "SELECT version(), current_database(), inet_server_port();"
    ;;
  stop)
    if [ -d "$PGDATA" ] && run_pg "\"$PG_BIN/pg_ctl\" -D \"$PGDATA\" status >/dev/null 2>&1"; then
      run_pg "\"$PG_BIN/pg_ctl\" -D \"$PGDATA\" -m fast -w stop >/dev/null"
      echo "PG_STOPPED port=$PGPORT"
    else
      echo "PG_NOT_RUNNING port=$PGPORT"
    fi
    ;;
  status)
    if [ -d "$PGDATA" ] && run_pg "\"$PG_BIN/pg_ctl\" -D \"$PGDATA\" status >/dev/null 2>&1"; then
      echo "PG_RUNNING port=$PGPORT"
    else
      echo "PG_STOPPED port=$PGPORT"
      exit 1
    fi
    ;;
  *)
    echo "Usage: $0 {start|reset|doctor|stop|status}" >&2
    exit 2
    ;;
esac
