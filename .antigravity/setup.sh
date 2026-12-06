#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

echo "=== Antigravity Cloud Sandbox Setup (OpenJDK 21 + Gradle + PostgreSQL 18) ==="

OS_NAME="$(uname -s)"

ensure_linux_packages() {
  local need_apt_update=0
  if ! command -v java >/dev/null 2>&1 || ! java -version 2>&1 | grep -qE '"21\.'; then
    need_apt_update=1
  fi
  if ! command -v psql >/dev/null 2>&1 || ! psql --version 2>&1 | grep -qE ' 18\.'; then
    need_apt_update=1
  fi

  if [ "$need_apt_update" -eq 0 ]; then
    return 0
  fi

  local sudo_cmd=""
  if [ "$(id -u)" -ne 0 ]; then
    if command -v sudo >/dev/null 2>&1; then
      sudo_cmd="sudo"
    else
      echo "ERROR: OpenJDK 21 / PostgreSQL 18 missing and sudo unavailable." >&2
      exit 1
    fi
  fi

  export DEBIAN_FRONTEND=noninteractive
  $sudo_cmd apt-get update -qq
  $sudo_cmd apt-get install -y -qq curl ca-certificates gnupg lsb-release openjdk-21-jdk

  if ! command -v psql >/dev/null 2>&1 || ! psql --version 2>&1 | grep -qE ' 18\.'; then
    $sudo_cmd install -d /usr/share/postgresql-common/pgdg
    $sudo_cmd curl -fsSL -o /usr/share/postgresql-common/pgdg/apt.postgresql.org.asc \
      https://www.postgresql.org/media/keys/ACCC4CF8.asc
    local codename
    codename="$(lsb_release -cs)"
    echo "deb [signed-by=/usr/share/postgresql-common/pgdg/apt.postgresql.org.asc] https://apt.postgresql.org/pub/repos/apt ${codename}-pgdg main" \
      | $sudo_cmd tee /etc/apt/sources.list.d/pgdg.list >/dev/null
    $sudo_cmd apt-get update -qq
    $sudo_cmd apt-get install -y -qq postgresql-18 postgresql-client-18
  fi
}

if [ "$OS_NAME" = "Linux" ]; then
  if command -v apt-get >/dev/null 2>&1; then
    ensure_linux_packages
  fi
  if [ -z "${JAVA_HOME:-}" ] && [ -d "/usr/lib/jvm/java-21-openjdk-amd64" ]; then
    export JAVA_HOME="/usr/lib/jvm/java-21-openjdk-amd64"
  elif [ -z "${JAVA_HOME:-}" ] && [ -d "/usr/lib/jvm/java-21-openjdk-arm64" ]; then
    export JAVA_HOME="/usr/lib/jvm/java-21-openjdk-arm64"
  fi
elif [ "$OS_NAME" = "Darwin" ]; then
  if [ -z "${JAVA_HOME:-}" ] && [ -d "/opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home" ]; then
    export JAVA_HOME="/opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home"
  fi
  if [ -d "/opt/homebrew/opt/postgresql@18/bin" ]; then
    export PATH="/opt/homebrew/opt/postgresql@18/bin:$PATH"
  fi
fi

if [ -n "${JAVA_HOME:-}" ]; then
  export PATH="$JAVA_HOME/bin:$PATH"
fi

echo "[1/3] Checking Java 21..."
java -version 2>&1 | head -n 2
if ! java -version 2>&1 | grep -qE '"21\.'; then
  echo "ERROR: OpenJDK 21 is required." >&2
  exit 1
fi

echo "[2/3] Checking Gradle wrapper..."
cd "$ROOT_DIR"
chmod +x ./gradlew ./scripts/pg18_local.sh
./gradlew --version | head -n 6

echo "[3/3] Checking PostgreSQL 18 binaries..."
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
if [ -z "$PG_BIN" ] || [ ! -x "$PG_BIN/postgres" ]; then
  echo "ERROR: PostgreSQL 18 server binaries (pg_ctl/initdb/postgres) not found." >&2
  exit 1
fi
"$PG_BIN/postgres" --version
if ! "$PG_BIN/postgres" --version | grep -qE ' 18\.'; then
  echo "ERROR: Expected PostgreSQL 18.x, got: $("$PG_BIN/postgres" --version)" >&2
  exit 1
fi

echo "SETUP_OK: OpenJDK 21, Gradle wrapper, and PostgreSQL 18 verified."
