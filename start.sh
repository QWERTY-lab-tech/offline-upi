#!/usr/bin/env bash
# One-command macOS / Linux / Git Bash startup script for Air-UPI (Team PayPals)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

PORT_ARG=""
HOST_ARG=""
NO_START_ARG=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --port|-p)
      PORT_ARG="${2:?Missing value for --port}"
      shift 2
      ;;
    --host|-H)
      HOST_ARG="${2:?Missing value for --host}"
      shift 2
      ;;
    --no-start)
      NO_START_ARG="1"
      shift
      ;;
    -h|--help)
      echo "Usage: ./start.sh [--host ADDR] [--port PORT] [--no-start]"
      exit 0
      ;;
    *)
      echo "[Air-UPI] Unknown option: $1" >&2
      echo "Usage: ./start.sh [--host ADDR] [--port PORT] [--no-start]" >&2
      exit 2
      ;;
  esac
done

find_python310() {
  local cand
  for cand in python3 python; do
    if command -v "$cand" >/dev/null 2>&1; then
      if "$cand" -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" >/dev/null 2>&1; then
        printf '%s\n' "$cand"
        return 0
      fi
    fi
  done
  return 1
}

load_dotenv() {
  local env_file="$1"
  [[ -f "$env_file" ]] || return 0
  local raw_line line key val
  while IFS= read -r raw_line || [[ -n "$raw_line" ]]; do
    line="${raw_line%$'\r'}"
    line="${line#"${line%%[![:space:]]*}"}"
    line="${line%"${line##*[![:space:]]}"}"
    [[ -z "$line" || "$line" == \#* ]] && continue
    if [[ "$line" == export\ * ]]; then
      line="${line#export }"
      line="${line#"${line%%[![:space:]]*}"}"
    fi
    [[ "$line" == *"="* ]] || continue
    key="${line%%=*}"
    val="${line#*=}"
    key="${key%"${key##*[![:space:]]}"}"
    val="${val#"${val%%[![:space:]]*}"}"
    val="${val%"${val##*[![:space:]]}"}"
    [[ "$key" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || continue
    if [[ ${#val} -ge 2 ]]; then
      if [[ ( "$val" == \"*\" ) || ( "$val" == \'*\' ) ]]; then
        val="${val:1:${#val}-2}"
      fi
    fi
    if [[ -z "${!key+x}" ]]; then
      export "${key}=${val}"
    fi
  done < "$env_file"
}

resolve_venv_python() {
  if [[ -x ".venv/bin/python" ]]; then
    printf '%s\n' ".venv/bin/python"
    return 0
  elif [[ -x ".venv/Scripts/python.exe" ]]; then
    printf '%s\n' ".venv/Scripts/python.exe"
    return 0
  fi
  return 1
}

VENV_PYTHON=""
if ! VENV_PYTHON="$(resolve_venv_python)"; then
  PY_BIN=""
  if ! PY_BIN="$(find_python310)"; then
    echo "[Air-UPI] Error: Python 3.10 or newer is required." >&2
    exit 1
  fi
  echo "[Air-UPI] Creating Python virtual environment..."
  if ! "$PY_BIN" -m venv .venv; then
    echo "[Air-UPI] Failed to create .venv. On Debian/Ubuntu, install python3-venv and retry." >&2
    exit 1
  fi
  VENV_PYTHON="$(resolve_venv_python)"
fi

if ! "$VENV_PYTHON" -c "import flask, werkzeug, cryptography, requests" >/dev/null 2>&1; then
  echo "[Air-UPI] Installing runtime dependencies..."
  "$VENV_PYTHON" -m pip install --disable-pip-version-check Flask==3.1.3 Werkzeug==3.1.9 cryptography==50.0.2 "requests>=2.32.0"
fi

load_dotenv "$SCRIPT_DIR/.env"

PORT="${PORT_ARG:-${AIRUPI_PORT:-5000}}"
HOST_ADDR="${HOST_ARG:-${AIRUPI_HOST:-127.0.0.1}}"
NO_START="${NO_START_ARG:-${AIRUPI_NO_START:-0}}"

if [[ -z "${AIRUPI_SECRET_KEY:-}" || ${#AIRUPI_SECRET_KEY} -lt 32 || "${AIRUPI_SECRET_KEY}" == "replace-with-a-random-32-plus-char-secret-key" ]]; then
  AIRUPI_SECRET_KEY="$("$VENV_PYTHON" -c "import secrets; print(secrets.token_hex(32))")"
  export AIRUPI_SECRET_KEY
  echo "[Air-UPI] Generated ephemeral AIRUPI_SECRET_KEY for this session."
fi

export AIRUPI_INITIAL_BALANCE="${AIRUPI_INITIAL_BALANCE:-10000}"

DISPLAY_HOST="$HOST_ADDR"
[[ "$DISPLAY_HOST" == "0.0.0.0" ]] && DISPLAY_HOST="127.0.0.1"

if [[ "$NO_START" == "1" ]]; then
  echo "[Air-UPI] Setup complete. Start anytime with: ./start.sh --port ${PORT}"
  exit 0
fi

echo "[Air-UPI] Starting server on http://${DISPLAY_HOST}:${PORT} (bound to ${HOST_ADDR}) ..."
echo "[Air-UPI] Press Ctrl+C to stop. Use --port 5001 if port ${PORT} is already in use (e.g. macOS AirPlay)."
exec "$VENV_PYTHON" -m flask --app server run --host "$HOST_ADDR" --port "$PORT"
