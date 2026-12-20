#!/usr/bin/env bash
# One-line remote bootstrap for Air-UPI (Team PayPals) on macOS / Linux / Git Bash.
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/QWERTY-lab-tech/offline-upi/phase2/i18n-security-audit/install.sh | bash
# Optional env vars: AIRUPI_DIR, AIRUPI_BRANCH, AIRUPI_REPO_URL, AIRUPI_ARCHIVE_URL, AIRUPI_PORT, AIRUPI_HOST, AIRUPI_NO_START=1
set -euo pipefail

_AIRUPI_TMP_DIR=""
cleanup_tmp() {
  if [[ -n "${_AIRUPI_TMP_DIR}" && -d "${_AIRUPI_TMP_DIR}" ]]; then
    rm -rf "${_AIRUPI_TMP_DIR}"
  fi
}

main() {
  local repo_url="${AIRUPI_REPO_URL:-https://github.com/QWERTY-lab-tech/offline-upi.git}"
  local branch="${AIRUPI_BRANCH:-phase2/i18n-security-audit}"
  local archive_url="${AIRUPI_ARCHIVE_URL:-https://github.com/QWERTY-lab-tech/offline-upi/archive/refs/heads/${branch}.tar.gz}"
  local target_dir="${AIRUPI_DIR:-$(pwd)/offline-upi}"
  local port="${AIRUPI_PORT:-5000}"
  local host_addr="${AIRUPI_HOST:-127.0.0.1}"
  local no_start="${AIRUPI_NO_START:-0}"

  if [[ -f "./server.py" && -f "./start.sh" ]]; then
    target_dir="$(pwd)"
    echo "[Air-UPI] Using current repository directory: ${target_dir}"
  elif [[ -e "$target_dir" ]]; then
    if [[ ! -f "${target_dir}/server.py" ]]; then
      echo "[Air-UPI] Error: '${target_dir}' already exists and is not an Air-UPI repo. Remove it or set AIRUPI_DIR." >&2
      exit 1
    fi
    echo "[Air-UPI] Reusing existing directory: ${target_dir}"
    if [[ -d "${target_dir}/.git" ]] && command -v git >/dev/null 2>&1; then
      echo "[Air-UPI] Checking for latest updates..."
      if ! git -C "$target_dir" pull --ff-only; then
        echo "[Air-UPI] Skipping git pull (offline or local changes detected)."
      fi
    fi
  else
    if command -v git >/dev/null 2>&1; then
      echo "[Air-UPI] Cloning ${repo_url} (${branch}) into ${target_dir} ..."
      git clone --depth 1 --branch "$branch" "$repo_url" "$target_dir"
    elif command -v curl >/dev/null 2>&1 && command -v tar >/dev/null 2>&1; then
      echo "[Air-UPI] git not found; downloading source archive from GitHub..."
      local extracted_dir
      _AIRUPI_TMP_DIR="$(mktemp -d)"
      trap cleanup_tmp EXIT
      curl -fsSL "$archive_url" -o "${_AIRUPI_TMP_DIR}/airupi.tar.gz"
      mkdir -p "${_AIRUPI_TMP_DIR}/extracted"
      tar -xzf "${_AIRUPI_TMP_DIR}/airupi.tar.gz" -C "${_AIRUPI_TMP_DIR}/extracted"
      extracted_dir="$(find "${_AIRUPI_TMP_DIR}/extracted" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
      if [[ -z "$extracted_dir" ]]; then
        echo "[Air-UPI] Error: unexpected archive layout." >&2
        exit 1
      fi
      mkdir -p "$(dirname "$target_dir")"
      mv "$extracted_dir" "$target_dir"
      cleanup_tmp
      _AIRUPI_TMP_DIR=""
      trap - EXIT
    else
      echo "[Air-UPI] Error: install git (or curl + tar) and retry." >&2
      exit 1
    fi
  fi

  local start_script="${target_dir}/start.sh"
  if [[ ! -f "$start_script" ]]; then
    echo "[Air-UPI] Error: expected startup script not found at '${start_script}'." >&2
    exit 1
  fi
  chmod +x "$start_script"

  local start_args=(--host "$host_addr" --port "$port")
  if [[ "$no_start" == "1" ]]; then
    start_args+=(--no-start)
  fi
  exec bash "$start_script" "${start_args[@]}"
}

main "$@"
