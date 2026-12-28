#!/usr/bin/env bash
# shellcheck disable=SC2154 # config vars are exported by init_env from .env
set -Eeuo pipefail
trap 'echo "ERROR: $(basename "$0") failed at line $LINENO" >&2' ERR

# ---------------------------------------------------------------------------
# Load .env (shared loader; no PATH pinning)
# ---------------------------------------------------------------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
source "$REPO_ROOT/lib/env.sh"
source "$REPO_ROOT/lib/blocklist.sh"
source "$REPO_ROOT/lib/ipv4_validator.sh"
source "$REPO_ROOT/lib/ip_extractor.sh"

# ---------------------------------------------------------------------------
# Dependency checks
# ---------------------------------------------------------------------------
check_dependencies() {
  local deps=("cat" "grep" "mktemp" "sed" "sort" "tail" "wc")
  if [[ $# -eq 0 ]]; then
    deps+=("docker")
  fi
  for cmd in "${deps[@]}"; do
    command -v "$cmd" >/dev/null 2>&1 || {
      echo "Error: Missing required command: $cmd" >&2
      exit 1
    }
  done
}

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
OUTPUT_FILE="$REPO_ROOT/logs.txt"
IP_FILE="$REPO_ROOT/client_ips.txt"

print_usage() {
  echo "Usage: $(basename "$0") [log_file]"
  echo "Without a file, the script refreshes logs.txt from Docker, prints unique client IPs, and appends new ones to client_ips.txt."
}

# ---------------------------------------------------------------------------
# Fetch adapters
# Each adapter writes candidate log lines to stdout (zero matches = empty output
# and return 0) and returns 1 on a genuine fetch or read failure.
# Every command checks its own status; never rely on errexit under ||.
# ---------------------------------------------------------------------------
fetch_from_docker() {
  # docker exec exits 1 both for "container missing/stopped" and for "grep found
  # nothing", so verify the container is running first to tell them apart.
  local running
  running=$(docker container inspect -f '{{.State.Running}}' "${DOCKER_CONTAINER_NAME}" 2>/dev/null) || running=""
  if [[ "$running" != "true" ]]; then
    echo "Error: Container '${DOCKER_CONTAINER_NAME}' not found or not running" >&2
    return 1
  fi

  local grep_output
  local grep_exit=0
  grep_output=$(docker exec "${DOCKER_CONTAINER_NAME}" bash -c "grep -hiE '${FILTER_PATTERN}' ${DOCKER_CONTAINER_LOG} 2>/dev/null" 2>/dev/null) || grep_exit=$?

  # grep exit 1 = no matches (empty input); anything above 1 is a real failure.
  if [[ $grep_exit -gt 1 ]]; then
    echo "Failed to read logs from container: ${DOCKER_CONTAINER_NAME}" >&2
    return 1
  fi

  if [[ -n "$grep_output" ]]; then
    (
      set -o pipefail
      printf '%s\n' "$grep_output" | tail -n "${LINES_TO_READ}" >"$OUTPUT_FILE"
    ) || {
      echo "Error: Failed to write logs to $OUTPUT_FILE" >&2
      return 1
    }
    cat "$OUTPUT_FILE" || {
      echo "Error: Failed to read logs from $OUTPUT_FILE" >&2
      return 1
    }
  else
    : >"$OUTPUT_FILE" || {
      echo "Error: Failed to write logs to $OUTPUT_FILE" >&2
      return 1
    }
  fi
}

fetch_from_file() {
  local fixture_file="$1"
  if [[ ! -f "$fixture_file" ]]; then
    echo "Log file not found: $fixture_file" >&2
    return 1
  fi
  cat "$fixture_file" 2>/dev/null || {
    echo "Error: Failed to read log file: $fixture_file" >&2
    return 1
  }
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
main() {
  check_dependencies "$@"

  if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
    print_usage
    exit 0
  fi

  local fetch_adapter

  if [[ $# -gt 0 ]]; then
    # File mode: the fixture file needs no config beyond .env itself.
    init_env "$REPO_ROOT"
    fetch_adapter=fetch_from_file
  else
    init_env "$REPO_ROOT" DOCKER_CONTAINER_NAME DOCKER_CONTAINER_LOG FILTER_PATTERN LINES_TO_READ
    if ! [[ "$LINES_TO_READ" =~ ^0*[1-9][0-9]*$ ]]; then
      echo "Error: LINES_TO_READ must be a positive integer, got '$LINES_TO_READ'" >&2
      return 1
    fi
    fetch_adapter=fetch_from_docker
  fi

  local candidates_file
  candidates_file=$(mktemp) || {
    echo "Error: Failed to create temporary file" >&2
    exit 1
  }
  # shellcheck disable=SC2064
  trap "rm -f '$candidates_file'" EXIT

  "$fetch_adapter" "$@" >"$candidates_file" || exit 1

  local extracted_output
  extracted_output=$(extract_client_ips <"$candidates_file") || exit 1

  local extracted_ips=()
  if [[ -n "$extracted_output" ]]; then
    mapfile -t extracted_ips <<<"$extracted_output"
  fi

  if [[ ${#extracted_ips[@]} -eq 0 ]]; then
    # No IPs: still create a missing Blocklist and fail if it is not a readable regular file.
    append_blocklist_ips "$IP_FILE" || return 1
    echo "No valid client IPs found." >&2
    exit 0
  fi

  append_blocklist_ips "$IP_FILE" "${extracted_ips[@]}" || return 1

  printf '%s\n' "${extracted_ips[@]}"
}

main "$@"
