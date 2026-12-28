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

# ---------------------------------------------------------------------------
# Dependency checks
# ---------------------------------------------------------------------------
check_dependencies() {
  local deps=("grep" "sed" "sort" "tail" "wc")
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
# Each adapter prints the path of the log file to scan on stdout and returns 1
# on a genuine fetch failure. "No matches" is empty input, not a failure.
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

  # "||", not "if !": bash does not negate a failed redirection on a { } group.
  { [[ -z "$grep_output" ]] || printf '%s\n' "$grep_output" | tail -n "${LINES_TO_READ}"; } >"$OUTPUT_FILE" || {
    echo "Error: Failed to write logs to $OUTPUT_FILE" >&2
    return 1
  }
  echo "$OUTPUT_FILE"
}

fetch_from_file() {
  local fixture_file="$1"
  if [[ ! -f "$fixture_file" ]]; then
    echo "Log file not found: $fixture_file" >&2
    return 1
  fi
  echo "$fixture_file"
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

  local input_file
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

  input_file=$("$fetch_adapter" "$@") || exit 1

  local grep_matches grep_exit=0
  grep_matches=$(grep -oE '\[Client [0-9]{1,3}(\.[0-9]{1,3}){3}\]' "$input_file") || grep_exit=$?
  # grep exit 1 = no matches (empty input); anything above 1 is a read failure.
  if [[ $grep_exit -gt 1 ]]; then
    echo "Error: Failed to read log file: $input_file" >&2
    return 1
  fi

  local raw_ips=()
  if [[ -n "$grep_matches" ]]; then
    # A checked assignment: process substitution would discard the exit status.
    local unique_ips
    unique_ips=$(printf '%s\n' "$grep_matches" | sed -E 's/^\[Client (.*)\]$/\1/' | sort -u) || {
      echo "Error: Failed to extract client IPs from $input_file" >&2
      return 1
    }
    mapfile -t raw_ips <<<"$unique_ips"
  fi

  # Sanitize: reject any value that is not a valid IPv4 address.
  local extracted_ips=()
  for ip in "${raw_ips[@]}"; do
    if validate_ipv4 "$ip"; then
      extracted_ips+=("$ip")
    else
      echo "Warning: Skipping malformed IP: $ip" >&2
    fi
  done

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
