#!/usr/bin/env bash

set -Eeuo pipefail
trap 'echo "ERROR: $(basename "$0") failed at line $LINENO" >&2' ERR

# ---------------------------------------------------------------------------
# Load .env (shared loader; no PATH pinning)
# ---------------------------------------------------------------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
source "$REPO_ROOT/lib/env.sh"
source "$REPO_ROOT/lib/ipv4_validator.sh"

# ---------------------------------------------------------------------------
# Dependency checks
# ---------------------------------------------------------------------------
check_dependencies() {
  local deps=("grep" "sed" "sort" "tail")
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
output_file="$REPO_ROOT/logs.txt"
ip_file="$REPO_ROOT/client_ips.txt"

print_usage() {
  echo "Usage: $(basename "$0") [log_file]"
  echo "Without a file, the script refreshes logs.txt from Docker, prints unique client IPs, and appends new ones to client_ips.txt."
}

# ---------------------------------------------------------------------------
# Fetch adapters
# ---------------------------------------------------------------------------
fetch_from_docker() {
  # Verify container exists and is running before attempting grep.
  # docker exec returns exit 1 for both "container missing" and "grep no-match",
  # so we must check container health first to distinguish them.
  if ! docker container inspect "${DOCKER_CONTAINER_NAME}" >/dev/null 2>&1; then
    echo "Error: Container '${DOCKER_CONTAINER_NAME}' not found or not running" >&2
    return 1
  fi
  
  # Run grep inside Docker container. Capture output and exit code separately
  # so we can distinguish grep exit 1 (no matches) from docker failure.
  local grep_output
  local grep_exit=0
  
  grep_output=$(docker exec "${DOCKER_CONTAINER_NAME}" bash -c "grep -hiE '${FILTER_PATTERN}' ${DOCKER_CONTAINER_LOG} 2>/dev/null" 2>/dev/null) || grep_exit=$?
  
  # grep exit 1 = no matches (not an error); container already verified above
  if [[ $grep_exit -eq 1 ]]; then
    grep_output=""
  elif [[ $grep_exit -gt 1 ]]; then
    # grep error or unexpected docker exec failure
    echo "Failed to read logs from container: ${DOCKER_CONTAINER_NAME}" >&2
    return 1
  fi
  
  # Write output to file (tail handles empty input gracefully)
  echo "$grep_output" | tail -n "${LINES_TO_READ}" >"$output_file"
  return 0
}

fetch_from_file() {
  local input_file="$1"
  if [[ ! -f "$input_file" ]]; then
    echo "Log file not found: $input_file" >&2
    return 1
  fi
  # File mode: just copy to output_file for consistent processing
  cp "$input_file" "$output_file"
  return 0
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
  local use_docker=true

  if [[ $# -gt 0 ]]; then
    # File mode: only require FILTER_PATTERN and LINES_TO_READ
    init_env "$REPO_ROOT" FILTER_PATTERN LINES_TO_READ
    input_file="$1"
    use_docker=false
  else
    # Docker mode: require all Docker vars
    init_env "$REPO_ROOT" DOCKER_CONTAINER_NAME DOCKER_CONTAINER_LOG FILTER_PATTERN LINES_TO_READ
    use_docker=true
  fi

  # Fetch logs using appropriate adapter
  if [[ "$use_docker" == true ]]; then
    if ! fetch_from_docker; then
      exit 1
    fi
    input_file="$output_file"
  else
    if ! fetch_from_file "$input_file"; then
      exit 1
    fi
  fi

  if [[ ! -f "$ip_file" ]]; then
    touch "$ip_file"
  fi

  mapfile -t raw_ips < <(
    grep -oE '\[Client [0-9]{1,3}(\.[0-9]{1,3}){3}\]' "$input_file" \
      | sed -E 's/^\[Client (.*)\]$/\1/' \
      | sort -u
  )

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
    echo "No valid client IPs found." >&2
    exit 0
  fi

  for ip in "${extracted_ips[@]}"; do
    if ! grep -Fxq -- "$ip" "$ip_file"; then
      echo "$ip" >>"$ip_file"
    fi
  done

  printf '%s\n' "${extracted_ips[@]}"
}

main "$@"
