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
source "$REPO_ROOT/lib/backup_naming.sh"
source "$REPO_ROOT/lib/ipv4_validator.sh"
source "$REPO_ROOT/lib/ip_extractor.sh"
source "$REPO_ROOT/lib/blocklist_db.sh"

# ---------------------------------------------------------------------------
# Dependency checks
# ---------------------------------------------------------------------------
check_dependencies() {
  local deps=("cat" "date" "find" "grep" "mktemp" "sed" "sort" "sqlite3" "tail")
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
CONFIG_DIR="${CONFIG_DIR:-$REPO_ROOT}"
OUTPUT_FILE=""
DB_FILE=""
DB_BACKUP_DIR=""
STATUS_LOG=""

print_usage() {
  echo "Usage: $(basename "$0") [log_file]"
  echo "Without a file, the script refreshes logs.txt from Docker, prints unique client IPs, and inserts new ones into blocklist.db."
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

  # "||", not "if !": bash does not negate a failed redirection on a { } group.
  { [[ -z "$grep_output" ]] || printf '%s\n' "$grep_output" | tail -n "${LINES_TO_READ}"; } >"$OUTPUT_FILE" || {
    echo "Error: Failed to write logs to $OUTPUT_FILE" >&2
    return 1
  }
  cat "$OUTPUT_FILE" || {
    echo "Error: Failed to read logs from $OUTPUT_FILE" >&2
    return 1
  }
}

fetch_from_file() {
  local fixture_file="$1"
  if [[ ! -f "$fixture_file" ]]; then
    echo "Log file not found: $fixture_file" >&2
    return 1
  fi
  cat "$fixture_file" || {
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
    init_env "$CONFIG_DIR"
    fetch_adapter=fetch_from_file
  else
    init_env "$CONFIG_DIR" DOCKER_CONTAINER_NAME DOCKER_CONTAINER_LOG FILTER_PATTERN LINES_TO_READ
    if ! [[ "$LINES_TO_READ" =~ ^0*[1-9][0-9]*$ ]]; then
      echo "Error: LINES_TO_READ must be a positive integer, got '$LINES_TO_READ'" >&2
      return 1
    fi
    fetch_adapter=fetch_from_docker
  fi

  STATE_DIR="${STATE_DIR:-$REPO_ROOT}"
  LOG_DIR="${LOG_DIR:-$REPO_ROOT}"
  OUTPUT_FILE="$LOG_DIR/logs.txt"
  DB_FILE=$(blocklist_db_path "$STATE_DIR")
  DB_BACKUP_DIR=$(blocklist_db_backup_dir "$STATE_DIR")
  STATUS_LOG="$LOG_DIR/pipeline_status.log"

  blocklist_db_require_exists "$DB_FILE" || return 1

  local tmp_dir candidates_file entries_file
  tmp_dir=$(mktemp -d) || {
    echo "Error: Failed to create temporary directory" >&2
    return 1
  }
  candidates_file="$tmp_dir/candidates.log"
  entries_file="$tmp_dir/entries.tsv"
  # shellcheck disable=SC2064
  trap "rm -rf '$tmp_dir'" EXIT

  "$fetch_adapter" "$@" >"$candidates_file" || return 1

  extract_client_ip_lines <"$candidates_file" >"$entries_file" || return 1

  if [[ ! -s "$entries_file" ]]; then
    echo "No valid client IPs found." >&2
    blocklist_db_backup_if_stale "$DB_FILE" "$DB_BACKUP_DIR" >/dev/null || return 1
    exit 0
  fi

  local created_at
  created_at=$(date -u +%Y-%m-%dT%H:%M:%SZ) || {
    echo "Error: Failed to compute UTC timestamp" >&2
    return 1
  }

  blocklist_db_insert_entries "$DB_FILE" "$entries_file" "$created_at" >/dev/null || return 1
  blocklist_db_backup_if_stale "$DB_FILE" "$DB_BACKUP_DIR" >/dev/null || return 1

  local entry
  while IFS= read -r entry || [[ -n "$entry" ]]; do
    [[ -z "$entry" ]] && continue
    printf '%s\n' "${entry%%$'\t'*}"
  done <"$entries_file"
}

main "$@"
