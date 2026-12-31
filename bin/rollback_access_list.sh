#!/usr/bin/env bash
set -Eeuo pipefail
trap 'echo "ERROR: $(basename "$0") failed at line $LINENO" >&2' ERR

# ---------------------------------------------------------------------------
# Source shared modules, load .env, validate required variables
# ---------------------------------------------------------------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
source "$REPO_ROOT/lib/env.sh"
source "$REPO_ROOT/lib/npm_client.sh"
source "$REPO_ROOT/lib/payload_builder.sh"
resolve_paths "$REPO_ROOT" || exit 1
init_env "$CONFIG_DIR" NPM_URL NPM_EMAIL NPM_PASSWORD ACCESS_LIST_ID

# ---------------------------------------------------------------------------
# Script-specific paths
# ---------------------------------------------------------------------------
STATUS_LOG="$LOG_DIR/pipeline_status.log"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
print_usage() {
  echo "Usage: $(basename "$0") [backup_file]"
  echo "If backup_file is omitted, the most recent backup for the access list is restored."
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
main() {
  if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
    print_usage
    exit 0
  fi

  local BACKUP_FILE
  # shellcheck disable=SC2154 # ACCESS_LIST_ID is exported by init_env from .env
  BACKUP_FILE=$(resolve_rollback_backup "$STATE_DIR" "$ACCESS_LIST_ID" "${1:-}") || exit 1

  if ! jq empty "$BACKUP_FILE" >/dev/null 2>&1; then
    echo "Backup file is not valid JSON: $BACKUP_FILE" >&2
    log_status "ERROR: Rollback backup file is not valid JSON: $BACKUP_FILE"
    exit 1
  fi

  require_valid_access_list "Failed to build restore payload from $BACKUP_FILE" "$BACKUP_FILE" || exit 1

  # --- Authenticate, fetch, and validate live access list (for safety backup) ---
  local tmp_dir
  tmp_dir=$(mktemp -d) || {
    echo "ERROR: Failed to create temporary file" >&2
    log_status "ERROR: Failed to create temporary file"
    exit 1
  }
  # shellcheck disable=SC2064
  trap "rm -rf '$tmp_dir'" EXIT
  local current_file="$tmp_dir/current_access_list.json"
  fetch_live_access_list "$ACCESS_LIST_ID" "$current_file" || exit 1
  local current
  current=$(cat "$current_file")

  # --- Build restore payload ---
  # ORDERING DECISION: Rollback preserves the backup's client order (no deny-first
  # sort), but still dedupes by directive|address via the shared payload builder.
  # This is documented behavior — an operator choice: rollback means "put back
  # what was there" (with duplicates cleaned up), not "re-apply the Apply
  # pipeline's deny-first sort".
  local BACKUP_CONTENT
  BACKUP_CONTENT=$(cat "$BACKUP_FILE")

  local PAYLOAD
  PAYLOAD=$(build_restore_payload "$BACKUP_CONTENT" true) || {
    echo "ERROR: Failed to build restore payload from $BACKUP_FILE" >&2
    log_status "ERROR: Failed to build restore payload from $BACKUP_FILE"
    exit 1
  }

  # --- Save safety backup, then apply rollback ---
  local response_file="$tmp_dir/rollback_response.json"
  local safety_backup_file
  safety_backup_file=$(commit_access_list_rollback \
    "$STATE_DIR" "$ACCESS_LIST_ID" "$current" "$PAYLOAD" "$response_file") || exit 1

  # The restore is already applied: a display failure must not fail the run.
  jq . "$response_file" || {
    echo "WARNING: Restore was applied but its response could not be displayed" >&2
    log_status "WARNING: Restore was applied but its response could not be displayed"
  }

  log_status "INFO: Restored access list $ACCESS_LIST_ID from $BACKUP_FILE"
  echo "Restored access list from $BACKUP_FILE"
  echo "Current state backup saved to $safety_backup_file"
}

main "$@"
