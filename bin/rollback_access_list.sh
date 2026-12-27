#!/usr/bin/env bash
set -Eeuo pipefail
trap 'echo "ERROR: $(basename "$0") failed at line $LINENO" >&2' ERR

# ---------------------------------------------------------------------------
# Source shared modules, load .env, validate required variables
# ---------------------------------------------------------------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
source "$REPO_ROOT/lib/env.sh"
source "$REPO_ROOT/lib/backup_naming.sh"
source "$REPO_ROOT/lib/npm_client.sh"
source "$REPO_ROOT/lib/payload_builder.sh"
init_env "$REPO_ROOT" NPM_URL NPM_EMAIL NPM_PASSWORD ACCESS_LIST_ID

# ---------------------------------------------------------------------------
# Script-specific paths
# ---------------------------------------------------------------------------
BACKUP_DIR="$REPO_ROOT/access_list_backups"
STATUS_LOG="$REPO_ROOT/pipeline_status.log"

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
  BACKUP_FILE=$(resolve_backup_file "${1:-}") || exit 1

  if ! jq empty "$BACKUP_FILE" >/dev/null 2>&1; then
    echo "Backup file is not valid JSON: $BACKUP_FILE" >&2
    log_status "ERROR: Rollback backup file is not valid JSON: $BACKUP_FILE"
    exit 1
  fi

  local validation_error error_msg
  if ! validation_error=$(validate_access_list "$BACKUP_FILE" 2>&1); then
    error_msg="ERROR: Failed to build restore payload from $BACKUP_FILE: ${validation_error:-not a valid Access List}"
    echo "$error_msg" >&2
    log_status "$error_msg"
    exit 1
  fi

  # --- Authenticate ---
  authenticate

  # --- Fetch current access list (for safety backup) ---
  local CURRENT
  CURRENT=$(fetch_access_list)

  # --- Validate live access list shape before taking a safety backup or writing ---
  if ! validation_error=$(printf '%s\n' "$CURRENT" | validate_access_list 2>&1); then
    error_msg="ERROR: Invalid access list response from API: ${validation_error:-not a valid Access List}"
    echo "$error_msg" >&2
    log_status "$error_msg"
    exit 1
  fi

  # --- Save safety backup before restoring ---
  local SAFETY_BACKUP_FILE
  SAFETY_BACKUP_FILE=$(write_backup "$CURRENT" "_before_rollback")

  # --- Build restore payload ---
  # ORDERING DECISION: Rollback preserves the backup's client order (no deny-first
  # sort), but still dedupes by directive|address via the shared payload builder.
  # This is documented behavior — an operator choice: rollback means "put back
  # what was there" (with duplicates cleaned up), not "re-apply the Apply
  # pipeline's deny-first sort".
  local BACKUP_CONTENT
  BACKUP_CONTENT=$(cat "$BACKUP_FILE")

  local PAYLOAD
  PAYLOAD=$(build_restore_payload "$BACKUP_CONTENT") || {
    echo "ERROR: Failed to build restore payload from $BACKUP_FILE" >&2
    log_status "ERROR: Failed to build restore payload from $BACKUP_FILE"
    exit 1
  }

  # --- Apply rollback ---
  put_access_list "$PAYLOAD" "restore" || exit 1

  echo "$BODY" | jq .

  log_status "INFO: Restored access list $ACCESS_LIST_ID from $BACKUP_FILE"
  echo "Restored access list from $BACKUP_FILE"
  echo "Current state backup saved to $SAFETY_BACKUP_FILE"
}

main "$@"
