#!/usr/bin/env bash
set -Eeuo pipefail
trap 'echo "ERROR: $(basename "$0") failed at line $LINENO" >&2' ERR

# ---------------------------------------------------------------------------
# Source shared modules, load .env, validate required variables
# ---------------------------------------------------------------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
source "$REPO_ROOT/lib/npm_client.sh"
source "$REPO_ROOT/lib/env.sh"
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
# Resolve backup file path
# ---------------------------------------------------------------------------
resolve_backup_file() {
  local requested_file="${1:-}"
  local latest_file

  if [[ ! -d "$BACKUP_DIR" ]]; then
    echo "Backup directory not found: $BACKUP_DIR" >&2
    return 1
  fi

  if [[ -n "$requested_file" ]]; then
    if [[ -f "$requested_file" ]]; then
      printf '%s\n' "$requested_file"
      return 0
    fi

    if [[ -f "$BACKUP_DIR/$requested_file" ]]; then
      printf '%s\n' "$BACKUP_DIR/$requested_file"
      return 0
    fi

    echo "Backup file not found: $requested_file" >&2
    return 1
  fi

  # Exclude safety backups (*_before_rollback_*) from default selection.
  # Without this, a no-arg rollback picks an old safety snapshot (b > digits
  # in sort order) instead of the newest apply backup.
  latest_file=$(find "$BACKUP_DIR" -maxdepth 1 -type f \
    -name "access_list_${ACCESS_LIST_ID}_*.json" \
    ! -name "access_list_${ACCESS_LIST_ID}_before_rollback_*.json" \
    | sort | tail -n 1)

  if [[ -z "$latest_file" ]]; then
    echo "No backup files found for access list $ACCESS_LIST_ID in $BACKUP_DIR" >&2
    return 1
  fi

  printf '%s\n' "$latest_file"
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

  # --- Authenticate ---
  authenticate

  # --- Fetch current access list (for safety backup) ---
  local CURRENT
  CURRENT=$(fetch_access_list)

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
  PAYLOAD=$(build_restore_payload "$BACKUP_CONTENT")

  # --- Apply rollback ---
  put_access_list "$PAYLOAD" "restore" || exit 1

  echo "$BODY" | jq .

  log_status "INFO: Restored access list $ACCESS_LIST_ID from $BACKUP_FILE"
  echo "Restored access list from $BACKUP_FILE"
  echo "Current state backup saved to $SAFETY_BACKUP_FILE"
}

main "$@"
