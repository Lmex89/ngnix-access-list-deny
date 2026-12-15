#!/usr/bin/env bash
set -Eeuo pipefail
trap 'echo "ERROR: $(basename "$0") failed at line $LINENO" >&2' ERR

# ---------------------------------------------------------------------------
# Source shared NPM client module (provides PATH, load_env_file, api_request,
# authenticate, fetch_access_list, write_backup, log_status, etc.)
# ---------------------------------------------------------------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/npm_client.sh"

# ---------------------------------------------------------------------------
# Load environment variables from .env file
# ---------------------------------------------------------------------------
ENV_FILE="$SCRIPT_DIR/.env"
if [[ ! -f "$ENV_FILE" ]]; then
  echo "Error: .env file not found at $ENV_FILE" >&2
  echo "Please copy .env.example to .env and fill in the values" >&2
  exit 1
fi

load_env_file "$ENV_FILE"

# ---------------------------------------------------------------------------
# Validate required variables
# ---------------------------------------------------------------------------
validate_env NPM_URL NPM_EMAIL NPM_PASSWORD ACCESS_LIST_ID

# ---------------------------------------------------------------------------
# Script-specific paths
# ---------------------------------------------------------------------------
BACKUP_DIR="$SCRIPT_DIR/access_list_backups"
STATUS_LOG="$SCRIPT_DIR/pipeline_status.log"

# ---------------------------------------------------------------------------
# Source payload builder module (provides build_access_list_payload)
# ---------------------------------------------------------------------------
source "$SCRIPT_DIR/lib/payload_builder.sh"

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
    exit 1
  fi

  # --- Authenticate ---
  authenticate

  # --- Fetch current access list (for safety backup) ---
  local CURRENT
  CURRENT=$(fetch_access_list)

  # --- Save safety backup before restoring ---
  local SAFETY_BACKUP_FILE
  SAFETY_BACKUP_FILE=$(write_backup "$CURRENT" "$BACKUP_DIR" "$ACCESS_LIST_ID" "_before_rollback")

  # --- Build restore payload ---
  # ORDERING DECISION: Rollback preserves the backup's client order verbatim.
  # Unlike Apply (which dedupes and sorts deny-first), Rollback restores the
  # exact ordering from the backup file. This is documented behavior — an
  # operator choice: rollback means "put back exactly what was there", not
  # "re-apply the Apply pipeline's invariants". We still use the shared
  # payload builder for password blanking and allow-all preservation, but
  # pass preserve_order=true to skip the dedupe+sort step.
  local BACKUP_CONTENT
  BACKUP_CONTENT=$(cat "$BACKUP_FILE")

  local PAYLOAD
  PAYLOAD=$(build_access_list_payload "$BACKUP_CONTENT" "[]" true)

  # --- Apply rollback ---
  api_request PUT "$NPM_URL/nginx/access-lists/$ACCESS_LIST_ID" "$PAYLOAD"
  if [[ "$HTTP_CODE" -ne 200 ]]; then
    echo "ERROR: Failed to restore access list (HTTP $HTTP_CODE)" >&2
    echo "Response: $BODY" >&2
    log_status "ERROR: Failed to restore access list (HTTP $HTTP_CODE)"
    exit 1
  fi

  echo "$BODY" | jq .

  log_status "INFO: Restored access list $ACCESS_LIST_ID from $BACKUP_FILE"
  echo "Restored access list from $BACKUP_FILE"
  echo "Current state backup saved to $SAFETY_BACKUP_FILE"
}

main "$@"
