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
source "$REPO_ROOT/lib/blocklist_db.sh"
resolve_paths "$REPO_ROOT" || exit 1
init_env "$CONFIG_DIR" NPM_URL NPM_EMAIL NPM_PASSWORD ACCESS_LIST_ID

# ---------------------------------------------------------------------------
# Script-specific paths
# ---------------------------------------------------------------------------
DB_FILE=$(blocklist_db_path "$STATE_DIR")
STATUS_LOG="$LOG_DIR/pipeline_status.log"

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
main() {
  local dry_run=false
  local backup_file
  local usage
  usage="Usage: $(basename "$0") [--dry-run]
  --dry-run   Show planned deny rules without applying them."
  # Anything unrecognised must abort: falling through would be a live Apply.
  case "$#:${1:-}" in
    0:) ;;
    1:--dry-run) dry_run=true ;;
    1:--help | 1:-h)
      echo "$usage"
      exit 0
      ;;
    *)
      echo "$usage" >&2
      exit 1
      ;;
  esac

  # --- Create temp dir cleaned up on exit ---
  local tmp_dir
  tmp_dir=$(mktemp -d) || {
    echo "ERROR: Failed to create temporary file" >&2
    log_status "ERROR: Failed to create temporary file"
    exit 1
  }
  # shellcheck disable=SC2064
  trap "rm -rf '$tmp_dir'" EXIT

  # --- Authenticate, fetch, and validate live access list ---
  local current_file="$tmp_dir/current_access_list.json"
  # shellcheck disable=SC2154 # ACCESS_LIST_ID is exported by init_env from .env
  fetch_live_access_list "$ACCESS_LIST_ID" "$current_file" || exit 1

  # --- Read active entries from blocklist.db and validate at the trust boundary ---
  # Malformed lines are rejected loudly and never deleted (ADR-0001).
  local valid_ips_file="$tmp_dir/valid_ips_file"
  blocklist_db_read_active "$DB_FILE" "$valid_ips_file" log_status >/dev/null || exit 1

  # --- Plan the Apply through the single payload module ---
  local payload_file="$tmp_dir/payload.json" new_ips_file="$tmp_dir/new_ips"
  local plan_differs
  plan_differs=$(plan_access_list_apply "$current_file" "$valid_ips_file" "$payload_file" "$new_ips_file") || {
    echo "ERROR: Failed to build access list payload" >&2
    log_status "ERROR: Failed to build access list payload"
    exit 1
  }
  local current payload
  current=$(cat "$current_file")
  payload=$(cat "$payload_file")
  local -a new_ips
  mapfile -t new_ips <"$new_ips_file"
  local new_deny_count=${#new_ips[@]}

  # --- No-op: plan equals live state, nothing unfinished; no Backup, no PUT ---
  if ! $dry_run && [[ "$plan_differs" != "true" ]] && ! access_list_apply_pending "$STATE_DIR" "$ACCESS_LIST_ID"; then
    log_status "INFO: No changes; access list $ACCESS_LIST_ID already matches the plan"
    echo "No changes: access list $ACCESS_LIST_ID already matches the plan"
    exit 0
  fi

  # --- Dry-run: back up current state, show what would change, and stop ---
  if $dry_run; then
    backup_file=$(save_dry_run_backup "$STATE_DIR" "$ACCESS_LIST_ID" "$current") || exit 1
    echo "=== DRY RUN — no changes will be applied ===" >&2
    echo "Access list would change: $plan_differs" >&2
    if access_list_apply_pending "$STATE_DIR" "$ACCESS_LIST_ID"; then
      echo "Unfinished update pending: the next Apply will re-send it" >&2
    fi
    echo "New deny rules to add: $new_deny_count" >&2
    if [[ "$new_deny_count" -gt 0 ]]; then
      echo "" >&2
      echo "IPs:" >&2
      sed 's/^/  /' "$new_ips_file" >&2
    fi
    echo "=== END DRY RUN ===" >&2
    jq . "$payload_file"
    log_status "DRY-RUN: access list would change ($plan_differs); $new_deny_count new deny rule(s) would be added"
    exit 0
  fi

  # --- Snapshot current state, then apply update ---
  backup_file=$(commit_access_list_apply "$STATE_DIR" "$ACCESS_LIST_ID" "$current" "$payload") || exit 1

  if [[ "$new_deny_count" -eq 0 ]]; then
    log_status "INFO: No IPs were updated in access list $ACCESS_LIST_ID"
    echo "No IPs were updated in access list $ACCESS_LIST_ID"
  else
    log_status "INFO: Updated $new_deny_count IP(s) in access list $ACCESS_LIST_ID"
    echo "Updated $new_deny_count IP(s) in access list $ACCESS_LIST_ID"
  fi

  echo "Backup saved to $backup_file"
}

main "$@"
