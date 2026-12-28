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
source "$REPO_ROOT/lib/ipv4_validator.sh"
source "$REPO_ROOT/lib/blocklist.sh"
init_env "$REPO_ROOT" NPM_URL NPM_EMAIL NPM_PASSWORD ACCESS_LIST_ID

# ---------------------------------------------------------------------------
# Script-specific paths
# ---------------------------------------------------------------------------
IP_FILE="$REPO_ROOT/client_ips.txt"
BACKUP_DIR="$REPO_ROOT/access_list_backups"
STATUS_LOG="$REPO_ROOT/pipeline_status.log"

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
main() {
  local dry_run=false
  local backup_file
  local pending_marker="$REPO_ROOT/.apply_pending_${ACCESS_LIST_ID}"
  if [[ "${1:-}" == "--dry-run" ]]; then
    dry_run=true
  elif [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
    echo "Usage: $(basename "$0") [--dry-run]"
    echo "  --dry-run   Show planned deny rules without applying them."
    exit 0
  fi

  # --- Authenticate ---
  authenticate

  # --- Fetch current access list ---
  CURRENT=$(fetch_access_list)

  # --- Validate live access list shape before planning or writing ---
  require_valid_access_list "Invalid access list response from API" <<<"$CURRENT" || exit 1

  # --- Extract currently denied IPs ---
  local CURRENT_DENY_IPS_JSON
  CURRENT_DENY_IPS_JSON=$(jq -c '
    (.clients // [])
    | map(select(.directive == "deny") | .address)
  ' <<<"$CURRENT") || {
    echo "ERROR: Failed to extract current deny IPs from API response" >&2
    echo "DEBUG: API Response: $(echo "$CURRENT" | head -c 500)" >&2
    log_status "ERROR: Failed to extract current deny IPs from API response"
    exit 1
  }

  # Validate that CURRENT_DENY_IPS_JSON is valid JSON
  if ! jq empty <<<"$CURRENT_DENY_IPS_JSON" >/dev/null 2>&1; then
    echo "ERROR: Extracted deny IPs are not valid JSON" >&2
    echo "DEBUG: CURRENT_DENY_IPS_JSON=$CURRENT_DENY_IPS_JSON" >&2
    log_status "ERROR: Extracted deny IPs are not valid JSON"
    exit 1
  fi

  # --- Read client_ips.txt and validate each line at the trust boundary ---
  if [[ ! -f "$IP_FILE" ]]; then
    echo "ERROR: IP file not found at $IP_FILE" >&2
    log_status "ERROR: IP file not found at $IP_FILE"
    exit 1
  fi

  local deny_rules_file valid_ips_file malformed_file current_deny_file
  deny_rules_file=$(mktemp) || {
    echo "ERROR: Failed to create temporary file" >&2
    log_status "ERROR: Failed to create temporary file"
    exit 1
  }
  valid_ips_file=$(mktemp) || {
    rm -f "$deny_rules_file"
    echo "ERROR: Failed to create temporary file" >&2
    log_status "ERROR: Failed to create temporary file"
    exit 1
  }
  malformed_file=$(mktemp) || {
    rm -f "$deny_rules_file" "$valid_ips_file"
    echo "ERROR: Failed to create temporary file" >&2
    log_status "ERROR: Failed to create temporary file"
    exit 1
  }
  current_deny_file=$(mktemp) || {
    rm -f "$deny_rules_file" "$valid_ips_file" "$malformed_file"
    echo "ERROR: Failed to create temporary file" >&2
    log_status "ERROR: Failed to create temporary file"
    exit 1
  }
  # shellcheck disable=SC2064
  trap "rm -f '$deny_rules_file' '$valid_ips_file' '$malformed_file' '$current_deny_file'" EXIT
  printf '%s\n' "$CURRENT_DENY_IPS_JSON" >"$current_deny_file" || {
    echo "ERROR: Failed to write temporary deny IP file" >&2
    log_status "ERROR: Failed to write temporary deny IP file"
    exit 1
  }

  # Read and validate each Blocklist line through the Blocklist module;
  # malformed lines are rejected loudly and never deleted (ADR-0001).
  read_blocklist "$IP_FILE" "$valid_ips_file" "$malformed_file" || {
    echo "ERROR: Failed to read or process IP file at $IP_FILE" >&2
    log_status "ERROR: Failed to read or process IP file at $IP_FILE"
    exit 1
  }
  if [[ -s "$malformed_file" ]]; then
    local malformed_count malformed
    malformed_count=$(wc -l <"$malformed_file") || {
      echo "ERROR: Failed to count malformed lines in $IP_FILE" >&2
      log_status "ERROR: Failed to count malformed lines in $IP_FILE"
      exit 1
    }
    malformed_count="${malformed_count//[[:space:]]/}"
    log_status "WARNING: ${malformed_count} malformed line(s) rejected in $IP_FILE"
    while IFS= read -r malformed || [[ -n "$malformed" ]]; do
      echo "WARNING: Rejecting malformed line in $IP_FILE: '${malformed//$'\r'/\\r}'" >&2
      log_status "WARNING: Rejected malformed line: '${malformed//$'\r'/\\r}'"
    done <"$malformed_file"
  fi

  # Build deny rules from validated IPs, excluding already-existing denies.
  # Pass existing denies via --slurpfile, not --argjson, to avoid the 128 KiB arg limit.
  jq -Rsc --slurpfile existing "$current_deny_file" '
    split("\n")
    | map(select(length > 0))
    | . - $existing[0]
    | map({directive:"deny", address:.})
  ' "$valid_ips_file" >"$deny_rules_file" 2>&1 || {
    local jq_error
    jq_error=$(cat "$deny_rules_file")
    echo "ERROR: Failed to process deny rules from $IP_FILE" >&2
    echo "DEBUG: CURRENT_DENY_IPS_JSON=$CURRENT_DENY_IPS_JSON" >&2
    echo "DEBUG: jq error: $jq_error" >&2
    log_status "ERROR: Failed to process deny rules from $IP_FILE: $jq_error"
    exit 1
  }

  local DENY_RULES
  DENY_RULES=$(cat "$deny_rules_file")

  local NEW_DENY_COUNT
  NEW_DENY_COUNT=$(jq 'length' <<<"$DENY_RULES") || {
    echo "ERROR: Failed to count new deny rules" >&2
    log_status "ERROR: Failed to count new deny rules"
    exit 1
  }

  # --- Build payload through the single payload module ---
  local PAYLOAD
  PAYLOAD=$(build_access_list_payload "$CURRENT" "$DENY_RULES" false true) || {
    echo "ERROR: Failed to build access list payload" >&2
    log_status "ERROR: Failed to build access list payload"
    exit 1
  }

  # --- The payload module answers whether the plan differs from live ---
  local plan_differs
  plan_differs=$(payload_differs_from_live "$CURRENT" "$PAYLOAD") || {
    echo "ERROR: Failed to compare planned payload with live access list" >&2
    log_status "ERROR: Failed to compare planned payload with live access list"
    exit 1
  }

  # --- No-op: plan equals live state, nothing unfinished; no Backup, no PUT ---
  if ! $dry_run && [[ "$plan_differs" != "true" && ! -e "$pending_marker" ]]; then
    log_status "INFO: No changes; access list $ACCESS_LIST_ID already matches the plan"
    echo "No changes: access list $ACCESS_LIST_ID already matches the plan"
    exit 0
  fi

  # --- Dry-run: back up current state, show what would change, and stop ---
  if $dry_run; then
    local dry_run_suffix
    dry_run_suffix=$(dry_run_backup_suffix) || exit 1
    backup_file=$(write_backup "$BACKUP_DIR" "$ACCESS_LIST_ID" "$CURRENT" "$dry_run_suffix") || exit 1
    echo "=== DRY RUN — no changes will be applied ===" >&2
    echo "Access list would change: $plan_differs" >&2
    if [[ -e "$pending_marker" ]]; then
      echo "Unfinished update pending: the next Apply will re-send it" >&2
    fi
    echo "New deny rules to add: $NEW_DENY_COUNT" >&2
    if [[ "$NEW_DENY_COUNT" -gt 0 ]]; then
      echo "" >&2
      echo "IPs:" >&2
      jq -r '.[].address' <<<"$DENY_RULES" | sed 's/^/  /' >&2
    fi
    echo "=== END DRY RUN ===" >&2
    jq . <<<"$PAYLOAD"
    log_status "DRY-RUN: access list would change ($plan_differs); $NEW_DENY_COUNT new deny rule(s) would be added"
    exit 0
  fi

  # --- Snapshot current state, then apply update ---
  snapshot_and_write_access_list \
    "$BACKUP_DIR" "$ACCESS_LIST_ID" "$CURRENT" "" "$PAYLOAD" "update" \
    backup_file "$pending_marker" || exit 1

  if [[ "$NEW_DENY_COUNT" -eq 0 ]]; then
    log_status "INFO: No IPs were updated in access list $ACCESS_LIST_ID"
    echo "No IPs were updated in access list $ACCESS_LIST_ID"
  else
    log_status "INFO: Updated $NEW_DENY_COUNT IP(s) in access list $ACCESS_LIST_ID"
    echo "Updated $NEW_DENY_COUNT IP(s) in access list $ACCESS_LIST_ID"
  fi

  echo "Backup saved to $backup_file"
}

main "$@"
