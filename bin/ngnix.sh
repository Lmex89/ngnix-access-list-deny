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

  # --- Backup current state ---
  BACKUP_FILE=$(write_backup "$CURRENT")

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
  if ! jq . <<<"$CURRENT_DENY_IPS_JSON" >/dev/null 2>&1; then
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

  local DENY_RULES_FILE
  DENY_RULES_FILE=$(mktemp) || {
    echo "ERROR: Failed to create temporary file" >&2
    log_status "ERROR: Failed to create temporary file"
    exit 1
  }
  # shellcheck disable=SC2064
  trap "rm -f '$DENY_RULES_FILE'" EXIT

  # Read client_ips.txt line-by-line, validate each, skip malformed with loud warnings.
  local valid_ips=()
  local malformed_lines=()
  while IFS= read -r line || [[ -n "$line" ]]; do
    local original_line="$line"
    # Strip trailing CR (handle CRLF line endings)
    line="${line%$'\r'}"
    # Skip empty lines
    [[ -z "$line" ]] && continue
    # Validate IPv4
    if validate_ipv4 "$line"; then
      valid_ips+=("$line")
      # Warn if the original line had CRLF (we fixed it, but user should know)
      if [[ "$original_line" != "$line" ]]; then
        echo "WARNING: Malformed line (CRLF) in $IP_FILE: '$original_line'" >&2
        malformed_lines+=("$original_line")
      fi
    else
      malformed_lines+=("$original_line")
      echo "WARNING: Skipping malformed IP in $IP_FILE: '$original_line'" >&2
    fi
  done < "$IP_FILE"

  # Report malformed lines to status log
  if [[ ${#malformed_lines[@]} -gt 0 ]]; then
    log_status "WARNING: ${#malformed_lines[@]} malformed line(s) skipped in $IP_FILE"
  fi

  # Build filtered IP list for jq (one IP per line)
  local filtered_ips_text=""
  for ip in "${valid_ips[@]}"; do
    filtered_ips_text+="$ip"$'\n'
  done

  # Build deny rules from validated IPs, excluding already-existing denies
  jq -Rsc --argjson existing "$CURRENT_DENY_IPS_JSON" '
    split("\n")
    | map(select(length > 0))
    | map(select(. as $ip | ($existing | index($ip) | not)))
    | map({directive:"deny", address:.})
  ' <<<"$filtered_ips_text" >"$DENY_RULES_FILE" 2>&1 || {
    local jq_error
    jq_error=$(cat "$DENY_RULES_FILE")
    echo "ERROR: Failed to process deny rules from $IP_FILE" >&2
    echo "DEBUG: CURRENT_DENY_IPS_JSON=$CURRENT_DENY_IPS_JSON" >&2
    echo "DEBUG: jq error: $jq_error" >&2
    log_status "ERROR: Failed to process deny rules from $IP_FILE: $jq_error"
    exit 1
  }

  local DENY_RULES
  DENY_RULES=$(cat "$DENY_RULES_FILE")

  local NEW_DENY_COUNT
  NEW_DENY_COUNT=$(jq 'length' <<<"$DENY_RULES") || {
    echo "ERROR: Failed to count new deny rules" >&2
    log_status "ERROR: Failed to count new deny rules"
    exit 1
  }

  # --- Build payload through the single payload module ---
  local PAYLOAD
  PAYLOAD=$(build_access_list_payload "$CURRENT" "$DENY_RULES")

  # --- Dry-run: show what would change and stop ---
  if $dry_run; then
    echo "=== DRY RUN — no changes will be applied ===" >&2
    echo "New deny rules to add: $NEW_DENY_COUNT" >&2
    if [[ "$NEW_DENY_COUNT" -gt 0 ]]; then
      echo "" >&2
      echo "IPs:" >&2
      jq -r '.[].address' <<<"$DENY_RULES" | sed 's/^/  /' >&2
    fi
    echo "=== END DRY RUN ===" >&2
    jq . <<<"$PAYLOAD"
    log_status "DRY-RUN: $NEW_DENY_COUNT new deny rule(s) would be added"
    exit 0
  fi

  # --- Apply update ---
  put_access_list "$PAYLOAD" "update" || exit 1

  echo "$BODY" | jq .

  if [[ "$NEW_DENY_COUNT" -eq 0 ]]; then
    log_status "INFO: No IPs were updated in access list $ACCESS_LIST_ID"
    echo "No IPs were updated in access list $ACCESS_LIST_ID"
  else
    log_status "INFO: Updated $NEW_DENY_COUNT IP(s) in access list $ACCESS_LIST_ID"
    echo "Updated $NEW_DENY_COUNT IP(s) in access list $ACCESS_LIST_ID"
  fi

  echo "Backup saved to $BACKUP_FILE"
}

main "$@"
