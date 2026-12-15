#!/usr/bin/env bash
set -Eeuo pipefail
trap 'echo "ERROR: $(basename "$0") failed at line $LINENO" >&2' ERR

# ---------------------------------------------------------------------------
# Source shared NPM client module (provides PATH, load_env_file, api_request, etc.)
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
IP_FILE="$SCRIPT_DIR/client_ips.txt"
BACKUP_DIR="$SCRIPT_DIR/access_list_backups"
STATUS_LOG="$SCRIPT_DIR/pipeline_status.log"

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
  BACKUP_FILE=$(write_backup "$CURRENT" "$BACKUP_DIR" "$ACCESS_LIST_ID")

  # --- Extract currently denied IPs ---
  local CURRENT_DENY_IPS_JSON
  CURRENT_DENY_IPS_JSON=$(jq -c '
    (.clients // [])
    | map(select(.directive == "deny") | .address)
  ' <<< "$CURRENT") || {
    echo "ERROR: Failed to extract current deny IPs from API response" >&2
    echo "DEBUG: API Response: $(echo "$CURRENT" | head -c 500)" >&2
    log_status "ERROR: Failed to extract current deny IPs from API response"
    exit 1
  }

  # Validate that CURRENT_DENY_IPS_JSON is valid JSON
  if ! jq . <<< "$CURRENT_DENY_IPS_JSON" > /dev/null 2>&1; then
    echo "ERROR: Extracted deny IPs are not valid JSON" >&2
    echo "DEBUG: CURRENT_DENY_IPS_JSON=$CURRENT_DENY_IPS_JSON" >&2
    log_status "ERROR: Extracted deny IPs are not valid JSON"
    exit 1
  fi

  # --- Read client_ips.txt ---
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
  trap "rm -f '$DENY_RULES_FILE'" EXIT

  jq -Rsc --argjson existing "$CURRENT_DENY_IPS_JSON" '
    split("\n")
    | map(select(length > 0))
    | map(select(. as $ip | ($existing | index($ip) | not)))
    | map({directive:"deny", address:.})
  ' "$IP_FILE" > "$DENY_RULES_FILE" 2>&1 || {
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
  NEW_DENY_COUNT=$(jq 'length' <<< "$DENY_RULES") || {
    echo "ERROR: Failed to count new deny rules" >&2
    log_status "ERROR: Failed to count new deny rules"
    exit 1
  }

  # --- Dry-run: show what would change and stop ---
  if $dry_run; then
    echo "=== DRY RUN — no changes will be applied ===" >&2
    echo "New deny rules to add: $NEW_DENY_COUNT" >&2
    if [[ "$NEW_DENY_COUNT" -gt 0 ]]; then
      echo "" >&2
      echo "IPs:" >&2
      jq -r '.[].address' <<< "$DENY_RULES" | sed 's/^/  /' >&2
    fi
    echo "=== END DRY RUN ===" >&2
    log_status "DRY-RUN: $NEW_DENY_COUNT new deny rule(s) would be added"
    exit 0
  fi

  # --- Build payload ---
  local PAYLOAD
  PAYLOAD=$(jq -n \
    --argjson c "$CURRENT" \
    --argjson d "$DENY_RULES" '
  {
    name: $c.name,
    satisfy_any: $c.satisfy_any,
    pass_auth: $c.pass_auth,
    items: (($c.items // []) | map({
      username: .username,
      password: ""
    })),
    clients: (
      (($c.clients // []) | map({directive: .directive, address: .address}))
      + $d
      | unique_by(.directive + "|" + .address)
      | sort_by(if .directive == "deny" then 0 else 1 end)
    )
  }
  | if any(.clients[]; .directive == "allow" and .address == "all")
    then .
    else .clients += [{directive:"allow", address:"all"}]
    end
  ')

  # --- Apply update ---
  api_request PUT "$NPM_URL/nginx/access-lists/$ACCESS_LIST_ID" "$PAYLOAD"
  if [[ "$HTTP_CODE" -ne 200 ]]; then
    echo "ERROR: Failed to update access list (HTTP $HTTP_CODE)" >&2
    echo "Response: $BODY" >&2
    log_status "ERROR: Failed to update access list (HTTP $HTTP_CODE)"
    exit 1
  fi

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
