#!/usr/bin/env bash
# lib/npm_client.sh - Shared NPM client functions
# Sourced by ngnix.sh and rollback_access_list.sh

# Ensure essential commands are in PATH for crontab environments
export PATH="/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:$PATH"

# ---------------------------------------------------------------------------
# Source config loader module (provides load_env_file, validate_env, load_config)
# ---------------------------------------------------------------------------
# shellcheck source=config_loader.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/config_loader.sh"

# ---------------------------------------------------------------------------
# Status logging (optional - only logs if STATUS_LOG is set)
# ---------------------------------------------------------------------------
log_status() {
  local message="$1"
  [[ -n "${STATUS_LOG:-}" ]] || return 0
  printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$message" >> "$STATUS_LOG"
}

# ---------------------------------------------------------------------------
# HTTP wrapper with timeouts
# ---------------------------------------------------------------------------
# Perform an authenticated API request. Sets HTTP_CODE and BODY globals.
# Usage: api_request GET|POST|PUT <url> [data_json]
api_request() {
  local method="$1" url="$2" data="${3:-}"
  local response_file
  response_file=$(mktemp)

  local http_code
  local curl_args=(
    -sS -w "%{http_code}"
    --connect-timeout 10
    --max-time 30
    -X "$method"
    -H "Content-Type: application/json"
    "$url"
  )
  if [[ -n "${TOKEN:-}" ]]; then
    curl_args+=(-H "Authorization: Bearer $TOKEN")
  fi

  if [[ -n "$data" ]]; then
    curl_args+=(-d "$data")
  fi

  http_code=$(curl "${curl_args[@]}" -o "$response_file") || {
    rm -f "$response_file"
    echo "ERROR: curl request failed to $url" >&2
    return 1
  }

  BODY=$(cat "$response_file")
  rm -f "$response_file"
  HTTP_CODE="$http_code"
}

# ---------------------------------------------------------------------------
# Authentication
# ---------------------------------------------------------------------------
authenticate() {
  local login_data
  login_data=$(jq -n --arg id "$NPM_EMAIL" --arg secret "$NPM_PASSWORD" \
    '{"identity": $id, "secret": $secret}')

  api_request POST "$NPM_URL/tokens" "$login_data" || {
    echo "ERROR: Failed to obtain authentication token from $NPM_URL" >&2
    log_status "ERROR: Failed to obtain authentication token from $NPM_URL"
    exit 1
  }
  if [[ "$HTTP_CODE" -ne 200 ]]; then
    echo "ERROR: Authentication failed (HTTP $HTTP_CODE)" >&2
    log_status "ERROR: Authentication failed (HTTP $HTTP_CODE)"
    exit 1
  fi

  TOKEN=$(echo "$BODY" | jq -r '.token')
  if [[ -z "$TOKEN" || "$TOKEN" == "null" ]]; then
    echo "ERROR: Invalid token received from API" >&2
    log_status "ERROR: Invalid token received from API"
    exit 1
  fi
}

# ---------------------------------------------------------------------------
# Fetch access list with expand
# ---------------------------------------------------------------------------
fetch_access_list() {
  api_request GET "$NPM_URL/nginx/access-lists/$ACCESS_LIST_ID?expand=clients,items"
  if [[ "$HTTP_CODE" -ne 200 ]]; then
    echo "ERROR: Failed to fetch access list (HTTP $HTTP_CODE)" >&2
    log_status "ERROR: Failed to fetch access list (HTTP $HTTP_CODE)"
    exit 1
  fi
  
  if [[ -z "$BODY" || "$BODY" == "null" ]]; then
    echo "ERROR: Invalid response from access list API" >&2
    log_status "ERROR: Invalid response from access list API"
    exit 1
  fi
  
  echo "$BODY"
}

# ---------------------------------------------------------------------------
# Write backup
# ---------------------------------------------------------------------------
# Usage: write_backup <json_content> <backup_dir> <access_list_id> [suffix]
# Returns: backup file path via stdout
write_backup() {
  local json_content="$1"
  local backup_dir="$2"
  local access_list_id="$3"
  local suffix="${4:-}"
  
  mkdir -p "$backup_dir"
  local backup_file="$backup_dir/access_list_${access_list_id}${suffix}_$(date '+%Y%m%d_%H%M%S').json"
  printf '%s\n' "$json_content" | jq . > "$backup_file"
  echo "$backup_file"
}
