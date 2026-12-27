#!/usr/bin/env bash
# lib/npm_client.sh - Shared NPM client functions
# Sourced by main.sh, ngnix.sh and rollback_access_list.sh.
# Depends on lib/env.sh (log_status) and lib/backup_naming.sh (apply_backup_name,
# safety_backup_name, used by write_backup): the caller must source both too.
#
# Caller contract (globals read by this module):
#   NPM_URL, NPM_EMAIL, NPM_PASSWORD, ACCESS_LIST_ID  - from .env
#   BACKUP_DIR   - where write_backup writes
#   STATUS_LOG   - optional; log_status (lib/env.sh) is a no-op when unset
#   NPM_CONNECT_TIMEOUT / NPM_MAX_TIME - optional curl timeouts (default 10 / 30)
# Globals set by this module: TOKEN, HTTP_CODE, BODY.
#
# Failure convention: functions print to stderr, write a status record and
# `return 1`; callers run under `set -e` (or add `|| exit 1`).

# Globals above are provided by the caller, not assigned here.
# shellcheck disable=SC2154

# Ensure essential commands are in PATH for crontab environments
export PATH="/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:$PATH"

# ---------------------------------------------------------------------------
# HTTP wrapper with timeouts
# ---------------------------------------------------------------------------
# Perform an API request. Sets HTTP_CODE and BODY globals; both are reset on
# every call so a failed request can never expose the previous response.
# Returns 1 (and logs) when curl itself fails.
# Usage: api_request GET|POST|PUT <url> [data_json]
api_request() {
  local method="$1" url="$2" data="${3:-}"
  HTTP_CODE=""
  BODY=""

  local response_file
  response_file=$(mktemp)

  local http_code
  local curl_args=(
    -sS -w "%{http_code}"
    --connect-timeout "${NPM_CONNECT_TIMEOUT:-10}"
    --max-time "${NPM_MAX_TIME:-30}"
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
    echo "ERROR: curl request failed: $method $url" >&2
    log_status "ERROR: curl request failed: $method $url"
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
    return 1
  }
  if [[ "$HTTP_CODE" -ne 200 ]]; then
    echo "ERROR: Authentication failed (HTTP $HTTP_CODE)" >&2
    log_status "ERROR: Authentication failed (HTTP $HTTP_CODE)"
    return 1
  fi

  TOKEN=$(echo "$BODY" | jq -r '.token')
  if [[ -z "$TOKEN" || "$TOKEN" == "null" ]]; then
    echo "ERROR: Invalid token received from API" >&2
    log_status "ERROR: Invalid token received from API"
    return 1
  fi
}

# ---------------------------------------------------------------------------
# Fetch access list with expand
# ---------------------------------------------------------------------------
fetch_access_list() {
  api_request GET "$NPM_URL/nginx/access-lists/$ACCESS_LIST_ID?expand=clients,items" || return 1

  if [[ "$HTTP_CODE" -ne 200 ]]; then
    echo "ERROR: Failed to fetch access list (HTTP $HTTP_CODE)" >&2
    log_status "ERROR: Failed to fetch access list (HTTP $HTTP_CODE)"
    return 1
  fi

  if [[ -z "$BODY" || "$BODY" == "null" ]] || ! jq -e 'type == "object"' <<<"$BODY" >/dev/null 2>&1; then
    echo "ERROR: Invalid response from access list API" >&2
    log_status "ERROR: Invalid response from access list API"
    return 1
  fi

  echo "$BODY"
}

# ---------------------------------------------------------------------------
# PUT the access list payload; fails (and logs) on curl error or non-200.
# Sets BODY on success.
# Usage: put_access_list <payload_json> <action_description>
# ---------------------------------------------------------------------------
put_access_list() {
  local payload="$1" action="$2"

  api_request PUT "$NPM_URL/nginx/access-lists/$ACCESS_LIST_ID" "$payload" || return 1

  if [[ "$HTTP_CODE" -ne 200 ]]; then
    echo "ERROR: Failed to $action access list (HTTP $HTTP_CODE)" >&2
    echo "Response: $BODY" >&2
    log_status "ERROR: Failed to $action access list (HTTP $HTTP_CODE)"
    return 1
  fi
}

# ---------------------------------------------------------------------------
# Write backup (to $BACKUP_DIR for $ACCESS_LIST_ID)
# ---------------------------------------------------------------------------
# Usage: write_backup <json_content> [suffix]
# Suffix "_before_rollback" produces a safety backup; empty suffix an Apply
# backup.  Filenames come from lib/backup_naming.sh (the naming authority).
# Returns: backup file path via stdout. Written to a temp file first so a
# failed jq never leaves a truncated backup behind.
write_backup() {
  local json_content="$1"
  local suffix="${2:-}"

  # Suffix is a closed set: empty (apply backup) or "_before_rollback" (safety).
  local backup_name
  case "$suffix" in
    "") backup_name=$(apply_backup_name) || return 1 ;;
    _before_rollback) backup_name=$(safety_backup_name) || return 1 ;;
    *)
      echo "ERROR: write_backup: unknown backup suffix '$suffix'" >&2
      log_status "ERROR: write_backup: unknown backup suffix '$suffix'"
      return 1
      ;;
  esac

  if ! mkdir -p "$BACKUP_DIR"; then
    echo "ERROR: Failed to create backup directory $BACKUP_DIR" >&2
    log_status "ERROR: Failed to create backup directory $BACKUP_DIR"
    return 1
  fi
  local backup_file
  local candidate="$BACKUP_DIR/$backup_name"
  local tmp_file
  if ! tmp_file=$(mktemp "$BACKUP_DIR/.${backup_name}.XXXXXX"); then
    echo "ERROR: Failed to write backup $candidate" >&2
    log_status "ERROR: Failed to write backup $candidate"
    return 1
  fi

  if ! printf '%s\n' "$json_content" | jq . >"$tmp_file"; then
    rm -f "$tmp_file"
    echo "ERROR: Failed to write backup $candidate" >&2
    log_status "ERROR: Failed to write backup $candidate"
    return 1
  fi

  # Atomically claim a unique destination filename (noclobber) so two runs in
  # the same second never overwrite each other.
  local seq=1 next_name
  while ! (
    set -C
    : >"$candidate"
  ) 2>/dev/null; do
    if [[ ! -e "$candidate" ]]; then
      rm -f "$tmp_file"
      echo "ERROR: Failed to write backup $candidate" >&2
      log_status "ERROR: Failed to write backup $candidate"
      return 1
    fi
    next_name=$(backup_name_with_seq "$backup_name" "$seq") || {
      rm -f "$tmp_file"
      return 1
    }
    candidate="$BACKUP_DIR/$next_name"
    seq=$((seq + 1))
  done
  backup_file="$candidate"

  if ! mv "$tmp_file" "$backup_file"; then
    rm -f "$tmp_file" "$backup_file"
    echo "ERROR: Failed to write backup $backup_file" >&2
    log_status "ERROR: Failed to write backup $backup_file"
    return 1
  fi
  echo "$backup_file"
}
