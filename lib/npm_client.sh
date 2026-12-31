#!/usr/bin/env bash
# lib/npm_client.sh - Shared NPM Access List remote-state module
# Sourced by main.sh, ngnix.sh and rollback_access_list.sh.
# Depends on lib/env.sh (log_status) and lib/payload_builder.sh
# (require_valid_access_list, used inside fetch_live_access_list): callers
# that fetch must source both.
#
# Caller contract (globals read by this module):
#   NPM_URL, NPM_EMAIL, NPM_PASSWORD  - from .env
#   STATUS_LOG   - optional; log_status (lib/env.sh) is a no-op when unset
#   NPM_CONNECT_TIMEOUT / NPM_MAX_TIME - optional curl timeouts (default 10 / 30)
# Temporary compatibility shim: put_access_list (sets BODY; removed in #80).
#
# Failure convention: functions print to stderr, write a status record and
# `return 1`; callers run under `set -e` (or add `|| exit 1`).

# Globals above are provided by the caller, not assigned here.
# shellcheck disable=SC2154

# Ensure essential commands are in PATH for crontab environments
export PATH="/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:$PATH"

# ---------------------------------------------------------------------------
# Private HTTP transport
# ---------------------------------------------------------------------------
# Perform an API request. Updates private _NPM_HTTP_CODE and _NPM_BODY; both
# are reset on every call so a failed request can never expose a prior response.
# Returns 1 (and logs) when curl itself fails.
# Usage: _npm_api_request GET|POST|PUT <url> [data_json]
_npm_api_request() {
  local method="$1" url="$2" data="${3:-}"
  _NPM_HTTP_CODE=""
  _NPM_BODY=""

  local curl_args=(
    -sS -w '\n%{http_code}'
    --connect-timeout "${NPM_CONNECT_TIMEOUT:-10}"
    --max-time "${NPM_MAX_TIME:-30}"
    -X "$method"
    -H "Content-Type: application/json"
    "$url"
  )
  if [[ -n "${_NPM_TOKEN:-}" ]]; then
    curl_args+=(-H "Authorization: Bearer $_NPM_TOKEN")
  fi
  # Body over stdin, not -d "$data": Linux caps one argument at 128 KiB.
  if [[ -n "$data" ]]; then
    curl_args+=(--data-binary @-)
  fi

  # The status code is the last output line, so no response file is needed.
  local response
  response=$(printf '%s' "$data" | curl "${curl_args[@]}") || {
    echo "ERROR: curl request failed: $method $url" >&2
    log_status "ERROR: curl request failed: $method $url"
    return 1
  }

  _NPM_BODY="${response%$'\n'*}"
  _NPM_HTTP_CODE="${response##*$'\n'}"
}

# Obtain and cache a bearer token in private _NPM_TOKEN.
_npm_authenticate() {
  local login_data
  login_data=$(jq -n --arg id "$NPM_EMAIL" --arg secret "$NPM_PASSWORD" \
    '{"identity": $id, "secret": $secret}')

  _npm_api_request POST "$NPM_URL/tokens" "$login_data" || {
    echo "ERROR: Failed to obtain authentication token from $NPM_URL" >&2
    log_status "ERROR: Failed to obtain authentication token from $NPM_URL"
    return 1
  }
  if [[ "$_NPM_HTTP_CODE" -ne 200 ]]; then
    echo "ERROR: Authentication failed (HTTP $_NPM_HTTP_CODE)" >&2
    log_status "ERROR: Authentication failed (HTTP $_NPM_HTTP_CODE)"
    return 1
  fi

  _NPM_TOKEN=$(printf '%s\n' "$_NPM_BODY" | jq -r '.token')
  if [[ -z "$_NPM_TOKEN" || "$_NPM_TOKEN" == "null" ]]; then
    _NPM_TOKEN=""
    echo "ERROR: Invalid token received from API" >&2
    log_status "ERROR: Invalid token received from API"
    return 1
  fi
}

# PUT the access list payload; fails (and logs) on curl error or non-200.
# Usage: _npm_put_access_list <payload_json> <action_description> <access_list_id>
_npm_put_access_list() {
  local payload="$1" action="$2" access_list_id="${3:-}"

  if [[ -z "$access_list_id" ]]; then
    echo "ERROR: Failed to $action access list: access_list_id is required" >&2
    log_status "ERROR: Failed to $action access list: access_list_id is required"
    return 1
  fi

  _npm_api_request PUT "$NPM_URL/nginx/access-lists/$access_list_id" "$payload" || return 1

  if [[ "$_NPM_HTTP_CODE" -ne 200 ]]; then
    echo "ERROR: Failed to $action access list (HTTP $_NPM_HTTP_CODE)" >&2
    echo "Response: $_NPM_BODY" >&2
    log_status "ERROR: Failed to $action access list (HTTP $_NPM_HTTP_CODE)"
    return 1
  fi
}

# ---------------------------------------------------------------------------
# Private atomic JSON Backup helpers
# ---------------------------------------------------------------------------
_access_list_backup_dir() {
  local state_dir="${1:-}"
  if [[ -z "$state_dir" ]]; then
    echo "ERROR: state_dir is required" >&2
    return 1
  fi
  printf '%s/access_list_backups' "$state_dir"
}

_access_list_marker_path() {
  local state_dir="${1:-}" access_list_id="${2:-}"
  if [[ -z "$state_dir" ]]; then
    echo "ERROR: state_dir is required" >&2
    return 1
  fi
  if [[ -z "$access_list_id" ]]; then
    echo "ERROR: access_list_id is required" >&2
    return 1
  fi
  printf '%s/.apply_pending_%s' "$state_dir" "$access_list_id"
}

_backup_stem() {
  local access_list_id="${1:-}"
  if [[ -z "$access_list_id" ]]; then
    echo "ERROR: access_list_id is required" >&2
    return 1
  fi
  printf 'access_list_%s' "$access_list_id"
}

_backup_timestamp() {
  date '+%Y%m%d_%H%M%S'
}

_backup_name() {
  local access_list_id="${1:-}" kind="${2:-apply}" stem stamp
  stem=$(_backup_stem "$access_list_id") || return 1
  stamp=$(_backup_timestamp) || return 1
  case "$kind" in
    apply) printf '%s_%s.json' "$stem" "$stamp" ;;
    dry_run) printf '%s_dry_run_%s.json' "$stem" "$stamp" ;;
    safety) printf '%s_before_rollback_%s.json' "$stem" "$stamp" ;;
    *)
      echo "ERROR: unknown backup kind '$kind'" >&2
      return 1
      ;;
  esac
}

# Move a finished temp file to <dir>/<base_name>, adding _<seq> (before the
# extension) while the name is taken, and print the final path. ln never
# overwrites and the file appears with its content complete.
# shortcut: needs hard links; revisit if backup_dir moves to a filesystem without.
_publish_backup() {
  local tmp_file="$1" dir="$2" base_name="$3"
  local candidate="$dir/$base_name" seq=1
  until ln -T "$tmp_file" "$candidate" 2>/dev/null; do
    [[ -e "$candidate" ]] || return 1
    candidate="$dir/${base_name%.*}_$seq.${base_name##*.}"
    seq=$((seq + 1))
  done
  rm -f "$tmp_file" || {
    echo "WARNING: Failed to remove temporary backup file $tmp_file" >&2
    log_status "WARNING: Failed to remove temporary backup file $tmp_file"
  }
  printf '%s\n' "$candidate"
}

# Write a pretty-printed Access List JSON Backup atomically under
# <state_dir>/access_list_backups and print its path to stdout.
# Usage: _write_access_list_backup <state_dir> <access_list_id> <json_content> [apply|dry_run|safety]
_write_access_list_backup() {
  local state_dir="${1:-}" access_list_id="${2:-}" json_content="${3:-}" kind="${4:-apply}"
  local backup_dir backup_name
  backup_dir=$(_access_list_backup_dir "$state_dir") || {
    echo "ERROR: Failed to write backup: state_dir is required" >&2
    log_status "ERROR: Failed to write backup: state_dir is required"
    return 1
  }
  backup_name=$(_backup_name "$access_list_id" "$kind") || {
    echo "ERROR: Failed to write backup: cannot build its name" >&2
    log_status "ERROR: Failed to write backup: cannot build its name"
    return 1
  }
  if ! mkdir -p "$backup_dir"; then
    echo "ERROR: Failed to create backup directory $backup_dir" >&2
    log_status "ERROR: Failed to create backup directory $backup_dir"
    return 1
  fi
  # Fill a temp file first, then publish it, so a partial backup is never visible.
  # "=rw" turns mktemp's 0600 back into the umask default.
  local backup_file tmp_file=""
  if ! tmp_file=$(mktemp "$backup_dir/.${backup_name}.XXXXXX") \
    || ! printf '%s\n' "$json_content" | jq . >"$tmp_file" \
    || ! chmod "=rw" "$tmp_file" \
    || ! backup_file=$(_publish_backup "$tmp_file" "$backup_dir" "$backup_name"); then
    [[ -z "$tmp_file" ]] || rm -f "$tmp_file"
    echo "ERROR: Failed to write backup $backup_dir/$backup_name" >&2
    log_status "ERROR: Failed to write backup $backup_dir/$backup_name"
    return 1
  fi
  printf '%s\n' "$backup_file"
}

# Pick the newest Apply backup by parsing the YYYYMMDD_HHMMSS timestamp and
# optional _<seq> tie-breaker as base-10 integers. Safety and Dry Run backups
# are ignored silently; other unrecognized filenames for this ID warn on stderr.
_select_newest_apply_backup() {
  local backup_dir="${1:-}" access_list_id="${2:-}"
  if [[ -z "$backup_dir" ]]; then
    echo "ERROR: backup_dir is required" >&2
    return 1
  fi

  local stem
  stem=$(_backup_stem "$access_list_id") || return 1

  local best_file="" best_ts=0 best_seq=-1
  local path name numeric_ts numeric_seq

  while IFS= read -r path; do
    name="${path##*/}"
    # Quoted parts of a =~ pattern match literally, so an ID with regex
    # metacharacters cannot change the match.
    if [[ "$name" =~ ^"$stem"_([0-9]{8})_([0-9]{6})(_([0-9]+))?\.json$ ]]; then
      numeric_ts="${BASH_REMATCH[1]}${BASH_REMATCH[2]}"
      numeric_seq="${BASH_REMATCH[4]:-0}"
      # 10# forces base 10 so a leading zero is never read as octal.
      if ((10#$numeric_ts > best_ts || (10#$numeric_ts == best_ts && 10#$numeric_seq > best_seq))); then
        best_ts=$((10#$numeric_ts))
        best_seq=$((10#$numeric_seq))
        best_file="$path"
      fi
    elif [[ "$name" =~ ^"$stem"_("before_rollback"|"dry_run")_[0-9]{8}_[0-9]{6}(_[0-9]+)?\.json$ ]]; then
      : # safety and Dry Run backups: never selected by default
    elif [[ "$name" == "$stem"_* ]]; then
      echo "Warning: ignoring backup with unrecognised name: $name" >&2
    fi
  done < <(find "$backup_dir" -maxdepth 1 -type f -name '*.json' | sort)

  if [[ -z "$best_file" ]]; then
    echo "No backup files found for access list $access_list_id in $backup_dir" >&2
    return 1
  fi

  printf '%s\n' "$best_file"
}

# ---------------------------------------------------------------------------
# Public Access List remote-state operations
# ---------------------------------------------------------------------------
# Authenticate when needed, fetch the expanded live Access List, write it to
# <out_file>, and validate its Access List JSON shape before returning 0.
# Usage: fetch_live_access_list <access_list_id> <out_file>
fetch_live_access_list() {
  local access_list_id="${1:-}" out_file="${2:-}"
  if [[ -z "$access_list_id" ]]; then
    echo "ERROR: Failed to fetch access list: access_list_id is required" >&2
    log_status "ERROR: Failed to fetch access list: access_list_id is required"
    return 1
  fi
  if [[ -z "$out_file" ]]; then
    echo "ERROR: Failed to fetch access list: out_file is required" >&2
    log_status "ERROR: Failed to fetch access list: out_file is required"
    return 1
  fi

  if [[ -z "${_NPM_TOKEN:-}" ]]; then
    _npm_authenticate || return 1
  fi

  _npm_api_request GET "$NPM_URL/nginx/access-lists/$access_list_id?expand=clients,items" || return 1

  if [[ "$_NPM_HTTP_CODE" -ne 200 ]]; then
    echo "ERROR: Failed to fetch access list (HTTP $_NPM_HTTP_CODE)" >&2
    log_status "ERROR: Failed to fetch access list (HTTP $_NPM_HTTP_CODE)"
    return 1
  fi

  printf '%s\n' "$_NPM_BODY" >"$out_file" || {
    echo "ERROR: Failed to write fetched access list to $out_file" >&2
    log_status "ERROR: Failed to write fetched access list to $out_file"
    return 1
  }

  require_valid_access_list "Invalid access list response from API" "$out_file" || return 1
}

# Return 0 if an unfinished Apply marker exists for this Access List, 1 otherwise.
# Usage: access_list_update_pending <state_dir> <access_list_id>
access_list_update_pending() {
  local marker
  marker=$(_access_list_marker_path "${1:-}" "${2:-}") || return 1
  [[ -e "$marker" ]]
}

# Save a tagged Dry Run Backup atomically and print its path to stdout.
# Usage: save_dry_run_backup <state_dir> <access_list_id> <current_json>
save_dry_run_backup() {
  _write_access_list_backup "${1:-}" "${2:-}" "${3:-}" "dry_run"
}

# Save a tagged Apply Backup, maintain the pending marker around the PUT so a
# half-failed write is retried on the next Apply, and print the backup path.
# Usage: commit_access_list_apply <state_dir> <access_list_id> <current_json> <payload_json>
commit_access_list_apply() {
  local state_dir="${1:-}" access_list_id="${2:-}" current_json="${3:-}" payload_json="${4:-}"
  local marker backup_file
  marker=$(_access_list_marker_path "$state_dir" "$access_list_id") || {
    echo "ERROR: Failed to commit apply: state_dir and access_list_id are required" >&2
    log_status "ERROR: Failed to commit apply: state_dir and access_list_id are required"
    return 1
  }
  backup_file=$(_write_access_list_backup "$state_dir" "$access_list_id" "$current_json" "apply") || return 1

  # NPM saves rules before reloading nginx, so a failed PUT can look applied on
  # the next GET; the marker forces a re-send until PUT succeeds.
  if [[ -e "$marker" ]]; then
    log_status "INFO: Retrying unfinished update of access list $access_list_id"
  fi
  : >"$marker" || {
    echo "ERROR: Failed to create marker $marker" >&2
    log_status "ERROR: Failed to create marker $marker"
    return 1
  }

  _npm_put_access_list "$payload_json" "update" "$access_list_id" || return 1

  rm -f "$marker" || {
    echo "WARNING: Failed to remove marker $marker" >&2
    log_status "WARNING: Failed to remove marker $marker"
  }
  printf '%s\n' "$backup_file"
}

# Resolve a Rollback target to a full path: explicit file path, bare filename
# inside <state_dir>/access_list_backups, or the newest Apply Backup when
# requested_file is omitted. Prints the resolved path to stdout.
# Usage: resolve_rollback_backup <state_dir> <access_list_id> [requested_file]
resolve_rollback_backup() {
  local state_dir="${1:-}" access_list_id="${2:-}" requested_file="${3:-}"
  local backup_dir
  backup_dir=$(_access_list_backup_dir "$state_dir") || return 1

  if [[ ! -d "$backup_dir" ]]; then
    echo "Backup directory not found: $backup_dir" >&2
    return 1
  fi

  if [[ -z "$requested_file" ]]; then
    _select_newest_apply_backup "$backup_dir" "$access_list_id"
    return
  fi

  if [[ -f "$requested_file" ]]; then
    printf '%s\n' "$requested_file"
    return 0
  fi

  if [[ -f "$backup_dir/$requested_file" ]]; then
    printf '%s\n' "$backup_dir/$requested_file"
    return 0
  fi

  echo "Backup file not found: $requested_file" >&2
  return 1
}

# Save a tagged pre-Rollback safety Backup, PUT the restore payload without
# touching the pending marker, write the proxy response JSON to
# <out_response_file>, and print the saved safety Backup path to stdout.
# Usage: commit_access_list_rollback <state_dir> <access_list_id>
#          <current_json> <payload_json> <out_response_file>
commit_access_list_rollback() {
  local state_dir="${1:-}" access_list_id="${2:-}" current_json="${3:-}"
  local payload_json="${4:-}" out_response_file="${5:-}"
  if [[ -z "$out_response_file" ]]; then
    echo "ERROR: Failed to restore access list: out_response_file is required" >&2
    log_status "ERROR: Failed to restore access list: out_response_file is required"
    return 1
  fi

  local safety_backup_file
  safety_backup_file=$(_write_access_list_backup \
    "$state_dir" "$access_list_id" "$current_json" "safety") || return 1

  _npm_put_access_list "$payload_json" "restore" "$access_list_id" || return 1

  printf '%s\n' "$_NPM_BODY" >"$out_response_file" || {
    echo "ERROR: Failed to write restore response to $out_response_file" >&2
    log_status "ERROR: Failed to write restore response to $out_response_file"
    return 1
  }

  printf '%s\n' "$safety_backup_file"
}

# Temporary compatibility shim for lib/backup_naming.sh and Rollback's $BODY
# read; removed once #78 and #79 finish migrating callers.
# Usage: put_access_list <payload_json> <action_description> [access_list_id]
put_access_list() {
  local payload="$1" action="$2" access_list_id="${3:-${ACCESS_LIST_ID:-}}"
  BODY=""
  _npm_put_access_list "$payload" "$action" "$access_list_id" || return 1
  # shellcheck disable=SC2034
  BODY="$_NPM_BODY"
}
