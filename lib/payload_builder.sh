#!/usr/bin/env bash
# lib/payload_builder.sh - Access List validation and Apply/Rollback planning
# Sourced by ngnix.sh and rollback_access_list.sh
# Depends on lib/env.sh (log_status, used by require_valid_access_list and
# plan_rollback_restore):
# the caller must source lib/env.sh too.
#
# Public interface: plan_access_list_apply, plan_rollback_restore and
# require_valid_access_list. `_`-prefixed functions are private.
#
# Single owner of the safety invariants on the Apply/Rollback path:
#   1. Blank basic-auth passwords
#   2. Allow-all re-added after every Deny
#   3. Dedupe by directive|address (both Apply and Rollback)
#   4. Deny-first ordering (Apply only — Rollback preserves order)
# Add-only: existing rules are carried over, never revoked.

# Emit the shared jq helper defining the required shape of an NPM Access List.
# Kept inside a function so sourcing this module executes no code (CODING_STANDARDS.md).
# Expects slurped input (jq -s) holding exactly one document.
_access_list_shape_jq() {
  cat <<'EOF'
def assert_access_list:
  if length != 1 then
    error("expected exactly one Access List document")
  else .[0]
  end
  | if type != "object" then
      error("not a valid Access List: expected object")
    elif (.name | type) != "string" or (.name | length) == 0 then
      error("not a valid Access List: missing or invalid name")
    elif (.satisfy_any | type) != "boolean" then
      error("not a valid Access List: missing or invalid satisfy_any")
    elif (.pass_auth | type) != "boolean" then
      error("not a valid Access List: missing or invalid pass_auth")
    elif (.items | type) != "array"
      or any(.items[];
        type != "object"
        or (.username | type) != "string"
        or (.username | length) == 0) then
      error("not a valid Access List: missing or invalid items")
    elif (.clients | type) != "array"
      or any(.clients[];
        type != "object"
        or (.directive != "allow" and .directive != "deny")
        or (.address | type) != "string"
        or (.address | length) == 0) then
      error("not a valid Access List: missing or invalid clients")
    else .
    end;
EOF
}

# Emit the shared jq helpers that build a PUT payload from an Access List, so
# password blanking, dedupe and the Allow-all Rule have one owner for Apply and
# Rollback.
_access_list_payload_jq() {
  cat <<'EOF'
def payload($new_denies):
  {
    name,
    satisfy_any,
    pass_auth,
    items: (.items | map({username, password: ""})),
    clients: (
      reduce ((.clients + $new_denies)[] | {directive, address}) as $item ({seen: {}, rules: []};
        ($item.directive + "|" + $item.address) as $key
        | if .seen[$key] then . else .seen[$key] = true | .rules += [$item] end)
      | .rules
    )
  };
def with_allow_all:
  if any(.clients[]; .directive == "allow" and .address == "all")
  then .
  else .clients += [{directive: "allow", address: "all"}]
  end;
EOF
}

# Validate that a file holds exactly one Access List with the expected shape
# (live API responses and Rollback Backups). Streams the file to avoid ARG_MAX.
# On failure, prints a single-line error to stderr, logs it via log_status,
# and returns 1.
# Usage: require_valid_access_list <error_prefix> <file_path>
require_valid_access_list() {
  local error_prefix="$1" file="$2"
  local shape_jq validation_error error_msg
  shape_jq=$(_access_list_shape_jq)
  if ! validation_error=$(jq -se "${shape_jq} assert_access_list" "$file" 2>&1 >/dev/null); then
    # Flatten newlines so pipeline_status.log stays one entry per line.
    validation_error="${validation_error//$'\r'/}"
    validation_error="${validation_error//$'\n'/ }"
    error_msg="ERROR: ${error_prefix}: ${validation_error:-not a valid Access List}"
    echo "$error_msg" >&2
    log_status "$error_msg"
    return 1
  fi
}

# Rollback planning: validate a Backup snapshot and print its restore payload in
# one jq pass over the file (never buffered in a variable or an argument).
# Keeps the Backup's client order (no deny-first sort): Rollback means "put back
# what was there", with duplicates removed. On failure, reports to stderr and
# the status log and returns 1.
# Usage: plan_rollback_restore <backup_file>
plan_rollback_restore() {
  local backup_file="$1" shape_jq payload_jq error_msg
  shape_jq=$(_access_list_shape_jq)
  payload_jq=$(_access_list_payload_jq)
  jq -s "${shape_jq}${payload_jq}"'
    assert_access_list | payload([]) | with_allow_all
  ' "$backup_file" 2>/dev/null && return 0

  # Failure path only: name the cause.
  if ! jq empty "$backup_file" >/dev/null 2>&1; then
    echo "Backup file is not valid JSON: $backup_file" >&2
    log_status "ERROR: Rollback backup file is not valid JSON: $backup_file"
    return 1
  fi
  error_msg="Failed to build restore payload from $backup_file"
  require_valid_access_list "$error_msg" "$backup_file" || return 1
  echo "ERROR: $error_msg" >&2
  log_status "ERROR: $error_msg"
  return 1
}

# Answer whether a planned payload differs from the live Access List.
# "Differs" compares the resulting rules and their order with the live ones
# (spec #35): reordering or a missing Allow-all Rule count as changes even
# with zero new Deny Rules, so a count-based skip test is not safe here.
# Only clients are compared: items are copied verbatim from the live state
# (passwords are blanked at write time), so they cannot differ within a run.
# Usage: _payload_differs_from_live '<current_json>' '<payload_json>'
# Echoes "true" or "false"; fails on invalid JSON input.
_payload_differs_from_live() {
  # stdin, not --argjson: one argument is capped at 128 KiB by the kernel.
  printf '%s\n%s\n' "$1" "$2" | jq -n '
    input as $current | input as $payload |
    (($current.clients // []) | map({directive, address}))
      != ($payload.clients | map({directive, address}))
  '
}

# Plan an Apply (also used by Dry Run). Add-only: every validated active Client
# IP not already denied live becomes a Deny Rule.
# Takes files, so no list is ever a command-line argument. The live Access List
# must already be validated (fetch_live_access_list does it).
# Writes the PUT payload to <payload_out> and the newly denied Client IPs, one
# per line, to <new_ips_out>. Echoes "true" if the plan differs from live
# (see _payload_differs_from_live), else "false".
# Usage: plan_access_list_apply <live_json_file> <client_ips_file> <payload_out> <new_ips_out>
plan_access_list_apply() {
  local live_file="$1" client_ips_file="$2" payload_out="$3" new_ips_out="$4"
  local current new_denies payload payload_jq
  current=$(cat "$live_file") || return 1
  new_denies=$(jq -Rsc --slurpfile live "$live_file" '
    split("\n")
    | map(select(length > 0))
    | . - ($live[0].clients | map(select(.directive == "deny") | .address))
    | map({directive: "deny", address: .})
  ' "$client_ips_file") || return 1
  payload_jq=$(_access_list_payload_jq)
  # Deny-first is Apply only. Stdin, not --argjson: one argument is capped at
  # 128 KiB by the kernel.
  payload=$(printf '%s\n%s\n' "$current" "$new_denies" | jq -s "${payload_jq}"'
    .[1] as $new_denies
    | .[0]
    | payload($new_denies)
    | .clients |= sort_by([(if .directive == "deny" then 0 else 1 end), .address])
    | with_allow_all
  ') || return 1
  printf '%s\n' "$payload" >"$payload_out" || return 1
  printf '%s\n' "$new_denies" | jq -r '.[].address' >"$new_ips_out" || return 1
  _payload_differs_from_live "$current" "$payload"
}
