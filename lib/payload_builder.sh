#!/usr/bin/env bash
# lib/payload_builder.sh - Access list payload construction
# Sourced by ngnix.sh and rollback_access_list.sh
# Depends on lib/env.sh (log_status, used by require_valid_access_list and
# plan_rollback_restore):
# the caller must source lib/env.sh too.
#
# Single owner of the safety invariants on the Apply/Rollback path:
#   1. Blank basic-auth passwords
#   2. Allow-all re-added after every Deny
#   3. Dedupe by directive|address (both Apply and Rollback)
#   4. Deny-first ordering (Apply only — Rollback preserves order)
# Add-only: existing rules are carried over, never revoked.

# Emit the shared jq helper defining the required shape of an NPM Access List.
# Kept inside a function so sourcing this module executes no code (CODING_STANDARDS.md).
# Takes the expected slurped document count (1 for validate_access_list, 2 for
# build_access_list_payload) so document-count and shape checks have one owner.
_access_list_shape_jq() {
  cat <<'EOF'
def assert_access_list($expected_docs):
  if length != $expected_docs then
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

# Validate that a JSON document (from file path or stdin) is exactly one Access
# List with the expected shape. Streams over stdin/file to avoid ARG_MAX.
# Usage: validate_access_list [file_path]
validate_access_list() {
  local shape_jq filter
  shape_jq=$(_access_list_shape_jq)
  filter="${shape_jq}"'
    assert_access_list(1)
  '
  if [[ $# -ge 1 ]]; then
    jq -se "$filter" "$1" >/dev/null
  else
    jq -se "$filter" >/dev/null
  fi
}

# Validate an Access List JSON document (from file path or stdin).
# On failure, prints a single-line error to stderr, logs it via log_status,
# and returns 1.
# Usage: require_valid_access_list <error_prefix> [file_path]
require_valid_access_list() {
  local error_prefix="$1"
  shift
  local validation_error error_msg
  if ! validation_error=$(validate_access_list "$@" 2>&1); then
    # Flatten newlines so pipeline_status.log stays one entry per line.
    validation_error="${validation_error//$'\r'/}"
    validation_error="${validation_error//$'\n'/ }"
    error_msg="ERROR: ${error_prefix}: ${validation_error:-not a valid Access List}"
    echo "$error_msg" >&2
    log_status "$error_msg"
    return 1
  fi
}

# Build the PUT payload from the current Access List state plus new Deny Rules.
# Usage: build_access_list_payload '<current_json>' '<new_denies_json>' [preserve_order] [skip_validation]
#   preserve_order:  "true" skips deny-first sort but still dedupes (Rollback)
#                    "false" (default) applies dedupe+deny-first sort (Apply)
#   skip_validation: "true" skips shape re-validation when the caller already
#                    ran validate_access_list / require_valid_access_list
#                    "false" (default) validates shape to protect direct callers
build_access_list_payload() {
  local current="$1" new_denies="$2"
  local preserve_order="${3:-false}"
  local skip_validation="${4:-false}"
  local shape_jq validate_jq
  if [[ "$skip_validation" == "true" ]]; then
    validate_jq='.[0] as $c |'
  else
    shape_jq=$(_access_list_shape_jq)
    validate_jq="${shape_jq}"'
      assert_access_list(2) as $c |'
  fi
  # Stream JSON over stdin, not --argjson: Linux caps one argument at 128 KiB.
  printf '%s\n%s\n' "$current" "$new_denies" | jq -s \
    --argjson preserve_order "$preserve_order" "${validate_jq}"'
  .[1] as $d |
  {
    name: $c.name,
    satisfy_any: $c.satisfy_any,
    pass_auth: $c.pass_auth,
    items: ($c.items | map({
      username: .username,
      password: ""
    })),
    clients: (
      ($c.clients | map({directive: .directive, address: .address}))
      + $d
      | reduce .[] as $item ({seen: {}, rules: []};
          ($item.directive + "|" + $item.address) as $key
          | if .seen[$key] then . else .seen[$key] = true | .rules += [$item] end)
      | .rules
      | if $preserve_order then .
        else sort_by([(if .directive == "deny" then 0 else 1 end), .address])
        end
    )
  }
  | if any(.clients[]; .directive == "allow" and .address == "all")
    then .
    else .clients += [{directive:"allow", address:"all"}]
    end
  '
}

# Rollback wrapper: restore a backup (no new denies, backup order kept, deduped).
# Usage: build_restore_payload '<backup_json>' [skip_validation]
build_restore_payload() {
  build_access_list_payload "$1" "[]" true "${2:-false}"
}

# Rollback planning: validate a Backup snapshot and print its restore payload in
# one jq pass over the file (never buffered in a variable or an argument).
# Keeps the Backup's client order (no deny-first sort): Rollback means "put back
# what was there", with duplicates removed. On failure, reports to stderr and
# the status log and returns 1.
# Usage: plan_rollback_restore <backup_file>
plan_rollback_restore() {
  local backup_file="$1" shape_jq error_msg
  shape_jq=$(_access_list_shape_jq)
  jq -s "${shape_jq}"'
    assert_access_list(1)
    | {
        name,
        satisfy_any,
        pass_auth,
        items: (.items | map({username, password: ""})),
        clients: (
          reduce (.clients[] | {directive, address}) as $item ({seen: {}, rules: []};
            ($item.directive + "|" + $item.address) as $key
            | if .seen[$key] then . else .seen[$key] = true | .rules += [$item] end)
          | .rules
        )
      }
    | if any(.clients[]; .directive == "allow" and .address == "all")
      then .
      else .clients += [{directive: "allow", address: "all"}]
      end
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
# Usage: payload_differs_from_live '<current_json>' '<payload_json>'
# Echoes "true" or "false"; fails on invalid JSON input.
payload_differs_from_live() {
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
# (see payload_differs_from_live), else "false".
# Usage: plan_access_list_apply <live_json_file> <client_ips_file> <payload_out> <new_ips_out>
plan_access_list_apply() {
  local current new_denies payload
  current=$(cat "$1") || return 1
  new_denies=$(jq -Rsc --slurpfile live "$1" '
    split("\n")
    | map(select(length > 0))
    | . - ($live[0].clients | map(select(.directive == "deny") | .address))
    | map({directive: "deny", address: .})
  ' "$2") || return 1
  payload=$(build_access_list_payload "$current" "$new_denies" false true) || return 1
  printf '%s\n' "$payload" >"$3" || return 1
  printf '%s\n' "$new_denies" | jq -r '.[].address' >"$4" || return 1
  payload_differs_from_live "$current" "$payload"
}
