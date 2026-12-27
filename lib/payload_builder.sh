#!/usr/bin/env bash
# lib/payload_builder.sh - Access list payload construction
# Sourced by ngnix.sh and rollback_access_list.sh
#
# Single owner of the safety invariants on the Apply/Rollback path:
#   1. Blank basic-auth passwords
#   2. Allow-all re-added after every Deny
#   3. Dedupe by directive|address (both Apply and Rollback)
#   4. Deny-first ordering (Apply only — Rollback preserves order)
# Add-only: existing rules are carried over, never revoked.

# Build the PUT payload from the current Access List state plus new Deny Rules.
# Usage: build_access_list_payload '<current_json>' '<new_denies_json>' [preserve_order]
#   preserve_order: "true" skips deny-first sort but still dedupes (Rollback)
#                   "false" (default) applies dedupe+deny-first sort (Apply)
build_access_list_payload() {
  local current="$1" new_denies="$2"
  local preserve_order="${3:-false}"
  # Stream JSON over stdin, not --argjson: Linux caps one argument at 128 KiB.
  printf '%s\n%s\n' "$current" "$new_denies" | jq -s \
    --argjson preserve_order "$preserve_order" '
  # A Backup holding several documents must not be read as extra Deny Rules.
  if length != 2 then error("expected exactly one Access List document") else . end |
  .[0] as $c | .[1] as $d |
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
# Usage: build_restore_payload '<backup_json>'
build_restore_payload() {
  build_access_list_payload "$1" "[]" true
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
