#!/usr/bin/env bash
# lib/payload_builder.sh - Access list payload construction
# Sourced by ngnix.sh and rollback_access_list.sh
#
# Single owner of the safety invariants on the Apply/Rollback path:
#   1. Blank basic-auth passwords
#   2. Allow-all re-added after every Deny
#   3. Dedupe by directive|address (Apply only — Rollback preserves order)
#   4. Deny-first ordering (Apply only — Rollback preserves order)
# Add-only: existing rules are carried over, never revoked.

# Build the PUT payload from the current Access List state plus new Deny Rules.
# Usage: build_access_list_payload '<current_json>' '<new_denies_json>' [preserve_order]
#   preserve_order: "true" skips dedupe+sort (Rollback restores backup verbatim)
#                   "false" (default) applies dedupe+deny-first sort (Apply)
build_access_list_payload() {
  local current="$1" new_denies="$2"
  local preserve_order="${3:-false}"
  jq -n \
    --argjson c "$current" \
    --argjson d "$new_denies" \
    --argjson preserve_order "$preserve_order" '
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
      | if $preserve_order then .
        else unique_by(.directive + "|" + .address)
             | sort_by(if .directive == "deny" then 0 else 1 end)
        end
    )
  }
  | if any(.clients[]; .directive == "allow" and .address == "all")
    then .
    else .clients += [{directive:"allow", address:"all"}]
    end
  '
}
