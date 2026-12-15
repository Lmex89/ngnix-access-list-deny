#!/usr/bin/env bash
# lib/payload_builder.sh - Access list payload construction
# Sourced by ngnix.sh (and eventually rollback_access_list.sh via #14)
#
# Single owner of the four safety invariants on the Apply path:
#   1. Blank basic-auth passwords
#   2. Allow-all re-added after every Deny
#   3. Dedupe by directive|address
#   4. Deny-first ordering
# Add-only: existing rules are carried over, never revoked.

# Build the PUT payload from the current Access List state plus new Deny Rules.
# Usage: build_access_list_payload '<current_json>' '<new_denies_json>'
build_access_list_payload() {
  local current="$1" new_denies="$2"
  jq -n \
    --argjson c "$current" \
    --argjson d "$new_denies" '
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
  '
}
