#!/usr/bin/env bash
# Sourced by ngnix.sh; not meant to be executed directly.

# Build the PUT payload from the current Access List state plus new Deny Rules.
# Owns the four safety invariants: blank basic-auth passwords, Allow-all
# re-added after every Deny, dedupe by directive|address, deny-first ordering.
# Add-only (ADR-0001): existing rules are carried over, never revoked.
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
