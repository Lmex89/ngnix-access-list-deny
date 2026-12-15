#!/usr/bin/env bash
# lib/ipv4_validator.sh - IPv4 validation
# Sourced by logs_reader_access_list.sh (Scrape) and ngnix.sh (Apply)
#
# Single definition of "well-formed IPv4" for the trust boundary.

# Validate that a string is a well-formed IPv4 address (basic octet range check).
# Returns 0 if valid, 1 if malformed.
validate_ipv4() {
  local ip="$1"
  if [[ ! "$ip" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; then
    return 1
  fi
  local IFS='.'
  # shellcheck disable=SC2206
  local octets=($ip)
  for octet in "${octets[@]}"; do
    if ((octet > 255)); then
      return 1
    fi
  done
  return 0
}
