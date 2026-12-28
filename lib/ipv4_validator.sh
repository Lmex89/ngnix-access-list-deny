#!/usr/bin/env bash
# lib/ipv4_validator.sh - IPv4 address validation
# Sourced by logs_reader_access_list.sh (Scrape), ngnix.sh (Apply), and
# callers of lib/blocklist.sh.
#
# Single definition of "well-formed IPv4" for the trust boundary.
# Validates address strings only; performs no file I/O.
# Dependencies: none (does not need lib/env.sh). Never calls exit.

# Validate that a string is a well-formed IPv4 address (basic octet range check).
# Returns 0 if valid, 1 if malformed.
validate_ipv4() {
  local ip="$1"
  if [[ ! "$ip" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; then
    return 1
  fi
  local IFS='.'
  local octet
  # shellcheck disable=SC2206
  local octets=($ip)
  for octet in "${octets[@]}"; do
    # A leading zero is rejected first: bash arithmetic would read it as octal.
    if [[ "$octet" == 0?* ]] || ((octet > 255)); then
      return 1
    fi
  done
  return 0
}
