#!/usr/bin/env bash
# lib/ipv4_validator.sh - IPv4 validation
# Sourced by logs_reader_access_list.sh (Scrape) and ngnix.sh (Apply)
#
# Single definition of "well-formed IPv4" for the trust boundary.
# Dependencies: none (does not need lib/env.sh).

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
    if ((octet > 255)); then
      return 1
    fi
  done
  return 0
}

# Filter a Blocklist file at the trust boundary.
# Usage: filter_valid_ips <blocklist_file> <output_file>
# Writes each well-formed IPv4 line to <output_file> (one per line).
# Malformed lines (CRLF remnants, whitespace, garbage) are rejected, warned
# about on stderr, and collected in the global MALFORMED_LINES array.
# Empty lines are skipped silently. The Blocklist itself is never modified
# (append-only, ADR-0001). Returns 1 if the file cannot be read.
filter_valid_ips() {
  local blocklist_file="$1"
  local output_file="$2"
  local line
  MALFORMED_LINES=()
  : >"$output_file" || return 1
  [[ -r "$blocklist_file" ]] || return 1
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ -z "$line" ]] && continue
    if validate_ipv4 "$line"; then
      printf '%s\n' "$line" >>"$output_file"
    else
      MALFORMED_LINES+=("$line")
      echo "WARNING: Rejecting malformed line in $blocklist_file: '${line//$'\r'/\\r}'" >&2
    fi
  done <"$blocklist_file"
  return 0
}
