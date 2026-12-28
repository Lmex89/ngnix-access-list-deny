#!/usr/bin/env bash
# lib/ip_extractor.sh - Single extraction rule for Suspicious Client IPs
# Sourced by logs_reader_access_list.sh (Scrape)
#
# Reads candidate log lines from stdin and prints unique, validated Client IPs
# to stdout (one per line). Zero matches is success (empty output, return 0).
# Dependencies: validate_ipv4 from lib/ipv4_validator.sh (callers source both).
# Never calls exit.

_extract_error() {
  echo "Error: Failed to extract client IPs from log lines" >&2
}

# Extract unique, valid IPv4 Client IPs from candidate log lines on stdin.
# Warns on stderr and skips malformed IPv4 candidates (e.g., octets > 255).
# Returns 0 on success (including zero matches), 1 on read/extraction failure.
extract_client_ips() {
  local grep_matches grep_exit=0
  grep_matches=$(grep -oE '\[Client [0-9]{1,3}(\.[0-9]{1,3}){3}\]') || grep_exit=$?
  # grep exit 1 = no matches (empty input); anything above 1 is a read failure.
  if [[ "$grep_exit" -gt 1 ]]; then
    _extract_error
    return 1
  fi
  if [[ -z "$grep_matches" ]]; then
    return 0
  fi

  local unique_ips
  unique_ips=$(
    set -o pipefail
    printf '%s\n' "$grep_matches" | sed -E 's/^\[Client (.*)\]$/\1/' | sort -u
  ) || {
    _extract_error
    return 1
  }

  local ip
  while IFS= read -r ip || [[ -n "$ip" ]]; do
    [[ -z "$ip" ]] && continue
    if validate_ipv4 "$ip"; then
      printf '%s\n' "$ip" || return 1
    else
      echo "Warning: Skipping malformed IP: $ip" >&2
    fi
  done <<<"$unique_ips"
  return 0
}
