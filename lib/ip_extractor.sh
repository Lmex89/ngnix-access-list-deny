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
  local extracted ip_list line
  extracted=$(extract_client_ip_lines) || return 1
  if [[ -z "$extracted" ]]; then
    return 0
  fi

  ip_list=$(
    set -o pipefail
    while IFS= read -r line; do
      printf '%s\n' "${line%%$'\t'*}"
    done <<<"$extracted" | sort -u
  ) || {
    _extract_error
    return 1
  }

  printf '%s\n' "$ip_list"
  return 0
}

# Extract unique, valid IPv4 Client IPs along with the first log line that
# exposed each one. Output format: "<ip>\t<first_log_line>" (one per line).
# Warns on stderr and skips malformed IPv4 candidates (e.g., octets > 255).
# Returns 0 on success (including zero matches), 1 on read/extraction failure.
extract_client_ip_lines() {
  local -A seen_ips=()
  local line grep_matches grep_exit stripped ip

  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ "$line" == *"[Client "* ]] || continue
    grep_exit=0
    grep_matches=$(grep -oE '\[Client [0-9]{1,3}(\.[0-9]{1,3}){3}\]' <<<"$line") || grep_exit=$?
    if [[ "$grep_exit" -gt 1 ]]; then
      _extract_error
      return 1
    fi
    [[ -z "$grep_matches" ]] && continue

    stripped=$(printf '%s\n' "$grep_matches" | sed -E 's/^\[Client (.*)\]$/\1/') || {
      _extract_error
      return 1
    }

    while IFS= read -r ip; do
      [[ -z "$ip" ]] && continue
      if validate_ipv4 "$ip"; then
        if [[ -z "${seen_ips[$ip]+x}" ]]; then
          seen_ips["$ip"]=1
          printf '%s\t%s\n' "$ip" "$line" || return 1
        fi
      else
        echo "Warning: Skipping malformed IP: $ip" >&2
      fi
    done <<<"$stripped"
  done
  return 0
}
