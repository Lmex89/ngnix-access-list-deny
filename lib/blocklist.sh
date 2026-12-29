#!/usr/bin/env bash
# lib/blocklist.sh - Single owner of Blocklist text reads and validation
# Sourced by ngnix.sh (Apply) and import_blocklist.sh (one-time import)
#
# Read-only: the input (including malformed lines) is never rewritten (ADR-0001).
# Dependencies: validate_ipv4 from lib/ipv4_validator.sh (callers source both).
# Never calls exit.

# Report a Blocklist read failure and return 1.
_blocklist_read_error() {
  echo "Error: Failed to read blocklist file: $1" >&2
  return 1
}

# Report a Blocklist output-file write failure and return 1.
_blocklist_write_error() {
  echo "Error: Failed to write $1: $2" >&2
  return 1
}

# Read a Blocklist file and split it into valid Client IPs and Malformed Lines.
# Usage: read_blocklist <blocklist_file> <valid_ips_file> <malformed_file>
# Empty lines are skipped silently. Malformed lines (CRLF remnants, bare CR,
# whitespace, garbage) are written raw to <malformed_file> so callers decide
# how to warn/log them. The Blocklist itself is never modified (ADR-0001).
# Returns 0 on success, 1 on read/write failure.
read_blocklist() {
  local blocklist_file="${1:-}"
  local valid_ips_file="${2:-}"
  local malformed_file="${3:-}"
  if [[ -z "$blocklist_file" || -z "$valid_ips_file" || -z "$malformed_file" ]]; then
    echo "Error: blocklist_file, valid_ips_file, and malformed_file are required" >&2
    return 1
  fi
  if [[ ! -f "$blocklist_file" || ! -r "$blocklist_file" ]]; then
    _blocklist_read_error "$blocklist_file"
    return 1
  fi
  : >"$valid_ips_file" || {
    _blocklist_write_error "valid IPs file" "$valid_ips_file"
    return 1
  }
  : >"$malformed_file" || {
    _blocklist_write_error "malformed lines file" "$malformed_file"
    return 1
  }

  local line
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ -z "$line" ]] && continue
    if validate_ipv4 "$line"; then
      printf '%s\n' "$line" >>"$valid_ips_file" || {
        _blocklist_write_error "valid IPs file" "$valid_ips_file"
        return 1
      }
    else
      printf '%s\n' "$line" >>"$malformed_file" || {
        _blocklist_write_error "malformed lines file" "$malformed_file"
        return 1
      }
    fi
  done <"$blocklist_file" || {
    _blocklist_read_error "$blocklist_file"
    return 1
  }
  return 0
}

# Warn on stderr about each Malformed Line that read_blocklist set aside, and
# print how many there were.
# Usage: report_malformed_lines <malformed_file> <source_name> [log_function]
# With <log_function> (e.g. log_status) the count and each line are logged too.
report_malformed_lines() {
  local malformed_file="$1" source_name="$2" log_fn="${3:-}"
  local count=0 malformed escaped
  if [[ -s "$malformed_file" ]]; then
    count=$(wc -l <"$malformed_file") || return 1
    [[ -z "$log_fn" ]] || "$log_fn" "WARNING: ${count} malformed line(s) rejected in $source_name"
    while IFS= read -r malformed || [[ -n "$malformed" ]]; do
      escaped="${malformed//$'\r'/\\r}"
      echo "WARNING: Rejecting malformed line in $source_name: '$escaped'" >&2
      [[ -z "$log_fn" ]] || "$log_fn" "WARNING: Rejected malformed line: '$escaped'"
    done <"$malformed_file"
  fi
  printf '%s\n' "$count"
}
