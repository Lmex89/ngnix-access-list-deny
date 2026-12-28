#!/usr/bin/env bash
# lib/blocklist.sh - Single owner of Blocklist reads, validation, and appends
# Sourced by logs_reader_access_list.sh (Scrape) and ngnix.sh (Apply)
#
# Respects the append-only invariant (ADR-0001): existing lines (including
# malformed lines) are never rewritten or deleted.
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

# Append only new entries to a Blocklist file, ensuring each entry starts on
# its own line even when the file lacks a trailing newline.
# Usage: append_blocklist_ips <blocklist_file> [ip ...]
# Callers must pass unique IPs.
# Returns 0 on success, 1 on read/write failure.
append_blocklist_ips() {
  local blocklist_file="${1:-}"
  if [[ -z "$blocklist_file" ]]; then
    echo "Error: blocklist_file is required" >&2
    return 1
  fi
  shift

  if [[ ! -e "$blocklist_file" ]]; then
    : >"$blocklist_file" || {
      echo "Error: Failed to create blocklist file: $blocklist_file" >&2
      return 1
    }
  fi

  if [[ ! -f "$blocklist_file" || ! -r "$blocklist_file" ]]; then
    _blocklist_read_error "$blocklist_file"
    return 1
  fi

  local ip grep_exit newline_count
  local new_ips=()
  for ip in "$@"; do
    grep_exit=0
    grep -Fxq -- "$ip" "$blocklist_file" || grep_exit=$?
    if [[ "$grep_exit" -eq 1 ]]; then
      new_ips+=("$ip")
    elif [[ "$grep_exit" -gt 1 ]]; then
      _blocklist_read_error "$blocklist_file"
      return 1
    fi
  done

  if [[ ${#new_ips[@]} -eq 0 ]]; then
    return 0
  fi

  local payload=""
  if [[ -s "$blocklist_file" ]]; then
    # Count newlines: $(...) drops a NUL last byte. pipefail keeps tail failures.
    newline_count=$(
      set -o pipefail
      tail -c 1 "$blocklist_file" | wc -l
    ) || {
      _blocklist_read_error "$blocklist_file"
      return 1
    }
    if [[ "$newline_count" -eq 0 ]]; then
      payload=$'\n'
    fi
  fi

  for ip in "${new_ips[@]}"; do
    payload+="${ip}"$'\n'
  done

  printf '%s' "$payload" >>"$blocklist_file" || {
    echo "Error: Failed to write to blocklist file: $blocklist_file" >&2
    return 1
  }
}
