#!/usr/bin/env bash
# lib/blocklist.sh - Single owner of Blocklist appends/writes
# Sourced by logs_reader_access_list.sh (Scrape)
#
# Respects the append-only invariant (ADR-0001): existing lines (including
# malformed lines) are never rewritten or deleted.
# Dependencies: none (does not need lib/env.sh). Never calls exit.

# Report a Blocklist read failure and return 1.
_blocklist_read_error() {
  echo "Error: Failed to read blocklist file: $1" >&2
  return 1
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
