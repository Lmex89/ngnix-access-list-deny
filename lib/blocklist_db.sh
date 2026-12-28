#!/usr/bin/env bash
# lib/blocklist_db.sh - Single owner of SQLite Blocklist access
# Sourced by import_blocklist.sh, revoke_ip.sh, logs_reader_access_list.sh, and ngnix.sh.
#
# Table: blocklist (ip PRIMARY KEY, created_at, first_log_line, revoked_at)
# All timestamps are UTC ISO-8601 (empty for imported entries / while active).
# All SQL is fed over stdin with a busy timeout (.timeout 5000) and .bail on.
# Dependencies: validate_ipv4 from lib/ipv4_validator.sh (callers source both).
# Never calls exit.

# Escape single quotes for safe embedding inside a SQL single-quoted literal.
_blocklist_db_sql_escape() {
  local value="${1-}"
  printf '%s' "${value//\'/\'\'}"
}

# Execute SQL read from stdin against <db_file> with busy timeout and bail-on-error.
# Usage: _blocklist_db_exec <db_file> < sql
# Prints query output to stdout. Returns 0 on success, 1 on failure.
_blocklist_db_exec() {
  local db_file="${1:-}"
  if [[ -z "$db_file" ]]; then
    echo "Error: db_file is required" >&2
    return 1
  fi
  if ! command -v sqlite3 >/dev/null 2>&1; then
    echo "Error: Missing required command: sqlite3" >&2
    return 1
  fi
  local timeout_ms="${BLOCKLIST_DB_TIMEOUT_MS:-5000}"
  {
    printf '.bail on\n'
    printf '.timeout %s\n' "$timeout_ms"
    cat
  } | sqlite3 -noheader -batch "$db_file"
}

# Initialize the blocklist table in <db_file> (intended for one-time import).
blocklist_db_init_schema() {
  local db_file="${1:-}"
  if [[ -z "$db_file" ]]; then
    echo "Error: db_file is required" >&2
    return 1
  fi
  _blocklist_db_exec "$db_file" <<'SQL'
CREATE TABLE blocklist (
  ip TEXT PRIMARY KEY,
  created_at TEXT NOT NULL DEFAULT '',
  first_log_line TEXT NOT NULL DEFAULT '',
  revoked_at TEXT NOT NULL DEFAULT ''
);
SQL
}

# Verify that <db_file> exists as a readable regular file without creating it.
blocklist_db_require_exists() {
  local db_file="${1:-}"
  if [[ -z "$db_file" ]]; then
    echo "Error: db_file is required" >&2
    return 1
  fi
  if [[ ! -f "$db_file" || ! -r "$db_file" ]]; then
    echo "Error: Blocklist database not found or unreadable at $db_file" >&2
    return 1
  fi
  return 0
}

# Insert unique valid IPv4 addresses from <valid_ips_file> with unknown metadata
# (empty created_at, first_log_line, revoked_at) in a single transaction.
# Prints the resulting row count to stdout.
blocklist_db_import_valid_ips() {
  local db_file="${1:-}"
  local valid_ips_file="${2:-}"
  if [[ -z "$db_file" || -z "$valid_ips_file" ]]; then
    echo "Error: db_file and valid_ips_file are required" >&2
    return 1
  fi

  local ip escaped_ip sql_file
  sql_file=$(mktemp) || {
    echo "Error: Failed to create temporary SQL file" >&2
    return 1
  }

  {
    printf 'BEGIN IMMEDIATE;\n'
    while IFS= read -r ip || [[ -n "$ip" ]]; do
      [[ -z "$ip" ]] && continue
      if ! validate_ipv4 "$ip"; then
        echo "Error: Refusing to import invalid IPv4 address: $ip" >&2
        rm -f "$sql_file"
        return 1
      fi
      escaped_ip=$(_blocklist_db_sql_escape "$ip")
      printf "INSERT OR IGNORE INTO blocklist (ip, created_at, first_log_line, revoked_at) VALUES ('%s', '', '', '');\n" "$escaped_ip"
    done <"$valid_ips_file"
    printf 'COMMIT;\n'
    printf 'SELECT COUNT(*) FROM blocklist;\n'
  } >"$sql_file" || {
    rm -f "$sql_file"
    echo "Error: Failed to prepare import SQL" >&2
    return 1
  }

  local row_count rc=0
  row_count=$(_blocklist_db_exec "$db_file" <"$sql_file") || rc=$?
  rm -f "$sql_file"
  if [[ "$rc" -ne 0 ]]; then
    echo "Error: Failed to import IPs into $db_file" >&2
    return 1
  fi
  printf '%s\n' "$row_count"
}

# Insert new Client IPs with UTC creation time and first matching log line.
# Existing entries (active or revoked) are preserved via INSERT OR IGNORE.
# Input file format: "<ip>\t<first_log_line>" (one per line).
# Prints the number of newly inserted rows to stdout.
blocklist_db_insert_entries() {
  local db_file="${1:-}"
  local entries_file="${2:-}"
  local created_at="${3:-}"
  if [[ -z "$db_file" || -z "$entries_file" || -z "$created_at" ]]; then
    echo "Error: db_file, entries_file, and created_at are required" >&2
    return 1
  fi
  blocklist_db_require_exists "$db_file" || return 1

  local sql_file
  sql_file=$(mktemp) || {
    echo "Error: Failed to create temporary SQL file" >&2
    return 1
  }

  local escaped_ts entry ip log_line escaped_ip escaped_line
  escaped_ts=$(_blocklist_db_sql_escape "$created_at")

  {
    printf 'BEGIN IMMEDIATE;\n'
    while IFS= read -r entry || [[ -n "$entry" ]]; do
      [[ -z "$entry" ]] && continue
      ip="${entry%%$'\t'*}"
      log_line="${entry#*$'\t'}"
      if ! validate_ipv4 "$ip"; then
        echo "Error: Refusing to insert invalid IPv4 address: $ip" >&2
        rm -f "$sql_file"
        return 1
      fi
      escaped_ip=$(_blocklist_db_sql_escape "$ip")
      escaped_line=$(_blocklist_db_sql_escape "$log_line")
      printf "INSERT OR IGNORE INTO blocklist (ip, created_at, first_log_line, revoked_at) VALUES ('%s', '%s', '%s', '');\n" \
        "$escaped_ip" "$escaped_ts" "$escaped_line"
    done <"$entries_file"
    printf 'SELECT total_changes();\n'
    printf 'COMMIT;\n'
  } >"$sql_file" || {
    rm -f "$sql_file"
    echo "Error: Failed to prepare insert SQL" >&2
    return 1
  }

  local inserted_count rc=0
  inserted_count=$(_blocklist_db_exec "$db_file" <"$sql_file") || rc=$?
  rm -f "$sql_file"
  if [[ "$rc" -ne 0 ]]; then
    echo "Error: Failed to insert entries into $db_file" >&2
    return 1
  fi
  printf '%s\n' "$inserted_count"
}

# List active (non-revoked) Client IPs from <db_file>, one per line.
# Fails cleanly if <db_file> is missing or the query fails.
# Never creates <db_file>.
blocklist_db_list_active() {
  local db_file="${1:-}"
  if [[ -z "$db_file" ]]; then
    echo "Error: db_file is required" >&2
    return 1
  fi
  blocklist_db_require_exists "$db_file" || return 1

  if ! _blocklist_db_exec "$db_file" <<'SQL'; then
SELECT ip FROM blocklist WHERE revoked_at = '' ORDER BY ip;
SQL
    echo "Error: Failed to read active IPs from $db_file" >&2
    return 1
  fi
}

# Soft-revoke one active Client IP by setting revoked_at to a UTC timestamp.
# Fails cleanly for invalid IPv4, missing DB, unknown IP, or already-revoked IP.
# Usage: blocklist_db_revoke <db_file> <ip> <revoked_at>
blocklist_db_revoke() {
  local db_file="${1:-}"
  local ip="${2:-}"
  local revoked_at="${3:-}"
  if [[ -z "$db_file" || -z "$ip" || -z "$revoked_at" ]]; then
    echo "Error: db_file, ip, and revoked_at are required" >&2
    return 1
  fi
  if ! validate_ipv4 "$ip"; then
    echo "Error: Invalid IPv4 address: $ip" >&2
    return 1
  fi
  blocklist_db_require_exists "$db_file" || return 1

  local escaped_ip escaped_ts outcome
  escaped_ip=$(_blocklist_db_sql_escape "$ip")
  escaped_ts=$(_blocklist_db_sql_escape "$revoked_at")

  outcome=$(
    _blocklist_db_exec "$db_file" <<SQL
BEGIN IMMEDIATE;
SELECT CASE
  WHEN NOT EXISTS (SELECT 1 FROM blocklist WHERE ip = '$escaped_ip') THEN 'missing'
  WHEN EXISTS (SELECT 1 FROM blocklist WHERE ip = '$escaped_ip' AND revoked_at != '') THEN 'already_revoked'
  ELSE 'active'
END;
UPDATE blocklist SET revoked_at = '$escaped_ts' WHERE ip = '$escaped_ip' AND revoked_at = '';
SELECT changes();
COMMIT;
SQL
  ) || {
    echo "Error: Failed to revoke IP $ip in $db_file" >&2
    return 1
  }

  local status updated
  status=$(printf '%s\n' "$outcome" | sed -n '1p')
  updated=$(printf '%s\n' "$outcome" | sed -n '2p')

  case "$status" in
    missing)
      echo "Error: IP not found in blocklist: $ip" >&2
      return 1
      ;;
    already_revoked)
      echo "Error: IP is already revoked: $ip" >&2
      return 1
      ;;
    active)
      if [[ "$updated" != "1" ]]; then
        echo "Error: Failed to revoke IP $ip (concurrent modification)" >&2
        return 1
      fi
      return 0
      ;;
    *)
      echo "Error: Unexpected revoke status for $ip: $outcome" >&2
      return 1
      ;;
  esac
}

# Create a consistent online backup of <db_file> inside <backup_dir>, keeping
# only the most recent <max_copies> copies (default: 30).
# Prints the created backup path to stdout.
blocklist_db_backup() {
  local db_file="${1:-}"
  local backup_dir="${2:-}"
  local max_copies="${3:-30}"
  if [[ -z "$db_file" || -z "$backup_dir" ]]; then
    echo "Error: db_file and backup_dir are required" >&2
    return 1
  fi
  if ! [[ "$max_copies" =~ ^0*[1-9][0-9]*$ ]]; then
    echo "Error: max_copies must be a positive integer, got '$max_copies'" >&2
    return 1
  fi
  blocklist_db_require_exists "$db_file" || return 1

  mkdir -p "$backup_dir" || {
    echo "Error: Failed to create backup directory: $backup_dir" >&2
    return 1
  }

  local ts tmp_backup escaped_tmp
  ts=$(date -u +%Y%m%d_%H%M%S) || {
    echo "Error: Failed to compute backup timestamp" >&2
    return 1
  }
  tmp_backup=$(mktemp "$backup_dir/.blocklist_backup.XXXXXX") || {
    echo "Error: Failed to create temporary backup file" >&2
    return 1
  }
  escaped_tmp="${tmp_backup//\\/\\\\}"
  escaped_tmp="${escaped_tmp//\"/\\\"}"
  if ! printf '.backup "%s"\n' "$escaped_tmp" | _blocklist_db_exec "$db_file"; then
    rm -f "$tmp_backup"
    echo "Error: Failed to back up $db_file" >&2
    return 1
  fi

  local base="blocklist_${ts}"
  local candidate="$backup_dir/${base}.db"
  local attempt=1
  while ! ln "$tmp_backup" "$candidate" 2>/dev/null; do
    if [[ "$attempt" -gt 100 ]]; then
      rm -f "$tmp_backup"
      echo "Error: Failed to publish backup in $backup_dir" >&2
      return 1
    fi
    candidate="$backup_dir/${base}_${attempt}.db"
    attempt=$((attempt + 1))
  done
  rm -f "$tmp_backup"

  # Prune oldest backups beyond max_copies.
  local existing=()
  mapfile -t existing < <(
    find "$backup_dir" -maxdepth 1 -type f -name 'blocklist_*.db' -printf '%f\n' | sort -V
  )
  local count=${#existing[@]}
  if ((count > max_copies)); then
    local remove_count=$((count - max_copies))
    local i
    for ((i = 0; i < remove_count; i++)); do
      rm -f "$backup_dir/${existing[$i]}" || {
        echo "Warning: Failed to prune old database backup: ${existing[$i]}" >&2
      }
    done
  fi

  printf '%s\n' "$candidate"
}
