#!/usr/bin/env bash
# lib/blocklist_db.sh - Single owner of SQLite Blocklist access
# Sourced by import_blocklist.sh, revoke_ip.sh, logs_reader_access_list.sh, and ngnix.sh.
#
# Table: blocklist (ip PRIMARY KEY, created_at, first_log_line, revoked_at)
# All timestamps are UTC ISO-8601 (empty for imported entries / while active).
# All SQL is fed over stdin with a busy timeout (.timeout 5000) and .bail on.
# Dependencies: self-contained for IPv4 validation and SQLite backup
# publication; backup cleanup warnings also call log_status from lib/env.sh
# when defined and STATUS_LOG is set.
# Never calls exit.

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

# Locations under the given state directory (repo root by default).
blocklist_db_path() {
  printf '%s/blocklist.db' "$1"
}

blocklist_db_backup_dir() {
  printf '%s/blocklist_backups' "$1"
}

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
  {
    printf '.bail on\n'
    printf '.timeout 5000\n'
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

# INSERT OR IGNORE every row of <rows_file> in one transaction, then print the
# result of <count_sql>. Rows are "<ip>\t<first_log_line>" when <created_at> is
# set, and bare IPs (imported entries, no metadata) when it is empty.
# <action> (import|insert) only words the error messages.
_blocklist_db_insert_rows() {
  local db_file="$1" rows_file="$2" created_at="$3" count_sql="$4" action="$5"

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
      ip="$entry"
      log_line=""
      if [[ -n "$created_at" ]]; then
        ip="${entry%%$'\t'*}"
        log_line="${entry#*$'\t'}"
      fi
      if ! validate_ipv4 "$ip"; then
        echo "Error: Refusing to $action invalid IPv4 address: $ip" >&2
        rm -f "$sql_file"
        return 1
      fi
      escaped_ip=$(_blocklist_db_sql_escape "$ip")
      escaped_line=$(_blocklist_db_sql_escape "$log_line")
      printf "INSERT OR IGNORE INTO blocklist (ip, created_at, first_log_line, revoked_at) VALUES ('%s', '%s', '%s', '');\n" \
        "$escaped_ip" "$escaped_ts" "$escaped_line"
    done <"$rows_file"
    printf 'COMMIT;\n'
    printf '%s\n' "$count_sql"
  } >"$sql_file" || {
    rm -f "$sql_file"
    echo "Error: Failed to prepare $action SQL" >&2
    return 1
  }

  local count rc=0
  count=$(_blocklist_db_exec "$db_file" <"$sql_file") || rc=$?
  rm -f "$sql_file"
  [[ "$rc" -eq 0 ]] || return 1
  printf '%s\n' "$count"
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

  _blocklist_db_insert_rows "$db_file" "$valid_ips_file" "" \
    'SELECT COUNT(*) FROM blocklist;' import || {
    echo "Error: Failed to import IPs into $db_file" >&2
    return 1
  }
}

# Remove any temporary staging files and SQLite sidecars registered by an
# active blocklist_db_import_file call. Safe to call repeatedly or when idle.
blocklist_db_import_cleanup() {
  if [[ -n "${_BLOCKLIST_DB_IMPORT_TEMP_FILES+x}" ]]; then
    rm -f "${_BLOCKLIST_DB_IMPORT_TEMP_FILES[@]}"
    unset _BLOCKLIST_DB_IMPORT_TEMP_FILES
  fi
}

# Atomically import Client IPs from <source_file> into a new SQLite database
# at <db_file> (one-time import).
# Refuses to overwrite an existing database or read a missing/unreadable file.
# Single-pass parse: skips blank lines silently, validates each line once with
# validate_ipv4, warns to stderr for malformed lines (escaping CR as \r),
# deduplicates valid IPs, creates the schema and inserts rows with empty
# metadata in one transaction, verifies counts, and publishes via no-clobber
# hard link.
# Prints "<valid_count> <unique_valid_count> <malformed_count> <imported_count>"
# to stdout. Callers handling INT/TERM should invoke blocklist_db_import_cleanup
# from their EXIT trap and avoid running this inside a command substitution.
# Never calls exit.
blocklist_db_import_file() {
  local db_file="${1:-}"
  local source_file="${2:-}"
  if [[ -z "$db_file" || -z "$source_file" ]]; then
    echo "Error: db_file and source_file are required" >&2
    return 1
  fi
  if ! command -v sqlite3 >/dev/null 2>&1; then
    echo "Error: Missing required command: sqlite3" >&2
    return 1
  fi
  if [[ -e "$db_file" ]]; then
    echo "Error: Blocklist database already exists at $db_file; refusing to overwrite." >&2
    return 1
  fi
  if [[ ! -f "$source_file" || ! -r "$source_file" ]]; then
    echo "Error: Source blocklist file not found or unreadable: $source_file" >&2
    return 1
  fi

  local tmp_db tmp_sql
  tmp_db=$(mktemp "$db_file.import.XXXXXX") || {
    echo "Error: Failed to create temporary database file" >&2
    return 1
  }
  _BLOCKLIST_DB_IMPORT_TEMP_FILES=(
    "$tmp_db"
    "$tmp_db-journal"
    "$tmp_db-wal"
    "$tmp_db-shm"
  )
  tmp_sql=$(mktemp) || {
    blocklist_db_import_cleanup
    echo "Error: Failed to create temporary SQL file" >&2
    return 1
  }
  _BLOCKLIST_DB_IMPORT_TEMP_FILES+=("$tmp_sql")

  local valid_count=0 unique_valid_count=0 malformed_count=0
  local line escaped
  declare -A seen_ips=()
  {
    printf 'BEGIN IMMEDIATE;\n'
    printf 'CREATE TABLE blocklist (\n'
    printf '  ip TEXT PRIMARY KEY,\n'
    printf "  created_at TEXT NOT NULL DEFAULT '',\n"
    printf "  first_log_line TEXT NOT NULL DEFAULT '',\n"
    printf "  revoked_at TEXT NOT NULL DEFAULT ''\n"
    printf ');\n'
    while IFS= read -r line || [[ -n "$line" ]]; do
      [[ -z "$line" ]] && continue
      if validate_ipv4 "$line"; then
        valid_count=$((valid_count + 1))
        if [[ -z "${seen_ips[$line]+x}" ]]; then
          seen_ips["$line"]=1
          unique_valid_count=$((unique_valid_count + 1))
          # validate_ipv4 guarantees digits and dots only (no quotes to escape).
          printf "INSERT OR IGNORE INTO blocklist (ip, created_at, first_log_line, revoked_at) VALUES ('%s', '', '', '');\n" \
            "$line"
        fi
      else
        malformed_count=$((malformed_count + 1))
        escaped="${line//$'\r'/\\r}"
        echo "WARNING: Rejecting malformed line in $source_file: '$escaped'" >&2
      fi
    done <"$source_file"
    printf 'COMMIT;\n'
    printf 'SELECT COUNT(*) FROM blocklist;\n'
  } >"$tmp_sql" || {
    blocklist_db_import_cleanup
    echo "Error: Failed to prepare import SQL" >&2
    return 1
  }

  local imported_count rc=0
  imported_count=$(_blocklist_db_exec "$tmp_db" <"$tmp_sql") || rc=$?
  if [[ "$rc" -ne 0 ]]; then
    blocklist_db_import_cleanup
    echo "Error: Failed to import IPs into $db_file" >&2
    return 1
  fi

  if [[ "$imported_count" != "$unique_valid_count" ]]; then
    blocklist_db_import_cleanup
    echo "Error: Imported row count ($imported_count) does not match unique valid IP count ($unique_valid_count)" >&2
    return 1
  fi

  # Atomic no-clobber publish on the same filesystem.
  if ! ln -T "$tmp_db" "$db_file"; then
    blocklist_db_import_cleanup
    echo "Error: Failed to publish database to $db_file (it may have been created concurrently)" >&2
    return 1
  fi
  blocklist_db_import_cleanup

  printf '%d %d %d %d\n' "$valid_count" "$unique_valid_count" "$malformed_count" "$imported_count"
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

  _blocklist_db_insert_rows "$db_file" "$entries_file" "$created_at" \
    'SELECT total_changes();' insert || {
    echo "Error: Failed to insert entries into $db_file" >&2
    return 1
  }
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

# Read active (non-revoked) Client IPs from <db_file>, validate each with
# validate_ipv4, write only valid IPs to <valid_ips_file>, and report any
# Malformed Lines on stderr (and via optional <log_function>, with \r escaped
# visibly as \r). Never modifies or deletes rows (ADR-0001), and never creates
# <db_file>. Prints the number of rejected malformed lines to stdout.
# Usage: blocklist_db_read_active <db_file> <valid_ips_file> [log_function]
blocklist_db_read_active() {
  local db_file="${1:-}"
  local valid_ips_file="${2:-}"
  local log_fn="${3:-}"
  if [[ -z "$db_file" || -z "$valid_ips_file" ]]; then
    echo "Error: db_file and valid_ips_file are required" >&2
    return 1
  fi
  if ! blocklist_db_require_exists "$db_file"; then
    [[ -z "$log_fn" ]] || "$log_fn" "ERROR: Blocklist database not found or unreadable at $db_file"
    return 1
  fi

  local raw_file
  raw_file=$(mktemp) || {
    echo "Error: Failed to create temporary file" >&2
    [[ -z "$log_fn" ]] || "$log_fn" "ERROR: Failed to create temporary file"
    return 1
  }

  if ! blocklist_db_list_active "$db_file" >"$raw_file"; then
    rm -f "$raw_file"
    [[ -z "$log_fn" ]] || "$log_fn" "ERROR: Failed to read active IPs from $db_file"
    return 1
  fi

  local line
  local -a malformed_lines=()
  {
    while IFS= read -r line || [[ -n "$line" ]]; do
      [[ -z "$line" ]] && continue
      if validate_ipv4 "$line"; then
        printf '%s\n' "$line"
      else
        malformed_lines+=("$line")
      fi
    done <"$raw_file"
  } >"$valid_ips_file" || {
    rm -f "$raw_file"
    echo "Error: Failed to write valid IPs file: $valid_ips_file" >&2
    [[ -z "$log_fn" ]] || "$log_fn" "ERROR: Failed to write valid IPs file: $valid_ips_file"
    return 1
  }
  rm -f "$raw_file"

  local count=${#malformed_lines[@]}
  if ((count > 0)); then
    [[ -z "$log_fn" ]] || "$log_fn" "WARNING: ${count} malformed line(s) rejected in $db_file"
    local malformed escaped
    for malformed in "${malformed_lines[@]}"; do
      escaped="${malformed//$'\r'/\\r}"
      echo "WARNING: Rejecting malformed line in $db_file: '$escaped'" >&2
      [[ -z "$log_fn" ]] || "$log_fn" "WARNING: Rejected malformed line: '$escaped'"
    done
  fi

  printf '%s\n' "$count"
}

# Soft-revoke one active Client IP by setting revoked_at to a UTC timestamp.
# Fails cleanly for invalid IPv4, missing DB, unknown IP, or already-revoked IP.
# Returns 0 on success, 2 if already revoked, 1 on any other failure.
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
      return 2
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

# Move a finished temp file to <dir>/<base_name>, adding _<seq> (before the
# extension) while the name is taken, and print the final path. ln never
# overwrites and the file appears with its content complete.
# shortcut: needs hard links; revisit if backup_dir moves to a filesystem without.
_blocklist_db_publish_backup() {
  local tmp_file="$1" dir="$2" base_name="$3"
  local candidate="$dir/$base_name" seq=1
  until ln -T "$tmp_file" "$candidate" 2>/dev/null; do
    [[ -e "$candidate" ]] || return 1
    candidate="$dir/${base_name%.*}_$seq.${base_name##*.}"
    seq=$((seq + 1))
  done
  rm -f "$tmp_file" || {
    local warning="WARNING: Failed to remove temporary backup file $tmp_file"
    echo "$warning" >&2
    if declare -F log_status >/dev/null && [[ -n "${STATUS_LOG:-}" ]]; then
      log_status "$warning"
    fi
  }
  printf '%s\n' "$candidate"
}

# Create a consistent online backup of <db_file> inside <backup_dir>, keeping
# only the most recent 30 copies.
# Prints the created backup path to stdout.
blocklist_db_backup() {
  local db_file="${1:-}"
  local backup_dir="${2:-}"
  local max_copies=30
  if [[ -z "$db_file" || -z "$backup_dir" ]]; then
    echo "Error: db_file and backup_dir are required" >&2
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

  local candidate
  candidate=$(_blocklist_db_publish_backup "$tmp_backup" "$backup_dir" "blocklist_${ts}.db") || {
    rm -f "$tmp_backup"
    echo "Error: Failed to publish backup in $backup_dir" >&2
    return 1
  }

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

# Back up <db_file> unless a copy in <backup_dir> is already at least as new, so
# a failed or interrupted backup is retried by the next caller.
# Prints the new backup path, or nothing when no backup was needed.
# shortcut: compares mtimes, so a commit landing while another process finishes
# a copy is only picked up after the next change; lock both if that matters.
blocklist_db_backup_if_stale() {
  local db_file="${1:-}"
  local backup_dir="${2:-}"
  if [[ -z "$db_file" || -z "$backup_dir" ]]; then
    echo "Error: db_file and backup_dir are required" >&2
    return 1
  fi
  blocklist_db_require_exists "$db_file" || return 1

  local copy
  # An unmatched glob stays literal and counts as older than the database.
  for copy in "$backup_dir"/blocklist_*.db; do
    [[ "$db_file" -nt "$copy" ]] || return 0
  done
  blocklist_db_backup "$db_file" "$backup_dir"
}
