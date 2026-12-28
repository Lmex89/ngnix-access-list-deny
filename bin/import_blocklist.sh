#!/usr/bin/env bash
set -Eeuo pipefail
trap 'echo "ERROR: $(basename "$0") failed at line $LINENO" >&2' ERR

# ---------------------------------------------------------------------------
# Source shared modules
# ---------------------------------------------------------------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
source "$REPO_ROOT/lib/ipv4_validator.sh"
source "$REPO_ROOT/lib/blocklist.sh"
source "$REPO_ROOT/lib/blocklist_db.sh"

# ---------------------------------------------------------------------------
# Fixed paths at repository root
# ---------------------------------------------------------------------------
DB_FILE="$REPO_ROOT/blocklist.db"
DEFAULT_SOURCE_FILE="$REPO_ROOT/client_ips.txt"

print_usage() {
  echo "Usage: $(basename "$0") [source_file]"
  echo "One-time import of Client IPs from source_file (default: client_ips.txt) into blocklist.db."
  echo "Refuses to run if blocklist.db already exists."
}

main() {
  if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
    print_usage
    exit 0
  fi
  if [[ $# -gt 1 ]]; then
    print_usage >&2
    exit 1
  fi

  local source_file="${1:-$DEFAULT_SOURCE_FILE}"

  if ! command -v sqlite3 >/dev/null 2>&1; then
    echo "Error: Missing required command: sqlite3" >&2
    exit 1
  fi

  if [[ -e "$DB_FILE" ]]; then
    echo "Error: Blocklist database already exists at $DB_FILE; refusing to overwrite." >&2
    exit 1
  fi

  if [[ ! -f "$source_file" || ! -r "$source_file" ]]; then
    echo "Error: Source blocklist file not found or unreadable: $source_file" >&2
    exit 1
  fi

  local tmp_dir tmp_db valid_ips_file malformed_file
  tmp_dir=$(mktemp -d) || {
    echo "Error: Failed to create temporary directory" >&2
    exit 1
  }
  tmp_db=$(mktemp "$DB_FILE.import.XXXXXX") || {
    rm -rf "$tmp_dir"
    echo "Error: Failed to create temporary database file" >&2
    exit 1
  }
  # Ensure interrupted or failed imports leave no partial database or temp files.
  # shellcheck disable=SC2064
  trap "rm -rf '$tmp_dir' '$tmp_db' '$tmp_db-journal' '$tmp_db-wal' '$tmp_db-shm'" EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM

  valid_ips_file="$tmp_dir/valid_ips.txt"
  malformed_file="$tmp_dir/malformed.txt"

  read_blocklist "$source_file" "$valid_ips_file" "$malformed_file" || exit 1

  local malformed_count=0 malformed escaped
  if [[ -s "$malformed_file" ]]; then
    malformed_count=$(wc -l <"$malformed_file")
    while IFS= read -r malformed || [[ -n "$malformed" ]]; do
      escaped="${malformed//$'\r'/\\r}"
      echo "WARNING: Rejecting malformed line in $source_file: '$escaped'" >&2
    done <"$malformed_file"
  fi

  local valid_count=0 unique_valid_count=0
  if [[ -s "$valid_ips_file" ]]; then
    valid_count=$(wc -l <"$valid_ips_file")
    unique_valid_count=$(sort -u "$valid_ips_file" | wc -l)
  fi

  blocklist_db_init_schema "$tmp_db" || exit 1

  local imported_count
  imported_count=$(blocklist_db_import_valid_ips "$tmp_db" "$valid_ips_file") || exit 1

  if [[ "$imported_count" -ne "$unique_valid_count" ]]; then
    echo "Error: Imported row count ($imported_count) does not match unique valid IP count ($unique_valid_count)" >&2
    exit 1
  fi

  # Atomic no-clobber publish on the same filesystem.
  if ! ln "$tmp_db" "$DB_FILE"; then
    echo "Error: Failed to publish database to $DB_FILE (it may have been created concurrently)" >&2
    exit 1
  fi
  rm -f "$tmp_db"

  echo "Valid lines: $valid_count"
  echo "Unique valid IPs: $unique_valid_count"
  echo "Malformed lines: $malformed_count"
  echo "Imported rows: $imported_count"
  echo "Database created: $DB_FILE"
}

main "$@"
