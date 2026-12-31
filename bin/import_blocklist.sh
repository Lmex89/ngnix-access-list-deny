#!/usr/bin/env bash
set -Eeuo pipefail
trap 'echo "ERROR: $(basename "$0") failed at line $LINENO" >&2' ERR

# ---------------------------------------------------------------------------
# Source shared modules
# ---------------------------------------------------------------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
source "$REPO_ROOT/lib/env.sh"
source "$REPO_ROOT/lib/blocklist_db.sh"

# ---------------------------------------------------------------------------
# Configurable state path (defaults to repository root)
# ---------------------------------------------------------------------------
resolve_paths "$REPO_ROOT" || exit 1
DB_FILE=$(blocklist_db_path "$STATE_DIR")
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
  local counts_file
  counts_file=$(mktemp) || {
    echo "Error: Failed to create temporary counts file" >&2
    exit 1
  }
  # Ensure interrupted or failed imports leave no partial database or temp files.
  # shellcheck disable=SC2064
  trap "rm -f $(printf '%q' "$counts_file"); blocklist_db_import_cleanup" EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM

  # Redirect instead of $(...) so the import runs in this shell and INT/TERM
  # traps run before publication.
  blocklist_db_import_file "$DB_FILE" "$source_file" >"$counts_file" || exit 1

  local valid_count unique_valid_count malformed_count imported_count
  read -r valid_count unique_valid_count malformed_count imported_count <"$counts_file" || {
    echo "Error: Failed to read import summary counts" >&2
    exit 1
  }

  echo "Valid lines: $valid_count"
  echo "Unique valid IPs: $unique_valid_count"
  echo "Malformed lines: $malformed_count"
  echo "Imported rows: $imported_count"
  echo "Database created: $DB_FILE"
}

main "$@"
