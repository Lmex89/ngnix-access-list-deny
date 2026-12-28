#!/usr/bin/env bash
set -Eeuo pipefail
trap 'echo "ERROR: $(basename "$0") failed at line $LINENO" >&2' ERR

# ---------------------------------------------------------------------------
# Source shared modules
# ---------------------------------------------------------------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
source "$REPO_ROOT/lib/env.sh"
source "$REPO_ROOT/lib/ipv4_validator.sh"
source "$REPO_ROOT/lib/blocklist_db.sh"

# ---------------------------------------------------------------------------
# Fixed paths at repository root
# ---------------------------------------------------------------------------
DB_FILE="$REPO_ROOT/blocklist.db"
DB_BACKUP_DIR="$REPO_ROOT/blocklist_backups"
STATUS_LOG="$REPO_ROOT/pipeline_status.log"

print_usage() {
  echo "Usage: $(basename "$0") <ipv4>"
  echo "Mark a Client IP as revoked in blocklist.db and save a database backup."
  echo "After revoking, manually delete the Deny Rule in the Nginx Proxy Manager UI."
}

main() {
  if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
    print_usage
    exit 0
  fi
  if [[ $# -ne 1 ]]; then
    print_usage >&2
    exit 1
  fi

  local ip="$1"

  local revoked_at
  revoked_at=$(date -u +%Y-%m-%dT%H:%M:%SZ) || {
    echo "Error: Failed to compute UTC timestamp" >&2
    exit 1
  }

  blocklist_db_revoke "$DB_FILE" "$ip" "$revoked_at" || exit 1

  local backup_file
  backup_file=$(blocklist_db_backup "$DB_FILE" "$DB_BACKUP_DIR") || exit 1

  log_status "INFO: Revoked IP $ip in blocklist.db (backup: $backup_file)"
  echo "Revoked $ip at $revoked_at"
  echo "Database backup saved to $backup_file"
  echo "Reminder: complete the Unblock by deleting the Deny Rule for $ip in the Nginx Proxy Manager UI."
}

main "$@"
