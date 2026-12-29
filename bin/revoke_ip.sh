#!/usr/bin/env bash
set -Eeuo pipefail
trap 'echo "ERROR: $(basename "$0") failed at line $LINENO" >&2' ERR

# ---------------------------------------------------------------------------
# Source shared modules
# ---------------------------------------------------------------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
source "$REPO_ROOT/lib/env.sh"
source "$REPO_ROOT/lib/backup_naming.sh"
source "$REPO_ROOT/lib/ipv4_validator.sh"
source "$REPO_ROOT/lib/blocklist_db.sh"

# ---------------------------------------------------------------------------
# Configurable paths (default to repository root)
# ---------------------------------------------------------------------------
STATE_DIR="${STATE_DIR:-$REPO_ROOT}"
LOG_DIR="${LOG_DIR:-$REPO_ROOT}"
DB_FILE=$(blocklist_db_path "$STATE_DIR")
DB_BACKUP_DIR=$(blocklist_db_backup_dir "$STATE_DIR")
STATUS_LOG="$LOG_DIR/pipeline_status.log"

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

  # 2 = already revoked: still an error, but retry a copy an earlier run missed.
  local revoke_rc=0
  blocklist_db_revoke "$DB_FILE" "$ip" "$revoked_at" || revoke_rc=$?
  if ((revoke_rc != 0 && revoke_rc != 2)); then
    exit 1
  fi

  # Report before backing up: the revocation is committed whatever happens next.
  if ((revoke_rc == 0)); then
    echo "Revoked $ip at $revoked_at"
    log_status "INFO: Revoked IP $ip in blocklist.db"
  fi
  echo "Reminder: complete the Unblock by deleting the Deny Rule for $ip in the Nginx Proxy Manager UI."

  local backup_file
  backup_file=$(blocklist_db_backup_if_stale "$DB_FILE" "$DB_BACKUP_DIR") || {
    local failure="Revocation of $ip IS in effect, but the database backup failed; the next Scrape or a rerun retries it"
    echo "Error: $failure" >&2
    log_status "ERROR: $failure"
    exit 1
  }
  if [[ -n "$backup_file" ]]; then
    echo "Database backup saved to $backup_file"
    log_status "INFO: Database backup saved to $backup_file"
  fi
  exit "$((revoke_rc == 0 ? 0 : 1))"
}

main "$@"
