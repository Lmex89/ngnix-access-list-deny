#!/usr/bin/env bash
# lib/backup_naming.sh — Single authority for backup naming and selection.
#
# Naming scheme (BACKUP_DIR / ACCESS_LIST_ID are caller-provided globals):
#   Apply backup:   access_list_${ACCESS_LIST_ID}_YYYYMMDD_HHMMSS.json
#   Safety backup:  access_list_${ACCESS_LIST_ID}_before_rollback_YYYYMMDD_HHMMSS.json
#
# Caller contract (globals read by this module):
#   ACCESS_LIST_ID  — from .env
#   BACKUP_DIR      — directory where backups are stored
#
# This module is the naming authority: write_backup (lib/npm_client.sh) and
# rollback (bin/rollback_access_list.sh) both use it to generate filenames
# and to resolve which backup to restore.

# Globals are provided by the caller, not assigned here.
# shellcheck disable=SC2154

# ---------------------------------------------------------------------------
# Naming functions — return a filename (not a full path)
# ---------------------------------------------------------------------------

# Filename for an Apply backup stamped with the current time.
apply_backup_name() {
  printf 'access_list_%s_%s.json' "$ACCESS_LIST_ID" "$(date '+%Y%m%d_%H%M%S')"
}

# Filename for a before_rollback safety backup stamped with the current time.
safety_backup_name() {
  printf 'access_list_%s_before_rollback_%s.json' "$ACCESS_LIST_ID" "$(date '+%Y%m%d_%H%M%S')"
}

# ---------------------------------------------------------------------------
# Selection
# ---------------------------------------------------------------------------

# Pick the newest Apply backup by parsing the real YYYYMMDD_HHMMSS timestamp
# from each filename and comparing as integers.  Safety backups
# (*_before_rollback_*) are excluded from consideration.
#
# Prints the full path of the newest file and returns 0.
# Returns 1 with a diagnostic on stderr when no Apply backup exists.
select_newest_apply_backup() {
  local best_file best_ts
  best_file=""
  best_ts=0
  local f fname ts numeric_ts

  while IFS= read -r f; do
    fname="${f##*/}"
    # Match access_list_ID_YYYYMMDD_HHMMSS.json (apply backups only)
    if [[ "$fname" =~ ^access_list_${ACCESS_LIST_ID}_([0-9]{8})_([0-9]{6})\.json$ ]]; then
      numeric_ts="${BASH_REMATCH[1]}${BASH_REMATCH[2]}"
      if (( numeric_ts > best_ts )); then
        best_ts=$numeric_ts
        best_file="$f"
      fi
    fi
  done < <(find "$BACKUP_DIR" -maxdepth 1 -type f \
    -name "access_list_${ACCESS_LIST_ID}_*.json" \
    ! -name "access_list_${ACCESS_LIST_ID}_before_rollback_*.json")

  if [[ -z "$best_file" ]]; then
    echo "No backup files found for access list $ACCESS_LIST_ID in $BACKUP_DIR" >&2
    return 1
  fi

  printf '%s\n' "$best_file"
}

# ---------------------------------------------------------------------------
# Resolve a user-supplied backup argument to a full path.
#
# Resolution order:
#   1. Explicit absolute/relative path that exists as a file → use it.
#   2. Bare filename found inside BACKUP_DIR              → use it.
#   3. No argument                                        → newest Apply backup.
# ---------------------------------------------------------------------------
resolve_backup_file() {
  local requested_file="${1:-}"

  if [[ ! -d "$BACKUP_DIR" ]]; then
    echo "Backup directory not found: $BACKUP_DIR" >&2
    return 1
  fi

  if [[ -n "$requested_file" ]]; then
    if [[ -f "$requested_file" ]]; then
      printf '%s\n' "$requested_file"
      return 0
    fi

    if [[ -f "$BACKUP_DIR/$requested_file" ]]; then
      printf '%s\n' "$BACKUP_DIR/$requested_file"
      return 0
    fi

    echo "Backup file not found: $requested_file" >&2
    return 1
  fi

  select_newest_apply_backup
}
