#!/usr/bin/env bash
# lib/backup_naming.sh — Single authority for backup naming and selection.
# Sourced by ngnix.sh and rollback_access_list.sh.
# Depends on nothing; lib/npm_client.sh (write_backup) depends on this module,
# so callers must source it before using write_backup.
#
# Naming scheme (BACKUP_DIR / ACCESS_LIST_ID are caller-provided globals):
#   Apply backup:    access_list_${ACCESS_LIST_ID}_YYYYMMDD_HHMMSS.json
#   Dry Run backup:  access_list_${ACCESS_LIST_ID}_dry_run_YYYYMMDD_HHMMSS.json
#   Safety backup:   access_list_${ACCESS_LIST_ID}_before_rollback_YYYYMMDD_HHMMSS.json
#   Any of them may end in _<seq> (before .json) when the same second is already taken.
#
# Caller contract (globals read by this module):
#   ACCESS_LIST_ID  — from .env
#   BACKUP_DIR      — directory where backups are stored
#
# Every piece of the scheme (stem, tags, timestamp format) is defined
# once below; the writer and the selector both derive from these helpers.

# BACKUP_DIR is provided by the caller, not assigned here.
# shellcheck disable=SC2154

# ---------------------------------------------------------------------------
# Scheme building blocks (private)
# ---------------------------------------------------------------------------

# Common filename stem: access_list_<id>
_backup_stem() {
  printf 'access_list_%s' "${ACCESS_LIST_ID:?ACCESS_LIST_ID is not set}"
}

# Tag that marks a safety backup.
_backup_safety_tag() {
  printf 'before_rollback'
}

# Tag that marks a Dry Run backup.
_backup_dry_run_tag() {
  printf 'dry_run'
}

# Current timestamp in the scheme's format.
_backup_timestamp() {
  date '+%Y%m%d_%H%M%S'
}

# ---------------------------------------------------------------------------
# Naming functions — return a filename (not a full path)
# ---------------------------------------------------------------------------

# Filename for an Apply backup stamped with the current time.
apply_backup_name() {
  local stem stamp
  stem=$(_backup_stem) || return 1
  stamp=$(_backup_timestamp) || return 1
  printf '%s_%s.json' "$stem" "$stamp"
}

# Filename for a tagged backup stamped with the current time.
_tagged_backup_name() {
  local tag="$1" stem stamp
  stem=$(_backup_stem) || return 1
  stamp=$(_backup_timestamp) || return 1
  printf '%s_%s_%s.json' "$stem" "$tag" "$stamp"
}

# Filename for a before_rollback safety backup stamped with the current time.
safety_backup_name() {
  local tag
  tag=$(_backup_safety_tag) || return 1
  _tagged_backup_name "$tag"
}

# Filename for a dry_run backup stamped with the current time.
dry_run_backup_name() {
  local tag
  tag=$(_backup_dry_run_tag) || return 1
  _tagged_backup_name "$tag"
}

# Suffix for a safety backup (passed to write_backup / backup_name_for_suffix).
safety_backup_suffix() {
  local tag
  tag=$(_backup_safety_tag) || return 1
  printf '_%s' "$tag"
}

# Suffix for a Dry Run backup (passed to write_backup / backup_name_for_suffix).
dry_run_backup_suffix() {
  local tag
  tag=$(_backup_dry_run_tag) || return 1
  printf '_%s' "$tag"
}

# Filename for a backup identified by suffix: "" (Apply), "_dry_run", or
# "_before_rollback".  Unknown suffixes print an error to stderr and return 1.
backup_name_for_suffix() {
  local suffix="${1:-}"
  local dry_run_suffix safety_suffix
  dry_run_suffix=$(dry_run_backup_suffix) || return 1
  safety_suffix=$(safety_backup_suffix) || return 1

  case "$suffix" in
    "") apply_backup_name ;;
    "$dry_run_suffix") dry_run_backup_name ;;
    "$safety_suffix") safety_backup_name ;;
    *)
      echo "ERROR: unknown backup suffix '$suffix'" >&2
      return 1
      ;;
  esac
}

# ---------------------------------------------------------------------------
# Publication
# ---------------------------------------------------------------------------

# Move a finished temp file to <dir>/<base_name>, adding _<seq> while the name
# is taken, and print the final path. ln never overwrites and the file appears
# with its content complete.
# shortcut: needs hard links; revisit if BACKUP_DIR moves to a filesystem without.
publish_backup() {
  local tmp_file="$1" dir="$2" base_name="$3"
  local candidate="$dir/$base_name" seq=1
  until ln -T "$tmp_file" "$candidate" 2>/dev/null; do
    [[ -e "$candidate" ]] || return 1
    candidate="$dir/${base_name%.json}_$seq.json"
    seq=$((seq + 1))
  done
  rm -f "$tmp_file"
  printf '%s\n' "$candidate"
}

# ---------------------------------------------------------------------------
# Selection
# ---------------------------------------------------------------------------

# Pick the newest Apply backup by parsing the real YYYYMMDD_HHMMSS timestamp
# from each filename and comparing as integers (with optional _<seq> suffix
# tie-breaking same-second backups).  Safety and Dry Run backups never match
# the Apply pattern, so they are excluded.
#
# Files that look like backups for this access list but fit none of the
# naming patterns are reported on stderr and ignored.
#
# Prints the full path of the newest file and returns 0.
# Returns 1 with a diagnostic on stderr when no Apply backup exists.
select_newest_apply_backup() {
  local stem safety_tag dry_run_tag
  stem=$(_backup_stem) || return 1
  safety_tag=$(_backup_safety_tag) || return 1
  dry_run_tag=$(_backup_dry_run_tag) || return 1

  local best_file="" best_ts=0 best_seq=-1
  local path name numeric_ts numeric_seq

  while IFS= read -r path; do
    name="${path##*/}"
    # Quoted parts of a =~ pattern match literally, so an ID with regex
    # metacharacters cannot change the match.
    if [[ "$name" =~ ^"$stem"_([0-9]{8})_([0-9]{6})(_([0-9]+))?\.json$ ]]; then
      numeric_ts="${BASH_REMATCH[1]}${BASH_REMATCH[2]}"
      numeric_seq="${BASH_REMATCH[4]:-0}"
      # 10# forces base 10 so a leading zero is never read as octal.
      if ((10#$numeric_ts > best_ts || (10#$numeric_ts == best_ts && 10#$numeric_seq > best_seq))); then
        best_ts=$((10#$numeric_ts))
        best_seq=$((10#$numeric_seq))
        best_file="$path"
      fi
    elif [[ "$name" =~ ^"$stem"_("$safety_tag"|"$dry_run_tag")_[0-9]{8}_[0-9]{6}(_[0-9]+)?\.json$ ]]; then
      : # safety and Dry Run backups: never selected by default
    elif [[ "$name" == "$stem"_* ]]; then
      echo "Warning: ignoring backup with unrecognised name: $name" >&2
    fi
  done < <(find "$BACKUP_DIR" -maxdepth 1 -type f -name '*.json' | sort)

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

  if [[ -z "$requested_file" ]]; then
    select_newest_apply_backup
    return
  fi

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
}
