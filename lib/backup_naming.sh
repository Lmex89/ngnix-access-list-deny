#!/usr/bin/env bash
# lib/backup_naming.sh — Single authority for backup naming, writing, and selection.
# Sourced by ngnix.sh and rollback_access_list.sh; logs_reader_access_list.sh and
# revoke_ip.sh source it for publish_backup (used by lib/blocklist_db.sh).
# Depends on lib/env.sh (log_status, used by _backup_error and
# snapshot_and_write_access_list): the caller must source it too.
# snapshot_and_write_access_list also calls put_access_list (lib/npm_client.sh).
#
# Naming scheme:
#   Apply backup:    access_list_<id>_YYYYMMDD_HHMMSS.json
#   Dry Run backup:  access_list_<id>_dry_run_YYYYMMDD_HHMMSS.json
#   Safety backup:   access_list_<id>_before_rollback_YYYYMMDD_HHMMSS.json
#   Any of them may end in _<seq> (before .json) when the same second is already taken.
#
# All inputs (backup_dir, access_list_id, etc.) are explicit function arguments;
# this module does not read ACCESS_LIST_ID or BACKUP_DIR globals and never calls exit.
#
# Every piece of the scheme (stem, tags, timestamp format) is defined
# once below; the writer and the selector both derive from these helpers.

# ---------------------------------------------------------------------------
# Scheme building blocks (private)
# ---------------------------------------------------------------------------

# Common filename stem: access_list_<id>
_backup_stem() {
  local access_list_id="${1:-}"
  if [[ -z "$access_list_id" ]]; then
    echo "ERROR: access_list_id is required" >&2
    return 1
  fi
  printf 'access_list_%s' "$access_list_id"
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
# Usage: apply_backup_name <access_list_id>
apply_backup_name() {
  local access_list_id="${1:-}" stem stamp
  stem=$(_backup_stem "$access_list_id") || return 1
  stamp=$(_backup_timestamp) || return 1
  printf '%s_%s.json' "$stem" "$stamp"
}

# Filename for a tagged backup stamped with the current time.
_tagged_backup_name() {
  local access_list_id="${1:-}" tag="${2:-}" stem stamp
  stem=$(_backup_stem "$access_list_id") || return 1
  stamp=$(_backup_timestamp) || return 1
  printf '%s_%s_%s.json' "$stem" "$tag" "$stamp"
}

# Filename for a before_rollback safety backup stamped with the current time.
# Usage: safety_backup_name <access_list_id>
safety_backup_name() {
  local access_list_id="${1:-}" tag
  tag=$(_backup_safety_tag) || return 1
  _tagged_backup_name "$access_list_id" "$tag"
}

# Filename for a dry_run backup stamped with the current time.
# Usage: dry_run_backup_name <access_list_id>
dry_run_backup_name() {
  local access_list_id="${1:-}" tag
  tag=$(_backup_dry_run_tag) || return 1
  _tagged_backup_name "$access_list_id" "$tag"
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
# Usage: backup_name_for_suffix <access_list_id> [suffix]
backup_name_for_suffix() {
  local access_list_id="${1:-}"
  local suffix="${2:-}"
  local dry_run_suffix safety_suffix
  dry_run_suffix=$(dry_run_backup_suffix) || return 1
  safety_suffix=$(safety_backup_suffix) || return 1

  case "$suffix" in
    "") apply_backup_name "$access_list_id" ;;
    "$dry_run_suffix") dry_run_backup_name "$access_list_id" ;;
    "$safety_suffix") safety_backup_name "$access_list_id" ;;
    *)
      echo "ERROR: unknown backup suffix '$suffix'" >&2
      return 1
      ;;
  esac
}

# ---------------------------------------------------------------------------
# Publication
# ---------------------------------------------------------------------------

# Move a finished temp file to <dir>/<base_name>, adding _<seq> (before the
# extension) while the name is taken, and print the final path. ln never
# overwrites and the file appears with its content complete.
# shortcut: needs hard links; revisit if BACKUP_DIR moves to a filesystem without.
publish_backup() {
  local tmp_file="$1" dir="$2" base_name="$3"
  local candidate="$dir/$base_name" seq=1
  until ln -T "$tmp_file" "$candidate" 2>/dev/null; do
    [[ -e "$candidate" ]] || return 1
    candidate="$dir/${base_name%.*}_$seq.${base_name##*.}"
    seq=$((seq + 1))
  done
  rm -f "$tmp_file" || {
    echo "WARNING: Failed to remove temporary backup file $tmp_file" >&2
    log_status "WARNING: Failed to remove temporary backup file $tmp_file"
  }
  printf '%s\n' "$candidate"
}

# ---------------------------------------------------------------------------
# Write backup
# ---------------------------------------------------------------------------
_backup_error() {
  echo "ERROR: $1" >&2
  log_status "ERROR: $1"
}

_require_backup_dir() {
  local backup_dir="${1:-}"
  if [[ -z "$backup_dir" ]]; then
    echo "ERROR: backup_dir is required" >&2
    return 1
  fi
}

# Usage: write_backup <backup_dir> <access_list_id> <json_content> [suffix]
# Returns: backup file path via stdout.
write_backup() {
  local backup_dir="${1:-}"
  local access_list_id="${2:-}"
  local json_content="${3:-}"
  local suffix="${4:-}"

  _require_backup_dir "$backup_dir" >/dev/null 2>&1 || {
    _backup_error "Failed to write backup: backup_dir is required"
    return 1
  }

  local backup_name
  backup_name=$(backup_name_for_suffix "$access_list_id" "$suffix") || {
    _backup_error "Failed to write backup: cannot build its name"
    return 1
  }

  if ! mkdir -p "$backup_dir"; then
    _backup_error "Failed to create backup directory $backup_dir"
    return 1
  fi

  # Fill a temp file first, then publish it, so a partial backup is never visible.
  # "=rw" turns mktemp's 0600 back into the umask default.
  local backup_file tmp_file=""
  if ! tmp_file=$(mktemp "$backup_dir/.${backup_name}.XXXXXX") \
    || ! printf '%s\n' "$json_content" | jq . >"$tmp_file" \
    || ! chmod "=rw" "$tmp_file" \
    || ! backup_file=$(publish_backup "$tmp_file" "$backup_dir" "$backup_name"); then
    [[ -z "$tmp_file" ]] || rm -f "$tmp_file"
    _backup_error "Failed to write backup $backup_dir/$backup_name"
    return 1
  fi
  echo "$backup_file"
}

# Snapshot current Access List state to a Backup, then PUT the new payload.
# Runs put_access_list in the current shell so callers keep BODY (Rollback).
#
# Usage: snapshot_and_write_access_list <backup_dir> <access_list_id>
#          <current_json> <suffix> <payload_json> <action> <out_backup_var>
#          [pending_marker]
snapshot_and_write_access_list() {
  local _sw_backup_dir="${1:-}"
  local _sw_access_list_id="${2:-}"
  local _sw_current_json="${3:-}"
  local _sw_suffix="${4:-}"
  local _sw_payload_json="${5:-}"
  local _sw_action="${6:-}"
  local _sw_out_backup_var="${7:-}"
  local _sw_pending_marker="${8:-}"

  if [[ -z "$_sw_out_backup_var" || ! "$_sw_out_backup_var" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
    _backup_error "Failed to snapshot and write: invalid output variable name"
    return 1
  fi
  if [[ -z "$_sw_action" ]]; then
    _backup_error "Failed to snapshot and write: action is required"
    return 1
  fi
  if ! declare -F put_access_list >/dev/null 2>&1; then
    _backup_error "Failed to snapshot and write: put_access_list is not defined"
    return 1
  fi

  local _sw_saved_backup
  _sw_saved_backup=$(write_backup "$_sw_backup_dir" "$_sw_access_list_id" "$_sw_current_json" "$_sw_suffix") || return 1
  printf -v "$_sw_out_backup_var" '%s' "$_sw_saved_backup"

  # NPM saves rules before reloading nginx, so a failed PUT can look applied on
  # the next GET; when provided, the marker forces a re-send until PUT succeeds.
  if [[ -n "$_sw_pending_marker" ]]; then
    if [[ -e "$_sw_pending_marker" ]]; then
      log_status "INFO: Retrying unfinished update of access list $_sw_access_list_id"
    fi
    : >"$_sw_pending_marker" || {
      _backup_error "Failed to create marker $_sw_pending_marker"
      return 1
    }
  fi

  put_access_list "$_sw_payload_json" "$_sw_action" "$_sw_access_list_id" || return 1

  if [[ -n "$_sw_pending_marker" ]]; then
    rm -f "$_sw_pending_marker" || {
      echo "WARNING: Failed to remove marker $_sw_pending_marker" >&2
      log_status "WARNING: Failed to remove marker $_sw_pending_marker"
    }
  fi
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
# Usage: select_newest_apply_backup <backup_dir> <access_list_id>
# Prints the full path of the newest file and returns 0.
# Returns 1 with a diagnostic on stderr when no Apply backup exists.
select_newest_apply_backup() {
  local backup_dir="${1:-}"
  local access_list_id="${2:-}"

  _require_backup_dir "$backup_dir" || return 1

  local stem safety_tag dry_run_tag
  stem=$(_backup_stem "$access_list_id") || return 1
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
  done < <(find "$backup_dir" -maxdepth 1 -type f -name '*.json' | sort)

  if [[ -z "$best_file" ]]; then
    echo "No backup files found for access list $access_list_id in $backup_dir" >&2
    return 1
  fi

  printf '%s\n' "$best_file"
}

# ---------------------------------------------------------------------------
# Resolve a user-supplied backup argument to a full path.
#
# Usage: resolve_backup_file <backup_dir> <access_list_id> [requested_file]
# Resolution order:
#   1. Explicit absolute/relative path that exists as a file → use it.
#   2. Bare filename found inside backup_dir                 → use it.
#   3. No argument                                           → newest Apply backup.
# ---------------------------------------------------------------------------
resolve_backup_file() {
  local backup_dir="${1:-}"
  local access_list_id="${2:-}"
  local requested_file="${3:-}"

  _require_backup_dir "$backup_dir" || return 1

  if [[ ! -d "$backup_dir" ]]; then
    echo "Backup directory not found: $backup_dir" >&2
    return 1
  fi

  if [[ -z "$requested_file" ]]; then
    select_newest_apply_backup "$backup_dir" "$access_list_id"
    return
  fi

  if [[ -f "$requested_file" ]]; then
    printf '%s\n' "$requested_file"
    return 0
  fi

  if [[ -f "$backup_dir/$requested_file" ]]; then
    printf '%s\n' "$backup_dir/$requested_file"
    return 0
  fi

  echo "Backup file not found: $requested_file" >&2
  return 1
}
