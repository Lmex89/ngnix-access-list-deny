#!/usr/bin/env bash
# lib/env.sh - .env loading and validation (no shell expansion)
# Sourced by every script in bin/.
# Does NOT pin PATH (that lives in lib/npm_client.sh).

# Default CONFIG_DIR, STATE_DIR and LOG_DIR (process environment only) to the
# repo root. An override must be an absolute path to an existing directory;
# STATE_DIR and LOG_DIR must also be writable.
# Usage: resolve_paths <repo_root>
resolve_paths() {
  local repo_root="$1" name value
  # Literal assignments so ShellCheck sees them in the calling scripts.
  CONFIG_DIR="${CONFIG_DIR:-$repo_root}"
  STATE_DIR="${STATE_DIR:-$repo_root}"
  LOG_DIR="${LOG_DIR:-$repo_root}"
  for name in CONFIG_DIR STATE_DIR LOG_DIR; do
    value="${!name}"
    if [[ "$value" != "$repo_root" ]]; then
      if [[ "$value" != /* || ! -d "$value" ]]; then
        echo "Error: $name must be an absolute path to an existing directory, got '$value'" >&2
        return 1
      fi
      if [[ "$name" != CONFIG_DIR && ! -w "$value" ]]; then
        echo "Error: $name is not writable: $value" >&2
        return 1
      fi
    fi
  done
}

# Load KEY=VALUE lines from a file without any shell expansion.
# Blank lines and comments are skipped; any other line returns 1.
load_env_file() {
  local env_file="$1"
  local line key value

  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"

    [[ "$line" =~ ^[[:space:]]*(#|$) ]] && continue

    # Reject anything that is not KEY=VALUE (stray text, "export KEY=..." prefix)
    if [[ ! "$line" =~ ^[[:space:]]*[A-Za-z_][A-Za-z0-9_]*[[:space:]]*= ]]; then
      echo "Error: Malformed line in $env_file: $line" >&2
      return 1
    fi

    key="${line%%=*}"
    value="${line#*=}"

    key="${key#${key%%[![:space:]]*}}"
    key="${key%${key##*[![:space:]]}}"
    value="${value#${value%%[![:space:]]*}}"
    value="${value%${value##*[![:space:]]}}"

    if [[ "$key" =~ ^(CONFIG|STATE|LOG)_DIR$ ]]; then
      echo "Error: $key cannot be set in $env_file; set it in the process environment" >&2
      return 1
    fi

    if [[ "$value" =~ ^\".*\"$ || "$value" =~ ^\'.*\'$ ]]; then
      value="${value:1:${#value}-2}"
    fi

    export "$key=$value"
  done <"$env_file"
}

# Exit 1 if any named variable is unset or empty.
# Usage: validate_env VAR [VAR...]
validate_env() {
  local var
  for var in "$@"; do
    if [[ -z "${!var:-}" ]]; then
      echo "Error: Required environment variable $var is not set" >&2
      return 1
    fi
  done
}

# Require <config_dir>/.env, load it, and validate the required variables.
# Usage: init_env <config_dir> VAR [VAR...]
init_env() {
  local config_dir="$1"
  shift
  local env_file="$config_dir/.env"

  if [[ ! -f "$env_file" ]]; then
    echo "Error: .env file not found at $env_file" >&2
    echo "Please copy .env.example to .env and fill in the values" >&2
    return 1
  fi

  load_env_file "$env_file" || return 1
  validate_env "$@"
}

# Log a message to the status log file with timestamp.
# Usage: log_status "message"
# Requires: STATUS_LOG environment variable to be set
log_status() {
  local message="$1"
  [[ -n "${STATUS_LOG:-}" ]] || return 0
  printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$message" >>"$STATUS_LOG"
}
