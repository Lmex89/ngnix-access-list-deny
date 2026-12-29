#!/usr/bin/env bash
# lib/env.sh - .env loading and validation (no shell expansion)
# Sourced by ngnix.sh, rollback_access_list.sh, logs_reader_access_list.sh and
# revoke_ip.sh.
# Does NOT pin PATH (that lives in lib/npm_client.sh).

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

# Require <script_dir>/.env, load it, and validate the required variables.
# Usage: init_env <script_dir> VAR [VAR...]
init_env() {
  local script_dir="$1"
  shift
  local env_file="$script_dir/.env"

  if [[ ! -f "$env_file" ]]; then
    echo "Error: .env file not found at $env_file" >&2
    echo "Please copy .env.example to .env and fill in the values" >&2
    return 1
  fi

  load_env_file "$env_file"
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
