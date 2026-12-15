#!/usr/bin/env bash
# lib/config_loader.sh - Shared configuration loader module
# Sourced directly by all three pipeline scripts
#
# Provides:
#   load_env_file <file>    - Parse .env with no shell expansion
#   validate_env <var>...   - Validate required vars are set
#   load_config <dir> <var>... - Convenience: check .env exists, load, validate

# ---------------------------------------------------------------------------
# Environment loading (no shell expansion)
# ---------------------------------------------------------------------------
load_env_file() {
  local env_file="$1"
  local line key value

  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"

    # Skip blank lines (empty or whitespace-only) and comments
    [[ "$line" =~ ^[[:space:]]*(#|$) ]] && continue

    # Reject malformed lines (non-blank, non-comment, but no valid KEY=VALUE pattern)
    if [[ ! "$line" =~ ^[[:space:]]*[A-Za-z_][A-Za-z0-9_]*[[:space:]]*= ]]; then
      echo "Error: Malformed line in $env_file: $line" >&2
      exit 1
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
  done < "$env_file"
}

# ---------------------------------------------------------------------------
# Environment validation
# ---------------------------------------------------------------------------
validate_env() {
  local var
  for var in "$@"; do
    if [[ -z "${!var:-}" ]]; then
      echo "Error: Required environment variable $var is not set" >&2
      exit 1
    fi
  done
}

# ---------------------------------------------------------------------------
# Convenience: load config with uniform error handling
# ---------------------------------------------------------------------------
# Usage: load_config <script_dir> <required_var>...
# Checks .env exists, loads it, validates required vars.
# Exits 1 (not return) on any failure: callers run under set -e, and a bad
# config must abort the script. Because of exit, the caller's ERR trap does not fire.
load_config() {
  local script_dir="$1"
  shift

  local env_file="$script_dir/.env"
  if [[ ! -f "$env_file" ]]; then
    echo "Error: .env file not found at $env_file" >&2
    echo "Please copy .env.example to .env and fill in the values" >&2
    exit 1
  fi

  load_env_file "$env_file"
  validate_env "$@"
}
