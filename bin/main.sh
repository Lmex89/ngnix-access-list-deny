#!/usr/bin/env bash
set -Eeuo pipefail
trap 'echo "ERROR: $(basename "$0") failed at line $LINENO" >&2' ERR

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

source "$REPO_ROOT/lib/npm_client.sh"
source "$REPO_ROOT/lib/env.sh"

# No options: ignoring one (e.g. --dry-run) would start a live run.
if (($#)); then
  echo "Usage: $(basename "$0")   (no options; preview with: ngnix.sh --dry-run)" >&2
  exit 1
fi

resolve_paths "$REPO_ROOT" || exit 1
export STATUS_LOG="$LOG_DIR/pipeline_status.log"

log_reader_script="$SCRIPT_DIR/logs_reader_access_list.sh"

# Support both names in case of typo in existing files.
if [[ -f "$SCRIPT_DIR/nignix.sh" ]]; then
  nginx_script="$SCRIPT_DIR/nignix.sh"
elif [[ -f "$SCRIPT_DIR/ngnix.sh" ]]; then
  nginx_script="$SCRIPT_DIR/ngnix.sh"
else
  echo "Could not find nignix.sh or ngnix.sh in $SCRIPT_DIR" >&2
  exit 1
fi

if [[ ! -f "$log_reader_script" ]]; then
  echo "Missing script: $log_reader_script" >&2
  log_status "ERROR: Missing logs_reader_access_list.sh"
  exit 1
fi

log_status "Starting pipeline"

if bash "$log_reader_script"; then
  log_status "SUCCESS: logs_reader_access_list.sh completed"
else
  log_status "ERROR: logs_reader_access_list.sh failed"
  exit 1
fi

if bash "$nginx_script"; then
  log_status "SUCCESS: $(basename "$nginx_script") completed"
else
  log_status "ERROR: $(basename "$nginx_script") failed"
  exit 1
fi

log_status "Pipeline completed successfully"
echo "Pipeline finished successfully. Status saved to $STATUS_LOG"
