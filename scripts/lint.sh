#!/usr/bin/env bash
set -Eeuo pipefail
trap 'echo "ERROR: $(basename "$0") failed at line $LINENO" >&2' ERR

# Quality check command: syntax, lint, format, tests.
# Usage: bash scripts/lint.sh

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

# --- Find all shell files ---
mapfile -t sh_files < <(
  cd "$REPO_ROOT"
  find . -name '*.sh' -not -path './.git/*' -not -path './.agents/*' -not -path './.claude/*' | sort
)

if [[ ${#sh_files[@]} -eq 0 ]]; then
  echo "No shell files found" >&2
  exit 1
fi

# --- Check required tools ---
missing=()
for tool in shellcheck shfmt; do
  if ! command -v "$tool" &>/dev/null; then
    missing+=("$tool")
  fi
done

if [[ ${#missing[@]} -gt 0 ]]; then
  echo "Error: Missing required tools: ${missing[*]}" >&2
  echo "Install with: sudo apt install ${missing[*]}" >&2
  exit 1
fi

failed=0

# --- Step 1: bash -n syntax check ---
echo "==> bash -n (syntax check)"
for f in "${sh_files[@]}"; do
  if ! bash -n "$REPO_ROOT/$f"; then
    failed=1
  fi
done

# --- Step 2: shellcheck ---
echo "==> shellcheck --severity=warning"
if ! (cd "$REPO_ROOT" && shellcheck --severity=warning "${sh_files[@]}"); then
  failed=1
fi

# --- Step 3: shfmt diff ---
echo "==> shfmt -d -i 2 -bn -ci"
if ! (cd "$REPO_ROOT" && shfmt -d -i 2 -bn -ci "${sh_files[@]}"); then
  failed=1
fi

# --- Step 4: tests ---
echo "==> python3 -m unittest tests/test_access_list.py"
if ! (cd "$REPO_ROOT" && python3 -m unittest tests/test_access_list.py); then
  failed=1
fi

if [[ $failed -ne 0 ]]; then
  echo "FAIL: one or more checks failed" >&2
  exit 1
fi

echo "OK: all checks passed"
