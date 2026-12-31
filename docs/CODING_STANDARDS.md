# Coding Standards

This document defines the coding standards for bash scripts in this project.

## Editor Configuration

All shell scripts follow the style defined in `.editorconfig`:
- 2-space indentation
- LF line endings
- UTF-8 encoding

Tools like `shfmt` and editors that support EditorConfig will apply this automatically.

## ShellCheck

All scripts must pass `shellcheck --severity=warning`. Configuration is in `.shellcheckrc`:
- `source-path=SCRIPTDIR`: resolves `source` directives relative to the script
- `external-sources=true`: follows sources to external files
- Enabled checks: `quote-safe-variables`, `check-unassigned-uppercase`

## Script Header

Every executable script must start with:

```bash
#!/usr/bin/env bash
set -Eeuo pipefail
trap 'echo "ERROR: $(basename "$0") failed at line $LINENO" >&2' ERR
```

This ensures:
- `-E`: ERR trap is inherited by shell functions
- `-e`: exit on error
- `-u`: treat unset variables as errors
- `-o pipefail`: pipeline fails if any command fails
- ERR trap: logs the script name and line number on failure

## Naming Conventions

- **Function-local variables**: `snake_case`, declared with `local` (e.g., `backup_file`)
- **Script-level and global variables**: `UPPER_CASE` (e.g., `SCRIPT_DIR`, `REPO_ROOT`, `STATUS_LOG`, `NPM_URL`). This covers paths, config and anything shared with sourced modules.
- **Functions**: `snake_case` (e.g., `log_status`, `validate_env`)
- **Script names**: `snake_case.sh` (e.g., `main.sh`, `ngnix.sh`)

## Quoting

Always quote variable expansions unless you explicitly need word splitting:

```bash
# Good
echo "$variable"
cp "$source" "$destination"

# Bad (word splitting and globbing)
echo $variable
cp $source $destination
```

Exception: arithmetic contexts don't need quotes: `(( count > 0 ))`.

## Error Handling

- Use `set -Eeuo pipefail` (see Script Header)
- Use `return 1` in functions to signal failure
- Use `exit 1` in main script body to abort
- Log errors to stderr: `echo "Error: ..." >&2`
- The ERR trap logs the script name and line number automatically

## Local Variables

Declare function-local variables with `local`:

```bash
my_function() {
  local result
  result=$(some_command)
  echo "$result"
}
```

Declare and assign separately to avoid masking return values:

```bash
# Good
local result
result=$(some_command) || return 1

# Bad (masks exit code)
local result=$(some_command)
```

## Exit vs Return

- **Functions**: use `return 1` to signal failure
- **Main script**: use `exit 1` to abort execution
- Never use `exit` in a sourced module (it terminates the parent shell)

## Shared Modules

Shared modules live in `lib/` and are sourced by scripts:

```bash
source "$REPO_ROOT/lib/env.sh"
source "$REPO_ROOT/lib/npm_client.sh"
```

Modules must:
- Be idempotent (safe to source multiple times)
- Not call `exit` (use `return` instead)
- Define functions, not execute code at source time. Only exception: `lib/npm_client.sh` pins `PATH` for cron and resets its private `_NPM_TOKEN`.
- Prefer explicit function arguments for module inputs (e.g. `lib/npm_client.sh` Access List operations, `lib/blocklist_db.sh`); existing HTTP/logging globals (`NPM_URL`, `STATUS_LOG`, etc.) are set by the caller
- State their dependencies on other modules in the header comment (`lib/npm_client.sh` needs `log_status` from `lib/env.sh` and `require_valid_access_list` from `lib/payload_builder.sh`, so callers that fetch source all three)

## Quality Checks

Run `bash scripts/lint.sh` before committing. It checks:
1. `bash -n`: syntax validation
2. `shellcheck --severity=warning`: linting
3. `shfmt -d -i 2 -bn -ci`: formatting
4. `python3 -m unittest tests/test_access_list.py`: tests

CI runs this same command (`.github/workflows/lint.yml`) and blocks on any failure. The tests for `lint.sh` itself live in `tests/test_lint.py` and run separately (`python3 -m unittest tests/test_lint.py`), because `lint.sh` already runs the main suite.

If a tool is missing, the script tells you how to install it.

## Directory Structure

```
bin/          # Executable scripts
lib/          # Shared modules (sourced, not executed directly)
scripts/      # Development tools (lint.sh, etc.)
tests/        # Test suite
docs/         # Documentation
```

Runtime state (`.env`, `blocklist.db`, `blocklist_backups/`, `logs.txt`, `pipeline_status.log`, `access_list_backups/`) lives in the repo root by default; `CONFIG_DIR`, `STATE_DIR` and `LOG_DIR` in the process environment override it (see `resolve_paths` in `lib/env.sh`).

## Further Reading

- [ShellCheck wiki](https://www.shellcheck.net/wiki/)
- [Google Shell Style Guide](https://google.github.io/styleguide/shellguide.html)
- [bash-hackers wiki](https://wiki.bash-hackers.org/)
