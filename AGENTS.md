# AGENTS.md

Bash cron pipeline: scrape suspicious client IPs from Docker proxy logs and push `deny`
rules into a **live** Nginx Proxy Manager (NPM) access list. No build system; CI runs
`bash scripts/lint.sh` (`.github/workflows/lint.yml`).

## This touches a live system

- `bin/ngnix.sh` and `bin/main.sh` mutate a real NPM access list. There is no staging
  environment — treat edits there as production. Unit tests are safe: they copy scripts
  into temp dirs and use a local mock HTTP server.
- `--dry-run` is not side-effect free: it authenticates, `GET`s the list, and writes a
  backup; it only skips the final `PUT`. It prints the payload JSON to stdout.
- `blocklist.db` **is** the Blocklist state (SQLite, single table `blocklist`: `ip`, `created_at`,
  `first_log_line`, `revoked_at`). Active entries (`revoked_at = ''`) become `deny` rules
  on the next Apply. Scrape and Apply abort if `blocklist.db` is missing and never create it.
  Only `bin/import_blocklist.sh` creates `blocklist.db` (atomically, refusing to overwrite).
- Removing a false positive is two manual steps: run `bash bin/revoke_ip.sh <ipv4>` (sets
  `revoked_at`, backs up `blocklist.db`, keeps row so Scrape never reactivates it) **and**
  delete the rule in the NPM UI. Scripts never revoke denies in NPM, and Rollback does not
  touch `blocklist.db` (rolled-back denies whose IP is still active return on the next Apply).
- Malformed active entries (CRLF, whitespace, garbage) are rejected by Apply and import
  with a stderr warning (and status-log entry on Apply); they are never applied and never deleted.

## Commands

| Action | Command |
|--------|---------|
| Full pipeline (Scrape + Apply) | `bash bin/main.sh` |
| Scrape IPs only (Docker) | `bash bin/logs_reader_access_list.sh` |
| Scrape from a local fixture (no Docker) | `bash bin/logs_reader_access_list.sh ./fixture.log` |
| Preview pending denies | `bash bin/ngnix.sh --dry-run` |
| Apply denies from existing `blocklist.db` | `bash bin/ngnix.sh` |
| Revoke one Client IP | `bash bin/revoke_ip.sh <ipv4>` |
| One-time import from `client_ips.txt` | `bash bin/import_blocklist.sh [source_file]` |
| Roll back latest Apply backup | `bash bin/rollback_access_list.sh` |
| Roll back a specific backup | `bash bin/rollback_access_list.sh access_list_2_YYYYMMDD_HHMMSS.json` |
| Run all unit tests | `python3 -m unittest tests/test_access_list.py` |
| Run one test | `python3 -m unittest tests.test_access_list.AccessListUpdateTest.test_dry_run_does_not_update_access_list` |
| Test `scripts/lint.sh` itself | `python3 -m unittest tests/test_lint.py` |
| All quality checks | `bash scripts/lint.sh` |
| Isolated CLI verification harness | `.agents/skills/verify-npm-deny/scripts/npm_verify.py start|doctor|run|inspect|config|stop --run-dir <dir>` |

`scripts/lint.sh` runs `bash -n`, `shellcheck --severity=warning`, `shfmt -d -i 2 -bn -ci`,
then `tests/test_access_list.py`. It fails early if `shellcheck`/`shfmt` are missing.
CI runs the same script. `tests/test_lint.py` is run separately.

Run the full suite once per change, not once per command: `scripts/lint.sh` already runs
`tests/test_access_list.py`, and `tests/test_lint.py` runs `scripts/lint.sh`. While
developing, run only the affected class (e.g.
`python3 -m unittest tests.test_access_list.ScrapeTest`); before committing, run
`bash scripts/lint.sh` once. Run `tests/test_lint.py` only when `scripts/lint.sh` changes.
Do not re-run checks that already passed on the same code.

Fixture mode still requires `$CONFIG_DIR/.env` to exist (any `KEY=VALUE` content works) and `blocklist.db`
to exist, needs no Docker variables, and does not touch `logs.txt`; it **does** insert new
IPs into the repo's `blocklist.db`, so use a temp copy of the repo when testing. Fixture
lines look like `[Client 203.0.113.9] denied`.

## How the pieces fit

- `bin/main.sh` runs `bin/logs_reader_access_list.sh`, then `bin/ngnix.sh`; either failure
  aborts the pipeline and is recorded in `pipeline_status.log`.
- Reader: two fetch adapters stream candidate lines to stdout. No arg → checks container is
  running, runs
  `docker exec … bash -c "grep -hiE '${FILTER_PATTERN}' ${DOCKER_CONTAINER_LOG} …"`, tails
  `LINES_TO_READ` **matching** lines into `logs.txt` and prints it; file arg → prints that
  file. `main` stores the lines in a temp file; `extract_client_ip_lines` extracts
  `[Client <ipv4>]` and its first matching log line, validating octets; `INSERT OR IGNORE`
  adds only unseen IPs (never reactivating revoked entries). Every successful fetch, matches
  or not, then calls `blocklist_db_backup_if_stale`: it copies `blocklist.db` to
  `blocklist_backups/` (last 30 copies) when no copy exists or the database is newer than
  every copy, so a failed backup is retried (the first Scrape after import copies even with
  zero inserts). Zero matches
  is success (`grep` exit 1); only `grep` exit >1 is a failure. `FILTER_PATTERN` is embedded
  in single quotes inside `bash -c`, so it cannot contain a single quote.
- Apply: auth `POST /tokens` → `GET access-lists/{id}?expand=clients,items` → read and
  validate active rows from `blocklist.db` via `blocklist_db_read_active` (from
  `lib/blocklist_db.sh`) → build payload → compare with live → stop if equal
  and no pending marker → JSON backup → `PUT`. The marker `.apply_pending_<id>` exists from
  just before the `PUT` until it succeeds, forcing a re-send (NPM saves rules before reloading
  nginx). Normal runs no longer print the full JSON (Dry Run still does). Planning is one call,
  `plan_access_list_apply` (live JSON and active-IP files in; payload, new IPs and
  differs-from-live out): it rebuilds `items` with blanked passwords, preserves/readds `allow all`,
  dedupes clients by `directive|address`, and orders denies before allows. Read
  `lib/payload_builder.sh` before changing this; dropping these behaviors can lock users out
  or wipe basic-auth users.
- Revoke (`bin/revoke_ip.sh <ipv4>`): validates IPv4, marks the active row in `blocklist.db`
  with a UTC `revoked_at` (fails cleanly for unknown, already-revoked, invalid IP, or missing
  DB), logs it and reminds the operator to delete the Deny Rule in the NPM UI, then copies
  `blocklist.db` if stale. A failed copy exits 1 with the revocation still in effect; an
  already-revoked IP also exits 1 but retries the copy and repeats the reminder.
- Import (`bin/import_blocklist.sh [source_file]`): one-time import from `client_ips.txt`
  (or given path) into a new `blocklist.db` built aside and moved atomically into place.
  Refuses to run if `blocklist.db` already exists, reports malformed lines, verifies counts,
  and cleans up partial temp DBs on failure/interrupt.
- Rollback: resolves explicit path/filename or defaults to the newest Apply backup
  (`*_dry_run_*` backups and `*_before_rollback_*` safety snapshots are excluded unless passed explicitly), plans
  the restore with `plan_rollback_restore` (validates JSON and shape; password blanking,
  allow-all preservation, dedupe, the backup's original client order, no deny-first
  sort), saves current state as a safety snapshot, then `PUT`s. No dry-run.
- Shared modules in `lib/`: `env.sh` (strict `.env` loader/validation, `resolve_paths`, `log_status`; no
  PATH pinning), `npm_client.sh` (unified Access List remote-state module: PATH pin for cron,
  curl timeouts `NPM_CONNECT_TIMEOUT`/`NPM_MAX_TIME` default 10s/30s, auth, shape-validated
  fetch, tagged atomic JSON backups, rollback snapshot resolution, and unfinished-Apply
  pending-marker lifecycle via `fetch_live_access_list`, `access_list_apply_pending`,
  `save_dry_run_backup`, `commit_access_list_apply`, `resolve_rollback_backup`, and
  `commit_access_list_rollback`; depends on `env.sh` and `payload_builder.sh`),
  `blocklist_db.sh` (single owner of SQLite Blocklist paths, queries,
  escaping, busy timeout, IPv4 validation, validated active reads with Malformed Line
  reporting via `blocklist_db_read_active`, atomic one-time import via
  `blocklist_db_import_file`, revocation, and self-contained 30-copy online backups;
  publishes its own `blocklist.db` copies; backup cleanup warnings call `log_status` from
  `lib/env.sh` when defined), `ip_extractor.sh` (`extract_client_ip_lines`, used by Scrape;
  depends on `validate_ipv4` from `lib/blocklist_db.sh`), `payload_builder.sh` (owner of
  the canonical Access List shape check `require_valid_access_list`, Apply/Dry Run planning
  `plan_access_list_apply` and Rollback planning `plan_rollback_restore`; no network or
  Blocklist database access, logs failures via `log_status`, writes caller-provided output
  files; `_`-prefixed helpers are private).
- `_npm_api_request` resets private `_NPM_HTTP_CODE`/`_NPM_BODY` each call and logs curl
  failures; callers must propagate failures (`|| return 1` / `|| exit 1`), never rely on
  `set -e` inside `$(…)`.
- Scripts resolve `SCRIPT_DIR`/`REPO_ROOT` themselves, so cwd does not matter. Each loads
  `$CONFIG_DIR/.env` with `load_env_file` (not `source`): no shell expansion, and any non-blank,
  non-comment line not matching `KEY=VALUE` (including `export KEY=…`) aborts with
  `Malformed line`. Adding a required variable means adding it to that script's
  `init_env "$CONFIG_DIR" …` call.
- Path variables `CONFIG_DIR`, `STATE_DIR`, `LOG_DIR` (default: repo root) come from the process
  environment only; `.env` defining one is an error. Every script calls
  `resolve_paths "$REPO_ROOT" || exit 1` before `init_env` or any write; overrides must be
  absolute, existing directories (state and log also writable).
- Required variables: Reader (Docker mode): `DOCKER_CONTAINER_NAME`, `DOCKER_CONTAINER_LOG`,
  `FILTER_PATTERN`, `LINES_TO_READ`. Apply/Rollback: `NPM_URL`, `NPM_EMAIL`, `NPM_PASSWORD`,
  `ACCESS_LIST_ID`.

## Conventions and quirks

- `bin/ngnix.sh` (misspelled) is canonical. `bin/main.sh` probes `nignix.sh` first, then
  `ngnix.sh`; do not rename without updating `bin/main.sh`.
- Coding standards: `docs/CODING_STANDARDS.md` (2-space indent, LF via `.editorconfig`,
  `set -Eeuo pipefail` + ERR trap, `.shellcheckrc` settings). Shared modules must not call
  `exit`.
- `lib/npm_client.sh` pins `PATH` for Apply/Rollback; the reader does not.
- Tests live in `tests/test_access_list.py` (Apply, Rollback, Scrape, config loader, main
  pipeline, shared failure paths, IP extraction, one-time import, and revocation) and
  `tests/test_lint.py`.

## Do not read or glob these

Runtime artifacts (gitignored, can grow huge) and unrelated tracked files:

- `pipeline_cron.log` — unbounded; `tail -n 50` at most, never `cat`/`grep`.
- `pipeline_status.log` — multi-MB; `tail -n 20` is enough.
- `access_list_backups/` — can hold thousands of files; use a narrow
  `access_list_${ACCESS_LIST_ID}_*.json` pattern or `find … | sort | tail -1`, never `ls`.
- `logs.txt` — overwritten by each Docker-mode Scrape; do not edit by hand.
- `.agents/` (except `.agents/skills/verify-npm-deny/`), `.claude/skills/`, `skills-lock.json` — third-party skill installs, tracked
  but unrelated to the automation; leave out of pipeline changes.

## Codegraph

`.codegraph/` may exist. Prefer `codegraph_explore` over raw `Read`/`Grep` for code
questions; fall back for configs/docs, empty results, or tool errors. In a new worktree,
run `codegraph init` before exploring.

## See also

- `.agents/skills/verify-npm-deny/SKILL.md` and `.agents/skills/verify-npm-deny/features/README.md` — isolated end-to-end CLI verification harness (`npm_verify.py`) and feature recipes for verifying changes to `bin/*.sh` or `lib/*.sh` without touching live NPM or `blocklist.db`; keep current with `/maintain-verification-skill`.
- `docs/README.md` — env vars, cron setup, troubleshooting.
- `docs/CODING_STANDARDS.md` — bash style and shared-module rules.
- `GLOSSARY.md` and `docs/adr/0001-append-only-deny-state.md` — domain vocabulary and the
  append-only deny decision.
- `MIGRATION_GUIDE.md` — cron path changes after `bin/` reorganization.
- `SQLITE_MIGRATION_PLAN.md` — original migration proposal, superseded by `blocklist.db`
  (issue #50).
- Issue tracker: GitHub Issues for `Lmex89/ngnix-access-list-deny` via `gh`; conventions in
  `docs/agents/issue-tracker.md`.

<!-- CODEGRAPH_START -->
## CodeGraph

In repositories indexed by CodeGraph (a `.codegraph/` directory exists at the repo root), reach for it BEFORE grep/find or reading files when you need to understand or locate code:

- **MCP tool** (when available): `codegraph_codegraph_explore` answers most code questions in one call — the relevant symbols' verbatim source plus the call paths between them, including dynamic-dispatch hops grep can't follow. Name a file or symbol in the query to read its current line-numbered source. If it's listed but deferred, load it by name via tool search.
- **Shell** (always works): `codegraph explore "<symbol names or question>"` prints the same output.

If there is no `.codegraph/` directory, skip CodeGraph entirely — indexing is the user's decision.

OpenCode puts the MCP server's key in front of each tool's name, so it lists this tool as `codegraph_codegraph_explore` where other agents list `codegraph_explore`; if the server is registered under another key, that key replaces the first `codegraph_`.
<!-- CODEGRAPH_END -->
