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
- `client_ips.txt` **is** the Blocklist state. Every line becomes a `deny` rule on the next
  Apply. Append deliberately, never in bulk. It is tracked in git even though `.gitignore`
  lists it, so expect it modified after pipeline runs.
- Removing a false positive is manual: delete the line from `client_ips.txt` **and** the
  rule in the NPM UI. Scripts never revoke denies, and Rollback does not touch
  `client_ips.txt` (rolled-back denies return on the next Apply).
- Malformed `client_ips.txt` lines (CRLF, whitespace, garbage) are rejected by Apply with a
  stderr warning and status-log entry; they are never applied and never deleted.

## Commands

| Action | Command |
|--------|---------|
| Full pipeline (Scrape + Apply) | `bash bin/main.sh` |
| Scrape IPs only (Docker) | `bash bin/logs_reader_access_list.sh` |
| Scrape from a local fixture (no Docker) | `bash bin/logs_reader_access_list.sh ./fixture.log` |
| Preview pending denies | `bash bin/ngnix.sh --dry-run` |
| Apply denies from existing `client_ips.txt` | `bash bin/ngnix.sh` |
| Roll back latest Apply backup | `bash bin/rollback_access_list.sh` |
| Roll back a specific backup | `bash bin/rollback_access_list.sh access_list_2_YYYYMMDD_HHMMSS.json` |
| Run all unit tests | `python3 -m unittest tests/test_access_list.py` |
| Run one test | `python3 -m unittest tests.test_access_list.AccessListUpdateTest.test_dry_run_does_not_update_access_list` |
| Test `scripts/lint.sh` itself | `python3 -m unittest tests/test_lint.py` |
| All quality checks | `bash scripts/lint.sh` |

`scripts/lint.sh` runs `bash -n`, `shellcheck --severity=warning`, `shfmt -d -i 2 -bn -ci`,
then `tests/test_access_list.py`. It fails early if `shellcheck`/`shfmt` are missing.
CI runs the same script. `tests/test_lint.py` is run separately.

Run the full suite once per change, not once per command: `scripts/lint.sh` already runs
`tests/test_access_list.py`, and `tests/test_lint.py` runs `scripts/lint.sh`. While
developing, run only the affected class (e.g.
`python3 -m unittest tests.test_access_list.ScrapeTest`); before committing, run
`bash scripts/lint.sh` once. Run `tests/test_lint.py` only when `scripts/lint.sh` changes.
Do not re-run checks that already passed on the same code.

Fixture mode still requires `.env` to exist (any `KEY=VALUE` content works) but needs no
Docker variables and does not touch `logs.txt`; it **does** append new IPs to the repo's
`client_ips.txt`, so use a temp copy of the repo when testing. Fixture lines look like
`[Client 203.0.113.9] denied`.

## How the pieces fit

- `bin/main.sh` runs `bin/logs_reader_access_list.sh`, then `bin/ngnix.sh`; either failure
  aborts the pipeline and is recorded in `pipeline_status.log`.
- Reader: two fetch adapters stream candidate lines to stdout. No arg → checks container is
  running, runs
  `docker exec … bash -c "grep -hiE '${FILTER_PATTERN}' ${DOCKER_CONTAINER_LOG} …"`, tails
  `LINES_TO_READ` **matching** lines into `logs.txt` and prints it; file arg → prints that
  file. `main` stores the lines in a temp file; `extract_client_ips` extracts
  `[Client <ipv4>]` and validates octets; only new IPs are appended. Zero matches is
  success (`grep` exit 1); only `grep` exit >1 is a failure. `FILTER_PATTERN` is embedded
  in single quotes inside `bash -c`, so it cannot contain a single quote.
- Apply: auth `POST /tokens` → `GET access-lists/{id}?expand=clients,items` → read and
  validate `client_ips.txt` via `read_blocklist` (from `lib/blocklist.sh`) → build payload → compare with live → stop if equal
  and no pending marker → JSON backup → `PUT`. The marker `.apply_pending_<id>` exists from
  just before the `PUT` until it succeeds, forcing a re-send (NPM saves rules before reloading
  nginx). Normal runs no longer print the full JSON (Dry Run still does). Payload rebuilds
  `items` with blanked passwords, preserves/readds `allow all`,
  dedupes clients by `directive|address`, and orders denies before allows. Read
  `lib/payload_builder.sh` before changing this; dropping these behaviors can lock users out
  or wipe basic-auth users.
- Rollback: resolves explicit path/filename or defaults to the newest Apply backup
  (`*_dry_run_*` backups and `*_before_rollback_*` safety snapshots are excluded unless passed explicitly), validates
  JSON, saves current state as a safety snapshot, then `PUT`s with password blanking,
  allow-all preservation, dedupe, and the backup's original client order (no deny-first
  sort). No dry-run.
- Shared modules in `lib/`: `env.sh` (strict `.env` loader/validation, `log_status`; no
  PATH pinning), `npm_client.sh` (PATH pin for cron, curl timeouts `NPM_CONNECT_TIMEOUT`/
  `NPM_MAX_TIME` default 10s/30s, HTTP-only auth/GET/PUT; depends on `env.sh`),
  `backup_naming.sh` (single backup naming, writing, selection, and shared
  `snapshot_and_write_access_list` step; explicit `backup_dir`/`access_list_id` inputs;
  depends on `env.sh`, and `snapshot_and_write_access_list` calls `put_access_list` from
  `npm_client.sh`), `blocklist.sh` (Blocklist reads, validation, and append-only writes used
  by Apply and Scrape; creates the file if missing on append; depends on `validate_ipv4`
  from `lib/ipv4_validator.sh`), `ip_extractor.sh` (`extract_client_ips`, used by Scrape;
  depends on `validate_ipv4` from `lib/ipv4_validator.sh`), `payload_builder.sh`,
  `ipv4_validator.sh`.
- `api_request` resets `HTTP_CODE`/`BODY` each call and logs curl failures; callers must
  propagate failures (`|| return 1` / `|| exit 1`), never rely on `set -e` inside `$(…)`.
- Scripts resolve `SCRIPT_DIR`/`REPO_ROOT` themselves, so cwd does not matter. Each loads
  `<repo>/.env` with `load_env_file` (not `source`): no shell expansion, and any non-blank,
  non-comment line not matching `KEY=VALUE` (including `export KEY=…`) aborts with
  `Malformed line`. Adding a required variable means adding it to that script's
  `init_env "$REPO_ROOT" …` call.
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
  pipeline, backup naming, shared failure paths, IP extraction, Blocklist reads, the IPv4
  validator) and `tests/test_lint.py`.

## Do not read or glob these

Runtime artifacts (gitignored, can grow huge) and unrelated tracked files:

- `pipeline_cron.log` — unbounded; `tail -n 50` at most, never `cat`/`grep`.
- `pipeline_status.log` — multi-MB; `tail -n 20` is enough.
- `access_list_backups/` — can hold thousands of files; use a narrow
  `access_list_${ACCESS_LIST_ID}_*.json` pattern or `find … | sort | tail -1`, never `ls`.
- `logs.txt` — overwritten by each Docker-mode Scrape; do not edit by hand.
- `.agents/`, `.claude/skills/`, `skills-lock.json` — third-party skill installs, tracked
  but unrelated to the automation; leave out of pipeline changes.

## Codegraph

`.codegraph/` may exist. Prefer `codegraph_explore` over raw `Read`/`Grep` for code
questions; fall back for configs/docs, empty results, or tool errors. In a new worktree,
run `codegraph init` before exploring.

## See also

- `docs/README.md` — env vars, cron setup, troubleshooting.
- `docs/CODING_STANDARDS.md` — bash style and shared-module rules.
- `GLOSSARY.md` and `docs/adr/0001-append-only-deny-state.md` — domain vocabulary and the
  append-only deny decision.
- `MIGRATION_GUIDE.md` — cron path changes after `bin/` reorganization.
- `SQLITE_MIGRATION_PLAN.md` — proposal only, **not implemented**; `client_ips.txt` is
  still the state.
- Issue tracker: GitHub Issues for `Lmex89/ngnix-access-list-deny` via `gh`; conventions in
  `docs/agents/issue-tracker.md`.
