# AGENTS.md

Bash cron pipeline: scrape suspicious client IPs from Docker proxy logs, then push
`deny` rules into a **live** Nginx Proxy Manager (NPM) access list. Four shell scripts,
no build system, no CI.

## This touches a live system

- `bin/ngnix.sh` and `bin/main.sh` mutate a real NPM access list over the network. There is no
  staging environment — treat any edit to `bin/ngnix.sh` as production. Run the unit tests first:
  `python3 -m unittest tests/test_access_list.py`.
- `--dry-run` is not side-effect free: it still authenticates, `GET`s the list, and writes
  a backup file. It only skips the final `PUT`.
- `client_ips.txt` **is** the state. Every line in it becomes a `deny` rule on the next
  `bin/ngnix.sh` run. Add IPs there deliberately, never in bulk.
- Removing a false positive = delete the line from `client_ips.txt`, then remove the rule
  in the NPM UI. The scripts only ever add denies; they never revoke them.
- `client_ips.txt` is tracked in git even though `.gitignore` lists it (`gitignore` does not
  affect tracked files). Expect it to show up as modified after every pipeline run.

## Commands

| Action | Command |
|--------|---------|
| Full pipeline (scrape + apply) | `bash bin/main.sh` |
| Scrape IPs only | `bash bin/logs_reader_access_list.sh` |
| Scrape from a local file (no Docker) | `bash bin/logs_reader_access_list.sh ./fixture.log` |
| Preview pending denies | `bash bin/ngnix.sh --dry-run` |
| Apply denies from existing `client_ips.txt` | `bash bin/ngnix.sh` |
| Roll back latest backup | `bash bin/rollback_access_list.sh` |
| Roll back a specific backup | `bash bin/rollback_access_list.sh access_list_2_YYYYMMDD_HHMMSS.json` |
| Run unit tests (Python, mock HTTP server) | `python3 -m unittest tests/test_access_list.py` |
| Run all quality checks (syntax, lint, format, tests) | `bash scripts/lint.sh` |

Tests cover all three pipeline stages against a local mock HTTP server: Apply
(`AccessListUpdateTest` — deny ordering, allow-all preservation, dedupe, password blanking,
manual deny survival, dry-run), Rollback (`RollbackTest` — password blanking, allow-all
preservation, payload structure, dedupe, backup-order preservation), and Scrape
(`ScrapeTest` — IP extraction, blocklist dedup, malformed IP filtering). Apply and Rollback
also share failure-path tests (`FailurePathsMixin` — auth failure, GET/PUT non-200, curl
timeout, unreachable server; each must fail loudly, leave a status record, and never PUT).

## Coding standards

See [docs/CODING_STANDARDS.md](docs/CODING_STANDARDS.md) for coding conventions, style rules, and quality checks.

## Verification

Run `bash scripts/lint.sh` to check syntax, lint, format, and tests. If `shellcheck` or `shfmt` are missing, the script tells you how to install them.

Legacy syntax check (no longer needed):

```bash
bash -n bin/main.sh bin/ngnix.sh bin/rollback_access_list.sh bin/logs_reader_access_list.sh
```

To exercise scraping without Docker or NPM, point the reader at a fixture containing lines
like `[Client 203.0.113.9]`. It appends only IPs not already in `client_ips.txt` — use a
temp copy of the repo if you must not pollute it.

## How the pieces fit

- `bin/main.sh` → `bin/logs_reader_access_list.sh`, then `bin/ngnix.sh`. Both child failures abort the
  pipeline and are recorded in `pipeline_status.log`.
- Reader: `docker exec … grep -iE "$FILTER_PATTERN" "$DOCKER_CONTAINER_LOG" | tail -n "$LINES_TO_READ"`
  → overwrites `logs.txt` → extracts `[Client <ipv4>]` → validates octets → appends new IPs.
  `LINES_TO_READ` counts matching lines, not raw log lines.
- Applier: auth `POST /tokens` → `GET access-lists/{id}?expand=clients,items` → JSON backup →
  diff against existing `deny` entries → `PUT`. The payload rebuilds `items` with blanked
  passwords (the API never returns them) and always re-adds `allow all`; it dedupes clients
  by `directive|address`. Dropping either behavior can lock you out or wipe basic-auth users.
  It also pins `PATH` to standard system dirs via `lib/npm_client.sh` (sourced by both
  `bin/ngnix.sh` and `bin/rollback_access_list.sh`), which is what makes them cron-safe
  (the reader does **not** pin PATH).
- Rollback: restores a backup via `PUT` with password-blanking, `allow all` preservation,
  and dedupe (via the shared payload module); preserves backup order (no deny-first sort).
  Its default (no-arg) backup pick **excludes** `*_before_rollback_*` safety snapshots, so it
  restores the newest Apply backup. Pass a snapshot path explicitly to restore one.
  First saves the current state as `…_before_rollback_<ts>.json`. No dry-run.
- Shared modules in `lib/`: `env.sh` (`.env` loading, validation, used by all three scripts;
  no PATH pinning), `npm_client.sh` (PATH pin, curl timeouts 10s/30s overridable via
  `NPM_CONNECT_TIMEOUT` / `NPM_MAX_TIME`, auth, GET/PUT, backup, `pipeline_status.log`
  records for Apply **and** Rollback, including curl failures), `payload_builder.sh`,
  `ipv4_validator.sh` (`validate_ipv4`, shared by Scrape and Apply; `filter_valid_ips` is the
  Apply trust boundary: malformed Blocklist lines — CRLF remnants, whitespace, garbage — are
  rejected with a stderr warning and a status-log entry, never applied and never deleted).
  `api_request` resets `HTTP_CODE`/`BODY` every call and logs curl failures; callers must
  propagate failure (`|| return 1` / `|| exit 1`), never rely on `set -e` inside `$(…)`.
- Each script resolves its own `SCRIPT_DIR`, then uses `SCRIPT_DIR/..` to reach the repo root
  for `lib/`, `.env`, `client_ips.txt`, etc. Cwd never matters, and each loads `.env`
  from the repo root with the hand-rolled `load_env_file` in `lib/env.sh` — **not** `source`.
  So no shell expansion in `.env` values. Adding a new required variable means adding it to
  that script's `init_env "$REPO_ROOT" VAR…` call.
  - Reader requires: `DOCKER_CONTAINER_NAME`, `DOCKER_CONTAINER_LOG`, `FILTER_PATTERN`, `LINES_TO_READ`
  - `bin/ngnix.sh` / rollback require: `NPM_URL`, `NPM_EMAIL`, `NPM_PASSWORD`, `ACCESS_LIST_ID`
- `.env` parsing is strict: every non-blank, non-comment line must be `KEY=VALUE`. Anything else
  (stray text, an `export KEY=…` prefix) aborts the script with `Malformed line`. Check for such
  lines before deploying: they used to be skipped silently and now break the cron run.
  `init_env` returns 1, so the script aborts under `set -e` and its ERR trap fires.

## Do not read or glob these

Runtime artifacts (gitignored, can grow huge) and unrelated tracked files:

- `pipeline_cron.log` — grows unbounded between truncations. Never `cat`/`grep` it.
  `tail -n 50` at most.
- `pipeline_status.log` — multi-MB; `tail -n 20` is enough.
- `access_list_backups/` — tens of thousands of files. Never `ls`/glob it; list with a narrow
  `access_list_${ACCESS_LIST_ID}_*.json` pattern or `find … | sort | tail -1`.
- `logs.txt` — overwritten on every no-arg reader run; don't edit it by hand.
- `.agents/`, `.claude/skills/`, `skills-lock.json` — third-party skill installs, **tracked in
  git** but unrelated to the automation. Leave them out of pipeline changes.

## Naming quirk

`bin/ngnix.sh` (misspelled) is the real, canonical filename. `bin/main.sh` probes for `nignix.sh`
first, then `ngnix.sh`, so both work — don't "fix" the typo without updating `bin/main.sh`.

## Codegraph

This repo has a `.codegraph/` index. `codegraph_explore` is **mandatory** before `Read`/`Grep`
for any code question — one call returns verbatim source with call paths and blast radius.
Fall back to `Read`/`Grep` only when codegraph cannot serve the query: non-indexed files
(configs, docs), empty results, or tool errors. The older `codegraph_search_semantic` /
`codegraph_find_symbol` names no longer exist.

If you start a worktree or temporary directory, run `codegraph init` there first to build the
index before using `codegraph_explore`.

## See also

`docs/README.md` documents every env var and cron setup. `docs/CHECKLIST.md` tracks planned hardening —
check it for current status, as some items (like API tests) are now implemented.
`SQLITE_MIGRATION_PLAN.md` proposes replacing `client_ips.txt` with SQLite — **not implemented**
(no `schema.sql`, `migrate.sh`, or `blocked_ips.db` exist); the text file is still the state.

## Agent skills

### Issue tracker

GitHub Issues for `Lmex89/ngnix-access-list-deny`. See `docs/agents/issue-tracker.md`.

### Domain docs

Convention in `docs/agents/domain.md`: `GLOSSARY.md` / `docs/adr/` are created lazily and may
not exist yet — if absent, proceed silently per that doc.
