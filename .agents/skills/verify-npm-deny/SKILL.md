---
name: verify-npm-deny
description: Drive and verify the ngnix-access-list-deny Bash CLI pipeline (import, scrape, apply, dry-run, revoke, rollback, full pipeline) end to end in an isolated sandbox with a local mock Nginx Proxy Manager API. Use when verifying changes to bin/*.sh or lib/*.sh, proving user-facing CLI behavior, or maintaining the verification feature map.
---

# Verify ngnix-access-list-deny

**Surface:** Bash CLI scripts under `bin/` (`import_blocklist.sh`, `logs_reader_access_list.sh`, `ngnix.sh`, `revoke_ip.sh`, `rollback_access_list.sh`, `main.sh`). There is no web UI, no build step, and no staging Nginx Proxy Manager (NPM) instance.

**Never drive the live NPM server or the repo's real `blocklist.db`.** Always isolate every verification run via `CONFIG_DIR`, `STATE_DIR`, and `LOG_DIR` pointing at a disposable run directory created by the helper script below, paired with its local mock NPM API server.

Read [`features/README.md`](./features/README.md) before driving a feature.

## Helpers

- [`scripts/npm_verify.py`](./scripts/npm_verify.py) (executable, Python 3 stdlib only): manages the isolated run directory, background mock NPM API server, read-only doctor check, script execution with evidence capture, mock state inspection, fault injection, and safe teardown.

```bash
HARNESS=".agents/skills/verify-npm-deny/scripts/npm_verify.py"
```

Every subcommand takes `--run-dir <dir>` (use a unique temp directory such as `/tmp/npm-deny-verify-$RUN_ID`).

## Launch

Two instances can run side by side as long as each uses a different `--run-dir` (the mock server binds an ephemeral `127.0.0.1:0` port).

Start a fresh isolated session from an empty data directory:

```bash
RUN_ID="$(date +%Y%m%d-%H%M%S)"
RUN_DIR="/tmp/npm-deny-verify-$RUN_ID"
"$HARNESS" start --run-dir "$RUN_DIR"
```

Ready means `start` exited `0` and printed JSON with `"ok": true`, the assigned `api_url`, `pid`, `config_dir`, `state_dir`, `log_dir`, and `evidence_dir`. Inside `start`, the helper spawns the mock NPM HTTP server, waits until `GET /_verify/health` returns the run's unique token, and writes `$RUN_DIR/etc/.env` with mock NPM credentials plus placeholder Docker variables.

`blocklist.db` starts **absent** so `import_blocklist.sh` can be verified from scratch. To start pre-seeded (runs the real `bin/import_blocklist.sh` against `$RUN_DIR/var-lib`), pass `--seed-ips <file>`. To start with a custom Access List JSON (e.g., existing denies or auth items), pass `--seed-list <json_file>`.

## Doctor

Run this read-only check before the first drive and after any surprising failure:

```bash
"$HARNESS" doctor --run-dir "$RUN_DIR"
```

It verifies (without mutating anything):
- `required_tools`: `bash`, `jq`, `curl`, `sqlite3`, `python3` are on `PATH`.
- `run_dir_layout`: `etc/.env`, `var-lib`, `var-log`, `evidence`, `server.json` exist.
- `mock_pid_alive`: recorded PID is alive.
- `mock_port_owned`: `GET /_verify/health` responds `200` with this run's token and PID.
- `npm_auth`: `POST /api/tokens` with `etc/.env` credentials succeeds (`200` + token).
- `npm_get_access_list`: `GET /api/nginx/access-lists/<id>?expand=clients,items` returns valid Access List JSON.
- `env_targets_mock`: `etc/.env` points `NPM_URL` at this run's mock URL (never production).
- `blocklist_db`: reports `absent` (expected before import) or `present (<N> rows)`.

Exit `0` with `"ok": true` means the instance is worth driving.

## Drive

Execute the real scripts in `bin/` through the harness (which injects `CONFIG_DIR`, `STATE_DIR`, and `LOG_DIR` pointing inside `$RUN_DIR`):

```bash
"$HARNESS" run --run-dir "$RUN_DIR" --evidence <feature>/<step>.json -- <script.sh> [args...]
```

- Pass extra env vars (e.g., a stubbed `docker`, or `NPM_MAX_TIME`; stub `docker` via `PATH` only for a direct Scrape, and see [`features/pipeline.md`](./features/pipeline.md) for `main.sh`) with repeatable `--env KEY=VALUE`.
- Read-only inspection of live mock state, recorded `PUT` requests, `blocklist.db` rows, `access_list_backups/`, `blocklist_backups/`, `.apply_pending_*`, and the last 20 lines of `pipeline_status.log`:

  ```bash
  "$HARNESS" inspect --run-dir "$RUN_DIR" --output <feature>/state.json
  ```

- Fault injection for retry/failure paths (e.g., NPM save-before-reload failure):

  ```bash
  "$HARNESS" config --run-dir "$RUN_DIR" --put-status 500 --put-saves-on-error true
  "$HARNESS" config --run-dir "$RUN_DIR" --put-status 200
  ```

- Reset the mock Access List or clear recorded `PUT`s between scenarios:

  ```bash
  "$HARNESS" config --run-dir "$RUN_DIR" --reset-list <json_file> --clear-updates
  ```

Feature recipes: [`features/README.md`](./features/README.md).

## Evidence

Proof artifacts live in `$RUN_DIR/evidence/` (survives `stop`).

Proof standards:
- Drive the real `bin/*.sh` CLI path — never invoke internal `lib/*.sh` functions directly as a substitute for user-facing behavior.
- Capture the **action and resulting state**: use `--evidence <feature>/<step>.json` on `run` (records full command, redacted env overrides, timestamps, stdout, stderr, exit code) AND `inspect --output <feature>/state.json` (records mock Access List, `PUT` history, `blocklist.db` rows, backup filenames, `.apply_pending_*`, and `pipeline_status.log`).
- Verify side effects alongside stdout/stderr: check `blocklist.db` rows, `access_list_backups/`, `blocklist_backups/`, `.apply_pending_<id>`, and `logs.txt` (in Docker mode).
- Verify dry-run claims by observation: for `ngnix.sh --dry-run`, inspect `mock.update_count` (must stay unchanged — no `PUT`) **and** `access_list_backups` (a `*_dry_run_*.json` backup **is** written).
- Mocks sit strictly at the two external boundaries (NPM HTTP API, and a stubbed `docker` command when proving Docker-mode Scrape or `main.sh`). All `bin/*.sh` and `lib/*.sh` code runs unmodified.

## Cleanup

Always tear down after the last drive — and after any failed iteration:

```bash
"$HARNESS" stop --run-dir "$RUN_DIR"
```

`stop` verifies ownership of the recorded PID (via `/_verify/health` token or `/proc/<pid>/cmdline` match — never kills by process name), sends `SIGTERM` (escalating to `SIGKILL` only for that verified PID if still alive after 5s), and deletes scratch state (`etc/`, `var-lib/`, `var-log/`, `scratch/`, `server.json`, `mock.log`).

**Evidence is never deleted by `stop`.** The JSON output lists `"evidence_dir"` and `"preserved_evidence"` so you can confirm proof artifacts survived teardown.

## Stand-in limitations (unverified on live target)

The local mock NPM server and fixture/stubbed-`docker` inputs prove the script contracts, not the live host environment. The following remain unverified until exercised against the real target:
- Real Nginx Proxy Manager authentication, version-specific JSON fields, and nginx reload behavior after `PUT`.
- Real Docker container inspection and `grep -hiE` behavior against the live proxy log format and permissions.
- Real cron scheduling environment (`PATH`, permissions, filesystem hard-link support for `_publish_backup`, `_blocklist_db_publish_backup`, and import publication, and log rotation).
