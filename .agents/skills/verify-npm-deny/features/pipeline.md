# Pipeline

Pipeline (`bin/main.sh`) is the cron orchestrator: it runs `bin/logs_reader_access_list.sh` (Scrape in Docker mode) followed by `bin/ngnix.sh` (Apply), aborting immediately on failure and recording each milestone in `pipeline_status.log`.

## Sub-features

- `pipeline-e2e` runs Scrape then Apply, logs start/success/completion to `pipeline_status.log`, and prints `Pipeline finished successfully. Status saved to ...`.
- `pipeline-abort-on-scrape` aborts without running Apply if `logs_reader_access_list.sh` fails, recording `ERROR: logs_reader_access_list.sh failed`.
- `pipeline-abort-on-apply` exits `1` if `ngnix.sh` fails, recording `ERROR: ngnix.sh failed`.

## How to get to it (user POV)

- Run `bash bin/main.sh` (typically invoked from cron).

## Driving it with npm_verify.py

Preconditions:

- Isolated session started with `blocklist.db` present (e.g., via `--seed-ips` or `import_blocklist.sh`).
- A `docker` stub passed as an exported bash function. A `PATH` stub does **not** work here: `main.sh` sources `lib/npm_client.sh`, which puts `/usr/bin` ahead of it, so the real `docker` would run.
  ```bash
  STUB='BASH_FUNC_docker%%=() { case "$1" in container) echo true;; exec) echo "[Client 198.51.100.40] bot request";; esac; }'
  ```
- `npm_verify.py doctor --run-dir "$RUN_DIR"` reports `"ok": true` and `"blocklist_db_status": "present"`.

- **Happy path.** Run:
  ```bash
  "$HARNESS" run --run-dir "$RUN_DIR" --env "$STUB" --evidence pipeline/ok.json -- main.sh
  ```
  Exit code `0`; stdout prints `Pipeline finished successfully. Status saved to .../var-log/pipeline_status.log`.
- **Confirm both stages took effect.** Run `"$HARNESS" inspect --run-dir "$RUN_DIR" --output pipeline/ok-state.json`. Verify `logs_txt_exists` is `true`, `198.51.100.40` is in `blocklist_db.rows` AND in `mock.current.clients` as a `deny` rule, and `pipeline_status_tail` shows `Starting pipeline`, `SUCCESS: logs_reader_access_list.sh completed`, `SUCCESS: ngnix.sh completed`, and `Pipeline completed successfully`.
- **Abort on Scrape failure.** Run `main.sh` with `--env 'BASH_FUNC_docker%%=() { echo false; }' --evidence pipeline/scrape-fail.json`. Exit code `1`; `inspect` shows `ERROR: logs_reader_access_list.sh failed` in `pipeline_status_tail` and `mock.update_count` did not increment.
- **Abort on Apply failure.** Set `"$HARNESS" config --run-dir "$RUN_DIR" --auth-status 401` and run `main.sh` with `--env "$STUB" --evidence pipeline/apply-fail.json`. Exit code `1`; `inspect` shows `SUCCESS: logs_reader_access_list.sh completed` followed by `ERROR: ngnix.sh failed`. Restore `--auth-status 200` afterward.

## Gotchas

- `bin/main.sh` always runs `logs_reader_access_list.sh` with **no arguments** (Docker mode), so proving `main.sh` requires the `BASH_FUNC_docker%%` stub (or real Docker).
- `main.sh` takes no arguments: any argument prints usage and exits `1` before Scrape.
- `bin/main.sh` checks for `bin/nignix.sh` first, then `bin/ngnix.sh`.
- Do **not** run `bin/main.sh` directly without `npm_verify.py` (or explicit `CONFIG_DIR`/`STATE_DIR`/`LOG_DIR`) — it mutates the live NPM Access List.
- Real cron `PATH`, permissions, and live Docker/NPM behavior remain unverified in the isolated stand-in.
