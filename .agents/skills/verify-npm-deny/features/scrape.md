# Scrape

Scrape reads suspicious proxy log lines (from a local fixture file or from a Docker container), extracts valid `[Client <ipv4>]` addresses with their first matching log line, inserts only unseen IPs into `blocklist.db`, and backs up the database if no copy is as new as it.

## Sub-features

- `scrape-fixture` reads candidate lines from a local log file without touching Docker or `logs.txt`.
- `scrape-docker` verifies the container is running, runs `docker exec ... grep -hiE`, writes matching lines (tailed by `LINES_TO_READ`) to `logs.txt`, and prints extracted IPs.
- `scrape-validate` extracts `[Client <ipv4>]` and rejects invalid octets (e.g., `999.0.0.1`).
- `scrape-insert-only` uses `INSERT OR IGNORE`, preserving existing active and revoked rows.
- `scrape-empty` treats zero matches as exit `0`, printing `No valid client IPs found.` to stderr and still running stale DB backup.
- `scrape-backup` creates a copy in `blocklist_backups/` when no copy exists or `blocklist.db` is newer than every copy.

## How to get to it (user POV)

- Run `bash bin/logs_reader_access_list.sh <log_file>` (fixture mode).
- Run `bash bin/logs_reader_access_list.sh` (Docker mode; also invoked first by `bin/main.sh`).
- Run `bash bin/logs_reader_access_list.sh --help`.

## Driving it with npm_verify.py

Preconditions:

- Isolated session started and `blocklist.db` already exists (via `--seed-ips` or `import_blocklist.sh`).
- `npm_verify.py doctor --run-dir "$RUN_DIR"` reports `"ok": true` and `"blocklist_db_status": "present"`.

- **Fixture scrape.** Create `$RUN_DIR/scratch/fixture.log`:
  ```bash
  printf '[Client 198.51.100.20] GET /wp-login.php\n[Client 999.1.2.3] bad octet\n[Client 198.51.100.20] second hit\n[Client 203.0.113.9] GET /.env\n' > "$RUN_DIR/scratch/fixture.log"
  ```
  Run `"$HARNESS" run --run-dir "$RUN_DIR" --evidence scrape/fixture.json -- logs_reader_access_list.sh "$RUN_DIR/scratch/fixture.log"`. Exit code `0`; stdout lists `198.51.100.20` and `203.0.113.9` (not `999.1.2.3`).
- **Confirm DB & backup.** Run `"$HARNESS" inspect --run-dir "$RUN_DIR" --output scrape/fixture-state.json`. Verify `blocklist_db.rows` contains both IPs with non-empty UTC `created_at`, `first_log_line` matching the first line (`GET /wp-login.php` for `198.51.100.20`), `logs_txt_exists` is `false` (fixture mode never touches `logs.txt`), and `blocklist_backups` contains at least one `blocklist_*.db` copy.
- **Zero-match scrape.** Create an empty/non-matching file `$RUN_DIR/scratch/empty.log` and run `"$HARNESS" run --run-dir "$RUN_DIR" --evidence scrape/empty.json -- logs_reader_access_list.sh "$RUN_DIR/scratch/empty.log"`. Exit code `0`; stderr contains `No valid client IPs found.`
- **Docker mode (stubbed boundary).** Run `mkdir -p "$RUN_DIR/scratch/bin"` and create an executable `$RUN_DIR/scratch/bin/docker` that prints `true` for `container inspect` and emits matching `[Client 198.51.100.30] bot` lines for `exec`, then run:
  ```bash
  "$HARNESS" run --run-dir "$RUN_DIR" --env "PATH=$RUN_DIR/scratch/bin:$PATH" --evidence scrape/docker.json -- logs_reader_access_list.sh
  ```
  Exit code `0`, stdout prints `198.51.100.30`, and `inspect` shows `logs_txt_exists: true` plus `198.51.100.30` in `blocklist_db.rows`.

## Gotchas

- Fixture mode still requires `$CONFIG_DIR/.env` and `$STATE_DIR/blocklist.db` to exist.
- Scrape never creates `blocklist.db`; if absent, it exits `1` loudly.
- `FILTER_PATTERN` is embedded in single quotes inside `bash -c` during Docker mode, so it must not contain a single quote.
- Fixture mode does **not** filter by `FILTER_PATTERN` or tail by `LINES_TO_READ` — it reads every line of the given file.
- Real Docker container inspection and live proxy log formats remain unverified when using the stubbed `docker` boundary.
