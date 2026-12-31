# Import Blocklist

Import Blocklist performs a one-time atomic creation of `blocklist.db` from a plain-text IP list (`client_ips.txt` by default or an explicit file path), reporting malformed lines and verifying imported row counts without overwriting an existing database.

## Sub-features

- `import-create` creates `blocklist.db` atomically with unique valid IPv4 rows and empty `created_at`/`first_log_line`/`revoked_at`.
- `import-malformed` rejects malformed lines (CRLF, whitespace, invalid octets, garbage) with stderr warnings without aborting the import.
- `import-counts` prints valid line count, unique valid IP count, malformed line count, imported row count, and created DB path.
- `import-no-overwrite` refuses to run when `blocklist.db` already exists.
- `import-help` prints usage and exits `0` on `--help`/`-h`.

## How to get to it (user POV)

- Run `bash bin/import_blocklist.sh` (reads `client_ips.txt` in the repo root).
- Run `bash bin/import_blocklist.sh <source_file>` (reads an explicit file path).
- Run `bash bin/import_blocklist.sh --help`.

## Driving it with npm_verify.py

Preconditions:

- Isolated session started with `npm_verify.py start --run-dir "$RUN_DIR"` (no `--seed-ips`).
- `npm_verify.py doctor --run-dir "$RUN_DIR"` reports `"ok": true` and `"blocklist_db_status": "absent"`.

- **Create seed file.** Write a mixed file with valid IPs, a duplicate, and malformed lines under `$RUN_DIR/scratch/seed_ips.txt`:
  ```bash
  printf '198.51.100.10\n198.51.100.10\n203.0.113.5\n999.0.0.1\nnot-an-ip\n' > "$RUN_DIR/scratch/seed_ips.txt"
  ```
- **Run import.** Run `"$HARNESS" run --run-dir "$RUN_DIR" --evidence import/run.json -- import_blocklist.sh "$RUN_DIR/scratch/seed_ips.txt"`. Exit code `0`; stderr warns about `999.0.0.1` and `not-an-ip`; stdout reports `Valid lines: 3`, `Unique valid IPs: 2`, `Malformed lines: 2`, `Imported rows: 2`, and `Database created: .../var-lib/blocklist.db`.
- **Confirm DB state.** Run `"$HARNESS" inspect --run-dir "$RUN_DIR" --output import/state.json`. `blocklist_db.exists` is `true` and `blocklist_db.rows` contains exactly `198.51.100.10` and `203.0.113.5` with empty `created_at`, `first_log_line`, and `revoked_at`.
- **Refuse overwrite.** Re-run `"$HARNESS" run --run-dir "$RUN_DIR" --evidence import/overwrite.json -- import_blocklist.sh "$RUN_DIR/scratch/seed_ips.txt"`. Exit code `1`; stderr prints `Blocklist database already exists at .../var-lib/blocklist.db; refusing to overwrite.`
- **Help text.** Run `"$HARNESS" run --run-dir "$RUN_DIR" --evidence import/help.json -- import_blocklist.sh --help`. Exit code `0` and stdout prints `Usage: import_blocklist.sh [source_file]`.

## Gotchas

- `import_blocklist.sh` is the only script that creates `blocklist.db`; running it without `STATE_DIR` set would try to write the repo root's `blocklist.db`. Always invoke through `npm_verify.py run`.
- Default source file is `$REPO_ROOT/client_ips.txt`, not `$STATE_DIR/client_ips.txt`. Pass an explicit file under `$RUN_DIR/scratch/` so tests stay deterministic.
- Imported rows have empty `created_at` and `first_log_line`, and `import_blocklist.sh` does **not** create a `blocklist_backups/` copy (the first Scrape or Revoke after import creates it).
- A source with no valid IPs still exits `0` and creates an empty `blocklist.db`, which then blocks a later import.
- Missing or unreadable source file fails with exit `1` and leaves no partial `blocklist.db` or `.import.*` temp files.
