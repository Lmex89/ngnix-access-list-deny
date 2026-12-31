# Apply

Apply reads active (non-revoked) entries from `blocklist.db`, validates them at the trust boundary, merges new `deny` rules into the NPM Access List while enforcing safety invariants (blanked basic-auth passwords, preserved `allow all`, deduplication, deny-first ordering), writes a JSON backup before mutating, and tracks unfinished writes with `.apply_pending_<id>`.

## Sub-features

- `apply-dry-run` previews the exact `PUT` payload on stdout, prints `Access list would change: true|false` on stderr, writes a `*_dry_run_*.json` backup, and sends no `PUT`.
- `apply-write` saves an Apply backup, creates `.apply_pending_<id>`, sends `PUT`, and removes the marker on `200`.
- `apply-noop` skips both backup and `PUT` when the planned client list equals live state and no pending marker exists.
- `apply-safety` blanks `items[].password`, preserves/re-adds `allow all`, dedupes by `directive|address`, and sorts denies before allows.
- `apply-malformed` warns on stderr and logs to `pipeline_status.log` for malformed active DB rows without applying or deleting them.
- `apply-retry-marker` leaves `.apply_pending_<id>` on failed `PUT` so the next Apply re-sends even if NPM already saved the rules before failing.

## How to get to it (user POV)

- Run `bash bin/ngnix.sh --dry-run` (preview + backup, no `PUT`).
- Run `bash bin/ngnix.sh` (live Apply; also invoked second by `bin/main.sh`).
- Run `bash bin/ngnix.sh --help`.

## Driving it with npm_verify.py

Preconditions:

- Isolated session started with `blocklist.db` containing at least one active IP not yet in the mock Access List (e.g., via `--seed-ips`).
- `npm_verify.py doctor --run-dir "$RUN_DIR"` reports `"ok": true` and `"blocklist_db_status": "present"`.

- **Dry Run.** Run `"$HARNESS" run --run-dir "$RUN_DIR" --evidence apply/dry-run.json -- ngnix.sh --dry-run`. Exit code `0`; stderr shows `Access list would change: true` and the new IP(s); stdout is valid JSON with `items[].password == ""`, `deny` rules before `allow all`, and no duplicates.
- **Observe dry-run side effects.** Run `"$HARNESS" inspect --run-dir "$RUN_DIR" --output apply/dry-run-state.json`. Verify `mock.update_count` is `0` (no `PUT` sent) AND `access_list_backups` contains one `access_list_2_dry_run_*.json` file.
- **Normal Apply.** Run `"$HARNESS" run --run-dir "$RUN_DIR" --evidence apply/apply.json -- ngnix.sh`. Exit code `0`; stdout reports `Updated <N> IP(s) in access list 2` and `Backup saved to ...`.
- **Confirm live state & backups.** Run `"$HARNESS" inspect --run-dir "$RUN_DIR" --output apply/apply-state.json`. Verify `mock.update_count` is `1`, `mock.current.items[].password` is `""`, `mock.current.clients` places every `deny` before `allow all`, `access_list_backups` contains a non-tagged Apply backup `access_list_2_YYYYMMDD_HHMMSS.json`, and `pending_markers` is `[]`.
- **No-op Apply.** Re-run `"$HARNESS" run --run-dir "$RUN_DIR" --evidence apply/noop.json -- ngnix.sh`. Exit code `0`; stdout prints `No changes: access list 2 already matches the plan`. `inspect` confirms `mock.update_count` is still `1` and no new backup was added.
- **Retry marker on save-before-error.** Add a new IP (e.g., via fixture Scrape), run `"$HARNESS" config --run-dir "$RUN_DIR" --put-status 500 --put-saves-on-error true`, then run `ngnix.sh`. It exits non-zero and `inspect` shows `.apply_pending_2` in `pending_markers`. Restore `--put-status 200` and re-run `ngnix.sh`; exit code `0`, stdout prints `No IPs were updated in access list 2` (the mock already saved the rules), `mock.update_count` increments, and `pending_markers` returns to `[]`.

## Gotchas

- Only `--dry-run`, `--help`, and `-h` are recognized. Any other argument (e.g., the typo `--dryrun`) prints usage and exits `1` without calling NPM.
- The canonical script name is `bin/ngnix.sh` (intentionally spelled `ngnix`).
- `--dry-run` is **not** side-effect free: it authenticates, `GET`s the live Access List, writes a `*_dry_run_*.json` backup, and appends to `pipeline_status.log`.
- Normal Apply no longer prints the full JSON payload to stdout; inspect `mock.current` or the evidence from `--dry-run`.
- `items[].password` is intentionally blanked on every `PUT` — NPM treats an empty password string as "keep existing password".
- Real NPM nginx reload timing and auth behavior are unverified against the local mock.
