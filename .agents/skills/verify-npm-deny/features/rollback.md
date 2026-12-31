# Rollback

Rollback restores the NPM Access List from a JSON Backup (defaulting to the newest Apply backup while skipping `*_dry_run_*` and `*_before_rollback_*` snapshots), saving a safety backup of the current state before issuing `PUT` and preserving the backup's original client rule order.

## Sub-features

- `rollback-default` picks the newest Apply backup `access_list_<id>_YYYYMMDD_HHMMSS.json` (with optional `_<seq>` tie-break) and excludes `*_dry_run_*` and `*_before_rollback_*` files.
- `rollback-explicit` restores a user-supplied filename inside `access_list_backups/` or an explicit file path (including safety or dry-run backups when named explicitly).
- `rollback-safety` validates both the backup JSON and live API response, writes a `*_before_rollback_*.json` safety snapshot, and then `PUT`s the restore payload.
- `rollback-order` blanks `items[].password`, preserves/re-adds `allow all`, dedupes by `directive|address`, and keeps the backup's original client order (no deny-first sort).
- `rollback-db-untouched` leaves `blocklist.db` unchanged, so active IPs rolled back return on the next Apply.

## How to get to it (user POV)

- Run `bash bin/rollback_access_list.sh` (latest Apply backup).
- Run `bash bin/rollback_access_list.sh <filename_in_backup_dir>`.
- Run `bash bin/rollback_access_list.sh <path_to_backup_json>`.
- Run `bash bin/rollback_access_list.sh --help`.

## Driving it with npm_verify.py

Preconditions:

- Isolated session started with at least one Apply backup already created (run `ngnix.sh` once after seeding an IP, plus optionally `ngnix.sh --dry-run` so a `*_dry_run_*` file also exists).
- `npm_verify.py doctor --run-dir "$RUN_DIR"` reports `"ok": true`.

- **Default rollback.** Run `"$HARNESS" run --run-dir "$RUN_DIR" --evidence rollback/default.json -- rollback_access_list.sh`. Exit code `0`; stdout prints the restored JSON, `Restored access list from ...` naming the newest non-tagged Apply backup (not `*_dry_run_*`), and `Current state backup saved to ...before_rollback...`.
- **Confirm safety snapshot & mock state.** Run `"$HARNESS" inspect --run-dir "$RUN_DIR" --output rollback/default-state.json`. Verify `access_list_backups` contains a new `access_list_2_before_rollback_*.json` file, `mock.current.items[].password` is `""`, `allow all` is present, and `blocklist_db.rows` is unchanged.
- **Explicit backup with non-sorted order.** Write `$RUN_DIR/scratch/custom_backup.json` with `name`, boolean `satisfy_any` and `pass_auth`, `items`, and `clients` holding `allow all` **before** two identical `deny` rules for an IP not in `blocklist.db`, then run `"$HARNESS" run --run-dir "$RUN_DIR" --evidence rollback/explicit.json -- rollback_access_list.sh "$RUN_DIR/scratch/custom_backup.json"`. Exit code `0`; `inspect` confirms `mock.current.clients` keeps `allow all` first (not deny-first sorted) and holds the duplicate `deny` once.
- **Confirm Apply re-adds active DB IP.** Run `"$HARNESS" run --run-dir "$RUN_DIR" --evidence rollback/reapply.json -- ngnix.sh --dry-run`. Exit code `0`; stderr lists the rolled-back IP under `IPs:` because `blocklist.db` still marks it active (`would change: true` alone can come from reordering).

## Gotchas

- Rollback has no `--dry-run` flag.
- Rollback does **not** touch `blocklist.db`; use `revoke_ip.sh` plus NPM UI deletion to permanently unblock an IP.
- If no non-tagged Apply backup exists, default rollback fails with exit `1` (`No backup files found for access list ...`, or `Backup directory not found: ...` before any backup was ever written; the latter also blocks an explicit outside path) even if `*_dry_run_*` or `*_before_rollback_*` files exist.
- Older backups may place `allow all` before `deny` rules; Rollback preserves that order deliberately.
- Files matching `access_list_<id>_*` that don't fit any known naming pattern emit a warning on stderr and are ignored by default selection.
