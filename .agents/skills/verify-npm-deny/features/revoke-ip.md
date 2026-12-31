# Revoke IP

Revoke IP soft-revokes a False Positive by setting a UTC `revoked_at` timestamp in `blocklist.db` (keeping the row so Scrape never reactivates it and Apply ignores it), saving a DB backup, logging the event, and reminding the operator to delete the Deny Rule manually in the NPM UI.

## Sub-features

- `revoke-active` sets `revoked_at` (UTC) for an active IP, logs it, reminds the operator to delete the NPM UI rule, and creates a `blocklist_backups/` copy.
- `revoke-already` exits `1` for an already-revoked IP while still repeating the NPM UI reminder and retrying a stale DB backup.
- `revoke-invalid` exits `1` for missing args, invalid IPv4 syntax/octets, unknown IP, or missing `blocklist.db`.
- `revoke-sticks` prevents both future Scrape (no reactivation) and future Apply (no new Deny Rule) from re-adding the revoked IP.

## How to get to it (user POV)

- Run `bash bin/revoke_ip.sh <ipv4>`.
- Run `bash bin/revoke_ip.sh --help`.

## Driving it with npm_verify.py

Preconditions:

- Isolated session started with `blocklist.db` containing an active IP (e.g., `198.51.100.10`).
- `npm_verify.py doctor --run-dir "$RUN_DIR"` reports `"ok": true` and `"blocklist_db_status": "present"`.

- **Revoke active IP.** Run `"$HARNESS" run --run-dir "$RUN_DIR" --evidence revoke/active.json -- revoke_ip.sh 198.51.100.10`. Exit code `0`; stdout prints `Revoked 198.51.100.10 at <UTC>`, the `Reminder: complete the Unblock...` line, and `Database backup saved to ...`.
- **Confirm DB & backup.** Run `"$HARNESS" inspect --run-dir "$RUN_DIR" --output revoke/active-state.json`. `blocklist_db.rows` still includes `198.51.100.10` with a non-empty UTC `revoked_at`, `blocklist_backups` contains a backup file, and `pipeline_status_tail` records `INFO: Revoked IP 198.51.100.10 in blocklist.db`.
- **Already-revoked retry.** Re-run `"$HARNESS" run --run-dir "$RUN_DIR" --evidence revoke/already.json -- revoke_ip.sh 198.51.100.10`. Exit code `1`; stderr prints `Error: IP is already revoked: 198.51.100.10`; stdout still repeats the NPM UI reminder.
- **Invalid/unknown rejections.** Run with `999.0.0.1` and with `203.0.113.250` (absent). Both exit `1` with clear stderr errors and do not alter existing rows.
- **Verify Scrape/Apply do not reactivate.** Scrape a fixture containing `[Client 198.51.100.10] bot`, then run `ngnix.sh --dry-run`. `inspect` confirms `revoked_at` stays set and the dry-run payload excludes `198.51.100.10` (if not already present in the mock Access List).

## Gotchas

- `revoke_ip.sh` never calls the NPM API — it does **not** remove an already-applied Deny Rule from NPM. Permanent Unblock always requires deleting that rule manually in the NPM UI.
- Rows are never deleted from `blocklist.db`; `revoked_at` is the only signal distinguishing revoked from active.
- If the DB backup fails after the SQL `UPDATE`, `revoke_ip.sh` exits `1` even though the revocation **is** committed; stderr notes this and the next Scrape or rerun retries the backup.
- `revoke_ip.sh` does not read `.env` (no NPM/Docker vars required). It uses `STATE_DIR` and `LOG_DIR`, but an invalid `CONFIG_DIR` override still makes it exit `1`.
