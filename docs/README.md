> **Note**: This is a personal self-hosted project built for my own home lab environment. It is provided as-is and is not intended for enterprise or production use.

# Nginx Access List Deny Automation

Automates deny-list updates in Nginx Proxy Manager using suspicious IPs extracted from Docker container logs. Detects and blocks bots, crawlers, and suspicious clients via configurable regex filtering.

## Quick Start

```bash
cp .env.example .env          # Copy config template
nano .env                      # Edit with real credentials and container info
bash bin/main.sh              # Run: extract IPs, apply deny rules
```

Your Nginx Proxy Manager access list is now updated with new deny rules and fully backed up.

## How it works

1. **Extract**—reads recent filtered log lines from Docker container and scrapes client IPs with their first matching log line
2. **Validate**—rejects malformed or invalid IPs (strict IPv4 format + octet range check)
3. **Deduplicate & store**—inserts only new IPs into `blocklist.db` (UTC creation time + first log line); revoked entries are never reactivated
4. **Apply**—adds active (non-revoked) IPs as `deny` rules to Nginx Proxy Manager access list
5. **Backup**—saves full access list state as JSON before Apply mutations, and copies `blocklist.db` into `blocklist_backups/` (last 30 copies) after it changes; a failed copy is retried by the next Scrape or revoke
6. **Safeties**—deny rules are placed before allow rules, allow-all is preserved, HTTP errors are caught explicitly, and rollback is available

## File reference

| File | Purpose |
|------|----------|
| `bin/logs_reader_access_list.sh` | Extract unique IPs and first matching log lines from Docker logs; insert new ones into `blocklist.db` and back up the DB if it has no up-to-date copy |
| `bin/ngnix.sh` | Update Nginx Proxy Manager access list with deny rules for all active IPs in `blocklist.db` |
| `bin/main.sh` | Orchestrator: runs log extract, then access-list update; logs status to `pipeline_status.log` |
| `bin/rollback_access_list.sh` | Restore access list to a previous backup; saves safety snapshot before restoring |
| `bin/revoke_ip.sh` | Soft-revoke one Client IP in `blocklist.db`, save a DB backup, and remind to delete the rule in the NPM UI |
| `bin/import_blocklist.sh` | One-time atomic import from `client_ips.txt` (or given path) into a new `blocklist.db` |
| `blocklist.db` | Authoritative SQLite Blocklist (gitignored); created only by `bin/import_blocklist.sh` |
| `blocklist_backups/` | SQLite copies of `blocklist.db` (gitignored); keeps the last 30 copies |
| `access_list_backups/` | Auto-created Access List backups as JSON; named `access_list_2_YYYYMMDD_HHMMSS.json` |

## Prerequisites

- Bash
- Docker CLI (for log reading)
- `curl`
- `jq`
- `sqlite3`
- Network access to your Nginx Proxy Manager API

## Setup

1. **Copy config template**:

   ```bash
   cp .env.example .env
   ```

2. **Edit `.env` with your values**:

   ```bash
   nano .env
   ```

3. **Optional — make scripts executable**:

   ```bash
   chmod +x bin/logs_reader_access_list.sh bin/ngnix.sh bin/main.sh bin/rollback_access_list.sh
   ```

## Configuration (`.env`)

### Nginx Proxy Manager

- `NPM_URL` — API base URL, typically `http://127.0.0.1:81/api` (or your external IP)
- `NPM_EMAIL` — Admin email used to authenticate
- `NPM_PASSWORD` — Admin password
- `ACCESS_LIST_ID` — Numeric ID of the access list to update (check NPM UI)

### Docker & Logging

- `DOCKER_CONTAINER_NAME` — Name of container running Nginx or your app
- `DOCKER_CONTAINER_LOG` — Path to log file inside container (e.g., `/data/logs/proxy-host-9_access.log`)
- `FILTER_PATTERN` — Regex to match suspicious entries; example: `bot|crawl|wp|env|.git|config.js|aws|docker`
- `LINES_TO_READ` — Number of recent log lines to process in each run (e.g., `200`)

### Paths (optional)

All paths default to the repository root when unset, so existing `git clone` installs are unchanged:

- `CONFIG_DIR` — Directory containing `.env` (default: repo root)
- `STATE_DIR` — Directory containing `blocklist.db`, `blocklist_backups/`, `access_list_backups/`, and `.apply_pending_<id>` (default: repo root)
- `LOG_DIR` — Directory containing `pipeline_status.log` and `logs.txt` (default: repo root)

Set these in the process environment only; defining any of them in `.env` is an error. An
override must be an absolute path to an existing directory (`STATE_DIR` and `LOG_DIR` also
writable); scripts never create it. Manual runs (revoke, import, rollback, etc.) need the same
variables as cron, or they act on the repo-root defaults.

### `.env` format

Every non-blank, non-comment line must be `KEY=VALUE` (optional surrounding quotes are stripped;
values are never shell-expanded). Any other line, including an `export KEY=VALUE` prefix, makes
the scripts abort with `Malformed line in …`. Missing `.env` or an unset required variable also
aborts with a clear error.

### Filter Pattern Tips

- Match request paths: `wp-admin|env.local|config.php`
- Match user agents: `bot|crawler|scrapy|curl`
- Match both: `(wp-admin|wp-login|.git|config).*(bot|curl|python)`

## Commands

### Full pipeline (recommended)

```bash
bash bin/main.sh
```

Extracts IPs from logs, applies deny rules, logs status to `pipeline_status.log`, and creates a backup when the access list is going to change.

### Step by step

Run only log extraction:

```bash
bash bin/logs_reader_access_list.sh
```

Preview planned deny rules without applying them (dry-run):

```bash
bash bin/ngnix.sh --dry-run
```

`--dry-run` prints the exact PUT payload as JSON to stdout (banners stay on stderr, including `Access list would change: true|false`).

Apply deny rules without running the reader (uses existing active rows in `blocklist.db`):

```bash
bash bin/ngnix.sh
```

Revoke a false positive (sets `revoked_at`, backs up `blocklist.db`, does not remove the NPM UI rule):

```bash
bash bin/revoke_ip.sh 203.0.113.5
```

Then delete the corresponding Deny Rule manually in the Nginx Proxy Manager UI.

One-time import from `client_ips.txt` into a new `blocklist.db`:

```bash
bash bin/import_blocklist.sh
```

(Pass an optional path argument to import from a saved copy. Refuses to run if `blocklist.db` already exists.)

### Cutover (from `client_ips.txt` to `blocklist.db`)

1. Pause the cron schedule.
2. Record the current Dry Run payload, stdout only: `bash bin/ngnix.sh --dry-run > "$HOME/dry_run_before.json"`.
3. Save a copy of `client_ips.txt` outside the repo.
4. Pull/merge the SQLite changes.
5. Run `bash bin/import_blocklist.sh` and verify the reported counts match.
6. Run `bash bin/ngnix.sh --dry-run > "$HOME/dry_run_after.json"` and confirm `diff "$HOME/dry_run_before.json" "$HOME/dry_run_after.json"` prints nothing. Do not compare stderr: its IP list is now sorted by IP.
7. Resume the cron schedule and inspect `tail -n 20 pipeline_status.log`.
8. Only after verifying live operation, untrack the old `client_ips.txt` (`git rm --cached client_ips.txt`).

### Way back (reverting to `client_ips.txt`)

To revert without losing IPs added after cutover:

1. Pause the cron schedule.
2. Export active IPs from `blocklist.db` into a private directory outside the repo (the database holds log lines, so avoid shared paths like `/tmp`):
   ```bash
   mkdir -m 700 "$HOME/blocklist-wayback"
   sqlite3 "${STATE_DIR:-.}/blocklist.db" "SELECT ip FROM blocklist WHERE revoked_at = '' ORDER BY ip;" > "$HOME/blocklist-wayback/active_ips_export.txt"
   ```
3. Move the database, any `blocklist.db-*` sidecars, and the copies out of the repo. Reverting also reverts `.gitignore`, and a leftover `blocklist.db` blocks a later import:
   ```bash
   mv "${STATE_DIR:-.}"/blocklist.db* "${STATE_DIR:-.}/blocklist_backups" "$HOME/blocklist-wayback/"
   ```
4. Revert the repo checkout to the pre-SQLite commit.
5. Restore `client_ips.txt` from the export (`cp "$HOME/blocklist-wayback/active_ips_export.txt" client_ips.txt`).
6. Resume the cron schedule.

### Testing & local files

Test extraction against a local log file instead of Docker:

```bash
bash bin/logs_reader_access_list.sh ./path/to/my_logs.txt
```

This prints extracted IPs to stdout and inserts any new ones into `blocklist.db` (creating a backup in `blocklist_backups/` if no copy is as new as the database).

### Isolated end-to-end verification

To exercise any `bin/*.sh` script end to end without touching the live Nginx Proxy Manager server or your repo `blocklist.db`, use the project-local verification harness documented in `.agents/skills/verify-npm-deny/SKILL.md` (with per-feature recipes in `.agents/skills/verify-npm-deny/features/README.md`):

```bash
HARNESS=".agents/skills/verify-npm-deny/scripts/npm_verify.py"
RUN_DIR="/tmp/npm-deny-verify-$(date +%Y%m%d-%H%M%S)"

"$HARNESS" start --run-dir "$RUN_DIR"                                          # isolated dirs + mock NPM API
"$HARNESS" doctor --run-dir "$RUN_DIR"                                         # read-only health/ownership check
"$HARNESS" run --run-dir "$RUN_DIR" --evidence apply/dry-run.json -- ngnix.sh --dry-run
"$HARNESS" inspect --run-dir "$RUN_DIR" --output apply/dry-run-state.json      # mock state, DB, backups, logs
"$HARNESS" stop --run-dir "$RUN_DIR"                                           # kills mock PID, keeps evidence/
```

Pass `--seed-ips <file>` to `start` to initialize `blocklist.db` via `bin/import_blocklist.sh`, or `--seed-list <json>` to set an initial mock Access List. Use `$HARNESS config --run-dir "$RUN_DIR" --put-status 500 --put-saves-on-error true` to simulate NPM failures, and `--env KEY=VALUE` on `run` for overrides (such as a stubbed `docker` on `PATH` for Docker-mode Scrape or `bin/main.sh`). Evidence files under `$RUN_DIR/evidence/` survive `stop`.

In an agent session, invoke the `verify-npm-deny` skill to drive a feature recipe, or run `/maintain-verification-skill` after changing pipeline behavior to keep the feature map in sync.

### Rollback & recovery

Restore from latest backup:

```bash
bash bin/rollback_access_list.sh
```

Restore from specific backup by filename:

```bash
bash bin/rollback_access_list.sh access_list_2_20260410_121530.json
```

Or by full path:

```bash
bash bin/rollback_access_list.sh ./access_list_backups/access_list_2_20260410_121530.json
```

## Backups & safety

- **Auto-backup on update**: When `bin/ngnix.sh` is going to write (and on every `--dry-run`), it saves the full current access list to `access_list_backups/` with timestamp. A run with no changes writes nothing.
- **Unfinished update**: `.apply_pending_<ACCESS_LIST_ID>` in `STATE_DIR` means an update was sent but not confirmed, so deny rules may not be enforced yet. The next Apply re-sends it, and the file clears itself once that succeeds.
- **Safety backup before restore**: When `bin/rollback_access_list.sh` runs, it saves current state before restoring from backup.
- **Default restore target**: With no argument, rollback restores the newest Apply backup. `*_dry_run_*` backups and `*_before_rollback_*` safety snapshots are skipped; pass one explicitly to restore it. Rollback also dedupes rules and blanks passwords.
- **Rule order on restore**: Rollback restores the backup's original order. Older backups may put allow rules before deny rules; check the order after restoring.
- **Backup format**: Plain JSON, human-readable, includes all rules, items, and metadata.
- **Never deleted**: Backups are kept indefinitely; manually clean up old ones or add retention to `.gitignore`.

## Running on schedule (cron)

To automatically extract and update deny rules every hour:

```bash
# Run `crontab -e` and add:
0 * * * * cd /path/to/scripts && bash bin/main.sh >> logs/main.log 2>&1
```

Or every 30 minutes:

```bash
*/30 * * * * cd /path/to/scripts && bash bin/main.sh >> logs/main.log 2>&1
```

With custom paths (the directories must already exist):

```bash
0 * * * * cd /path/to/scripts && CONFIG_DIR=/etc/npm-deny STATE_DIR=/var/lib/npm-deny LOG_DIR=/var/log/npm-deny bash bin/main.sh >> logs/main.log 2>&1
```

## Important notes

- **Git safety**: `.env`, `blocklist.db`, `blocklist.db-*`, and `blocklist_backups/` are in `.gitignore` — never commit credentials or database files containing log lines. Use `.env.example` for documentation.
- **Blocklist grows (append-only)**: `blocklist.db` rows are never deleted. Removing a false positive takes two manual steps: run `bash bin/revoke_ip.sh <ipv4>` **and** delete the rule in the NPM UI. Rollback alone does not unblock — the next run re-adds any deny whose IP is still active.
- **Script names**: `bin/main.sh` gracefully handles both `nignix.sh` and `ngnix.sh` naming for compatibility.
- **Allow-all rule**: Scripts automatically preserve an `allow all` rule in the access list to prevent lockout.
- **Status log**: `bin/main.sh`, `bin/ngnix.sh`, `bin/rollback_access_list.sh` and `bin/revoke_ip.sh` write timestamped events (including curl/HTTP failures) to `pipeline_status.log` for monitoring.
- **Timeouts**: NPM requests use a 10s connect / 30s total timeout; override with `NPM_CONNECT_TIMEOUT` / `NPM_MAX_TIME`.
- **Dry-run**: Use `bin/ngnix.sh --dry-run` to preview changes before applying them to your access list.
- **Strict error handling**: All scripts fail on unset variables, pipeline errors (`set -Eeuo pipefail`), and catch API HTTP errors (4xx/5xx) explicitly.

## Troubleshooting

**Missing variable error**
- Verify `.env` exists: `ls -la .env`
- Verify all required variables are set: `grep -E "^[A-Z_]+" .env`

**Empty IP extraction**
- Check container logs manually: `docker exec CONTAINER_NAME tail -f LOG_PATH | grep -iE "FILTER_PATTERN"`
- Try a broader filter: `.*` to match all lines
- Increase `LINES_TO_READ` to scan more history

**API authentication fails**
- Verify credentials are correct in `.env`
- Test manually: `curl -X POST http://NPM_URL/tokens -d '{"identity":"EMAIL", "secret":"PASSWORD"}'`
- Check network/firewall access to NPM server

**Deny rules not appearing in NPM UI**
- Refresh the access list page in browser
- Check for JSON errors: `jq empty access_list_backups/*.json`
- Verify `ACCESS_LIST_ID` matches the list you're editing in NPM

## See also

- [docs/CODING_STANDARDS.md](docs/CODING_STANDARDS.md) — coding conventions, style rules, and quality checks
- [GLOSSARY.md](GLOSSARY.md) — canonical domain vocabulary (Blocklist, Apply, Unblock, Rollback, …)
- [docs/adr/0001-append-only-deny-state.md](docs/adr/0001-append-only-deny-state.md) — why denies are append-only and revocation is manual
- [SECURITY.md](SECURITY.md) — credentials management and best practices
- Nginx Proxy Manager docs: https://nginxproxymanager.com
