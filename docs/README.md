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

1. **Extract**—reads recent filtered log lines from Docker container and scrapes client IPs
2. **Validate**—rejects malformed or invalid IPs (strict IPv4 format + octet range check)
3. **Deduplicate**—stores only new IPs not already in `client_ips.txt`
4. **Apply**—adds those IPs as `deny` rules to Nginx Proxy Manager access list
5. **Backup**—saves full access list state as JSON before applying changes
6. **Safeties**—deny rules are placed before allow rules, allow-all is preserved, HTTP errors are caught explicitly, and rollback is available

## File reference

| File | Purpose |
|------|----------|
| `bin/logs_reader_access_list.sh` | Extract unique IPs from Docker logs matching filter pattern; append new ones to `client_ips.txt` |
| `bin/ngnix.sh` | Update Nginx Proxy Manager access list with deny rules for all IPs in `client_ips.txt` |
| `bin/main.sh` | Orchestrator: runs log extract, then access-list update; logs status to `pipeline_status.log` |
| `bin/rollback_access_list.sh` | Restore access list to a previous backup; saves safety snapshot before restoring |
| `client_ips.txt` | Persistent, growing list of all extracted IPs; manually edit to remove or add IPs |
| `access_list_backups/` | Auto-created backups as JSON; named `access_list_2_YYYYMMDD_HHMMSS.json` |

## Prerequisites

- Bash
- Docker CLI (for log reading)
- `curl`
- `jq`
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

Apply deny rules without running the reader (uses existing `client_ips.txt`):

```bash
bash bin/ngnix.sh
```

### Testing & local files

Test extraction against a local log file instead of Docker:

```bash
bash bin/logs_reader_access_list.sh ./path/to/my_logs.txt
```

This prints extracted IPs to stdout without modifying `client_ips.txt` unless new IPs are found.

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
- **Unfinished update**: `.apply_pending_<ACCESS_LIST_ID>` at the repo root means an update was sent but not confirmed, so deny rules may not be enforced yet. The next Apply re-sends it, and the file clears itself once that succeeds.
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

## Important notes

- **Git safety**: `.env` is in `.gitignore` — never commit credentials. Use `.env.example` for documentation.
- **IP list grows**: `client_ips.txt` is persistent and never auto-cleaned. Removing a false positive takes two manual steps: delete the line from `client_ips.txt` **and** delete the rule in the NPM UI. Rollback alone does not unblock — the next run re-adds any deny whose IP is still listed.
- **Script names**: `bin/main.sh` gracefully handles both `nignix.sh` and `ngnix.sh` naming for compatibility.
- **Allow-all rule**: Scripts automatically preserve an `allow all` rule in the access list to prevent lockout.
- **Status log**: `bin/main.sh`, `bin/ngnix.sh` and `bin/rollback_access_list.sh` write timestamped events (including curl/HTTP failures) to `pipeline_status.log` for monitoring.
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
