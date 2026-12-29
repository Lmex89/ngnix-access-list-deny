# Migration Guide — Repository Reorganization

Executables moved from the repo root to `bin/`. Documentation moved to `docs/`.

## What changed

| Old location | New location |
|---|---|
| `main.sh` | `bin/main.sh` |
| `ngnix.sh` | `bin/ngnix.sh` |
| `rollback_access_list.sh` | `bin/rollback_access_list.sh` |
| `logs_reader_access_list.sh` | `bin/logs_reader_access_list.sh` |
| `AGENTS.md` | `docs/AGENTS.md` |
| `README.md` | `docs/README.md` |
| `CHECKLIST.md` | `docs/CHECKLIST.md` |

## Update your cron entry

**Before:**

```cron
*/5 * * * * cd /path/to/repo && bash main.sh >> pipeline_cron.log 2>&1
```

**After:**

```cron
*/5 * * * * cd /path/to/repo && bash bin/main.sh >> pipeline_cron.log 2>&1
```

## What did NOT move

These stay at the repo root — no changes needed:

- `.env`
- `blocklist.db` (replaces `client_ips.txt`, which is only the source of the one-time import)
- `logs.txt`
- `pipeline_status.log`
- `pipeline_cron.log`
- `access_list_backups/`
- `lib/`
- `tests/`
- `scripts/`

## Compatibility notes

- `main.sh` still probes for both `nignix.sh` and `ngnix.sh` (in `bin/`), so the typo-naming compatibility is preserved.
- All scripts resolve paths relative to their own location via `SCRIPT_DIR`, then use `SCRIPT_DIR/..` to reach the repo root for `lib/`, and by default for `.env`, `blocklist.db`, etc. (override with `CONFIG_DIR`, `STATE_DIR`, `LOG_DIR`; see `docs/README.md`).
- `scripts/lint.sh` discovers shell files via `find` — no changes needed.
