# ngnix-access-list-deny verification map

This directory is the maintained source for verifying the user-facing CLI behavior of `ngnix-access-list-deny`. Read this index before driving the scripts, then use the matching feature file as the recipe.

## Baseline preconditions

- Start a fresh isolated run with `npm_verify.py start --run-dir "$RUN_DIR"`.
- Never run against the live Nginx Proxy Manager server or the repo's real `blocklist.db`.
- Run `npm_verify.py doctor --run-dir "$RUN_DIR"` and require `"ok": true`, `"mock_port_owned"`, `"npm_auth"`, and `"env_targets_mock"`.
- Put any fixture log files, seed IP lists, or stub `docker` scripts under `"$RUN_DIR/scratch/"` so `stop` cleans them up.
- Never drive a mock server instance that was not started by this verification run.

## Driving conventions

- Invoke scripts through `npm_verify.py run --run-dir "$RUN_DIR" --evidence <feature>/<step>.json -- <script.sh> [args...]`.
- Treat every command and flag as literal.
- Do not call `lib/*.sh` internals directly to prove a user-facing feature.
- Do not remove `$RUN_DIR/evidence/` during cleanup; `npm_verify.py stop` removes only scratch state.

## Proof and skip reporting

- Capture command, stdout, stderr, and exit code via `--evidence <feature>/<step>.json`.
- Capture stored side effects (`blocklist.db`, mock Access List, `PUT` history, backups, pending markers, `pipeline_status.log`) via `npm_verify.py inspect --output <feature>/<step>-state.json`.
- For mutations, assert both the script output and the second read-only view from `inspect`.
- For dry-run, prove both what was skipped (`mock.update_count` unchanged) and what still ran (a `*_dry_run_*.json` backup was created).
- Report an unreachable path with the attempted command and concrete prerequisite (e.g., live Docker daemon or live NPM instance).
- Do not report a skipped entry point as verified through a different path.

## Feature entry contract

Each feature file starts with an H1 title and one paragraph describing the user-visible behavior. It then uses exactly four H2 sections in this order:

1. `Sub-features` lists short IDs with one line for each behavior.
2. `How to get to it (user POV)` lists every user entry point.
3. `Driving it with npm_verify.py` starts with `Preconditions:` and uses labeled bullets pairing each user action with an exact command and observable result.
4. `Gotchas` lists traps that can waste or invalidate a verification run.

## Features

- [Import Blocklist](./import-blocklist.md) covers one-time atomic creation of `blocklist.db`, malformed-line warnings, count verification, and refuse-to-overwrite.
- [Scrape](./scrape.md) covers fixture mode, Docker mode (via stubbed `docker`), IPv4 extraction/validation, `INSERT OR IGNORE`, zero-match success, and stale DB backups.
- [Apply](./apply.md) covers normal Apply, `--dry-run`, no-op skip, safety invariants (password blanking, allow-all, dedupe, deny-first), malformed DB rows, and `.apply_pending_<id>` retry.
- [Revoke IP](./revoke-ip.md) covers soft-revoking a False Positive, already-revoked retry behavior, invalid/unknown rejection, DB backups, and interaction with Scrape/Apply.
- [Rollback](./rollback.md) covers newest-Apply selection, excluding dry-run/safety backups, explicit target restore, safety snapshot, preserved client order, and non-touching of `blocklist.db`.
- [Pipeline](./pipeline.md) covers `bin/main.sh` orchestration of Scrape + Apply, abort-on-failure, and `pipeline_status.log` records.
