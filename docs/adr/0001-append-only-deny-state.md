# Append-only deny state; revocation is manual

The pipeline mutates a live Nginx Proxy Manager access list that guards the operator's own services, with no staging. We decided the blocklist is append-only and Apply only ever adds deny rules: it never removes rules absent from the blocklist, and Rollback restores a snapshot without editing the blocklist. The alternative — declarative sync, where the blocklist is the full desired state and missing rules get revoked — was rejected because a bad scrape or a stale state could then automatically unblock or lock out the operator; manual two-step Unblock keeps every revocation a deliberate human act.

## Amendment: Soft revocation in SQLite

With the Blocklist stored in SQLite (`blocklist.db`), rows remain append-only and are never deleted. Revoking a false positive (`bin/revoke_ip.sh <ipv4>`) sets `revoked_at` to a UTC timestamp instead of deleting the row:

- **Scrape** inserts with `INSERT OR IGNORE`, so a revoked IP is never reactivated on later log scans.
- **Apply** reads only active rows (`revoked_at = ''`), so revoked IPs are no longer added as deny rules.
- Removing the existing **Deny Rule** in the NPM UI remains manual; no script deletes deny rules.

## Consequences

- Rollback alone does not unblock an IP: the next Apply re-adds any deny whose IP is still active in `blocklist.db`. Completing an Unblock requires both running `bin/revoke_ip.sh <ipv4>` and deleting the rule in the NPM UI.
- Deny rules added manually in the UI survive every Apply, even if their IP is not in `blocklist.db`.
- Database backups include revocations so restoring a backup does not silently re-deny a revoked IP.
