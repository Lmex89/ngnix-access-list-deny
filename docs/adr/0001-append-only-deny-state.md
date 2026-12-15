# Append-only deny state; revocation is manual

The pipeline mutates a live Nginx Proxy Manager access list that guards the operator's own services, with no staging. We decided the blocklist is append-only and Apply only ever adds deny rules: it never removes rules absent from the file, and Rollback restores a snapshot without editing the blocklist. The alternative — declarative sync, where the file is the full desired state and missing rules get revoked — was rejected because a bad scrape or a stale file could then automatically unblock or lock out the operator; manual two-step Unblock keeps every revocation a deliberate human act.

## Consequences

- Rollback alone does not unblock an IP: the next Apply re-adds any deny whose IP is still in the blocklist. Removing a false positive requires both deleting the file line and deleting the rule in the NPM UI.
- Deny rules added manually in the UI survive every Apply, even if their IP is not in the blocklist.