# IP Blocking

Automated denial of suspicious client traffic at the reverse proxy: scrape proxy logs, grow a blocklist, and push deny rules into a live Nginx Proxy Manager access list. Revocation is always manual.

## Language

### Blocking model

**Client IP**:
The IPv4 address of a request's source, as recorded in the proxy log. The unit of observation of this system.
_Avoid_: visitor IP, source address

**Suspicious Client IP**:
A **Client IP** seen in a log line that matches the suspicious-activity filter. A candidate for the **Blocklist**, not yet denied.
_Avoid_: bad IP, attacker

**Blocklist**:
The authoritative, append-only SQLite database (`blocklist.db`) of **Client IPs** that must be denied, recording when each IP was added (UTC), the first matching log line, and when (if ever) it was revoked. Entries are never deleted; active entries become **Deny Rules** at the next **Apply**. Imported entries have empty creation time and log line.
_Avoid_: banlist, blacklist, IP list

**Malformed Line**:
A **Blocklist** entry that is not a well-formed IPv4 address (CRLF remnant, whitespace, garbage). **Apply** and one-time import reject it at the trust boundary and report it; it is never applied and never deleted from the **Blocklist**.
_Avoid_: bad line, invalid IP

**Access List**:
The named proxy policy that combines address rules (allow/deny) with basic-auth users. The live state this system mutates.
_Avoid_: ACL, firewall

**Deny Rule**:
An entry in the **Access List** that refuses traffic from one address. The live expression of an active **Blocklist** member.
_Avoid_: ban, block entry

**Allow-all Rule**:
The catch-all allow entry that must always remain in the **Access List**, ordered after every **Deny Rule**, so blocking never locks everyone out.
_Avoid_: default allow, whitelist

**False Positive**:
A **Blocklist** member blocked by mistake — legitimate traffic that matched the filter.
_Avoid_: wrong ban

**Unblock**:
The manual revocation of a **False Positive**: run `bin/revoke_ip.sh <ipv4>` to mark its **Blocklist** row revoked (so **Scrape** never reactivates it and **Apply** ignores it) and delete its **Deny Rule** in the proxy UI. The only path to permanent revocation.
_Avoid_: rollback, unban

### Operations

**Scrape**:
Read recent matching proxy log lines and insert newly seen **Suspicious Client IPs** (with UTC creation time and first matching log line) into the **Blocklist**. Never removes or reactivates revoked entries, and backs up the database when no copy is as new as it.
_Avoid_: harvest, collect

**Apply**:
Add a **Deny Rule** for each active (non-revoked) **Blocklist** member not yet present in the **Access List**, preserving all existing rules and the **Allow-all Rule**. Adds only; never revokes.
_Avoid_: sync, push, update

**Pipeline**:
One **Scrape** followed by one **Apply**; aborts if either step fails.
_Avoid_: job, run

**Dry Run**:
A preview of an **Apply**: reports whether the **Access List** would change and which **Deny Rules** would be added, without changing the **Access List**. Not side-effect-free — it still reads live state and takes a **Backup**.
_Avoid_: test mode, simulation

**Backup**:
A saved copy of state. JSON snapshots of the whole **Access List** are taken before every Apply mutation, **Dry Run**, and **Rollback**. SQLite copies of the **Blocklist** database in `blocklist_backups/` are taken after it changes (by **Scrape** or on revocation, retried by a later run if one fails), retaining the last 30 copies.
_Avoid_: dump, export

**Rollback**:
Restore the **Access List** from a **Backup**. Does not touch the **Blocklist**, so any rolled-back **Deny Rule** whose IP is still active returns at the next **Apply**.
_Avoid_: undo, revert, unblock
