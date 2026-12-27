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
The authoritative, append-only set of **Client IPs** that must be denied. Every member becomes a **Deny Rule** at the next **Apply**; leaving the set is a manual act (**Unblock**).
_Avoid_: banlist, blacklist, IP list

**Malformed Line**:
A **Blocklist** line that is not a well-formed IPv4 address (CRLF remnant, whitespace, garbage from a manual edit). **Apply** rejects it at the trust boundary and reports it; it is never applied and never deleted from the **Blocklist**.
_Avoid_: bad line, invalid IP

**Access List**:
The named proxy policy that combines address rules (allow/deny) with basic-auth users. The live state this system mutates.
_Avoid_: ACL, firewall

**Deny Rule**:
An entry in the **Access List** that refuses traffic from one address. The live expression of a **Blocklist** member.
_Avoid_: ban, block entry

**Allow-all Rule**:
The catch-all allow entry that must always remain in the **Access List**, ordered after every **Deny Rule**, so blocking never locks everyone out.
_Avoid_: default allow, whitelist

**False Positive**:
A **Blocklist** member blocked by mistake — legitimate traffic that matched the filter.
_Avoid_: wrong ban

**Unblock**:
The manual removal of a **False Positive**: delete it from the **Blocklist** and delete its **Deny Rule** in the proxy UI. The only path to permanent revocation; no script performs it.
_Avoid_: rollback, unban

### Operations

**Scrape**:
Read recent matching proxy log lines and append newly seen **Suspicious Client IPs** to the **Blocklist**. Never removes entries.
_Avoid_: harvest, collect

**Apply**:
Add a **Deny Rule** for each **Blocklist** member not yet present in the **Access List**, preserving all existing rules and the **Allow-all Rule**. Adds only; never revokes.
_Avoid_: sync, push, update

**Pipeline**:
One **Scrape** followed by one **Apply**; aborts if either step fails.
_Avoid_: job, run

**Dry Run**:
A preview of an **Apply**: reports whether the **Access List** would change and which **Deny Rules** would be added, without changing the **Access List**. Not side-effect-free — it still reads live state and takes a **Backup**.
_Avoid_: test mode, simulation

**Backup**:
A snapshot of the whole **Access List**, taken before every mutation attempt — including **Dry Runs** and **Rollbacks**.
_Avoid_: dump, export

**Rollback**:
Restore the **Access List** from a **Backup**. Does not touch the **Blocklist**, so any rolled-back **Deny Rule** whose IP is still listed returns at the next **Apply**.
_Avoid_: undo, revert, unblock
