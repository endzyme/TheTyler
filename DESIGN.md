# The Tyler — System Design Document

## Overview

This system provides a lightweight, self-hostable IP allowlist manager. It allows trusted users to authorize their IP address via a magic link email flow, and automatically propagates that allowlist to one or more protected servers via a persistent gRPC connection. The protected server uses nftables to enforce the allowlist at the kernel level, making the protected TCP ports invisible to unauthorized IPs.

The system is intentionally minimal. It is not highly available, not horizontally scalable, and not designed for large teams. It is designed to be easy to run at home or on a cheap VPS with minimal operational overhead.

---

## Architecture

```
User (browser)
    │
    ▼
Web App (auth-e.domainx.com)        ← Go service
    │  - Magic link email flow
    │  - IP record storage (SQLite)
    │  - Admin panel
    │  - gRPC server (streams AllowlistSnapshot)
    │
    ▲ outbound gRPC (sync client connects out)
    │
Sync Client (protected server)      ← Go binary, systemd unit
    │  - Receives AllowlistSnapshot
    │  - Replaces nftables set contents atomically
    │  - Periodic ensure() for rule integrity
    │
    ▼
nftables (kernel)
    │  - Named sets: the_tyler_allowed_ips, ...
    │  - Dedicated chain: the_tyler_allowlist
    │  - Jump rule in input chain
    │
    ▼
Protected Service (port 8920)
```

---

## Components

### Web App

A Go HTTP server with server-rendered HTML using `html/template` and HTMX for interactivity. Deployed as a single binary.

**Responsibilities:**
- Serve the email submission form
- Send magic link emails
- Serve the magic link confirmation page (shows IP, requires explicit authorization)
- Store authorized email addresses and IP records with timestamps
- Filter IP records older than the TTL (90 days by default) from snapshots (TTL enforcement)
- Stream `AllowlistSnapshot` to connected sync clients via gRPC
- Push a fresh snapshot to connected clients when the allowlist changes, and hourly so that expired IPs drop out
- Serve the admin panel for managing authorized emails, IP records and API keys

**Packages** (`web-app/internal`):
- `access` holds the rules for who is allowed. Every change to emails, IPs, API keys or key networks goes through it, so the check, the write and the signal to connected clients happen together. It also builds each client's snapshot and runs the hourly expiry.
- `handler` (HTTP) and `grpc` (streaming) call `access`. Handlers can read the database for display, but only through an interface that has no access-changing methods.

**Key design decisions:**
- The web app is the single source of truth for the allowlist
- It has no knowledge of ports, services, or what the sync client does with the IP list
- Only one instance should run at a time (see Known Gaps)
- The authorized email list is managed via the admin panel, accessible only to admin emails defined at startup

### Sync Client

A Go binary managed by systemd on the protected server.

**Responsibilities:**
- Connect outbound to the web app gRPC server on startup
- Authenticate with a long random API key sent as gRPC metadata
- Receive `AllowlistSnapshot` streams and atomically update the nftables set
- Run `ensure()` on startup, every 5 minutes, and on gRPC reconnect
- Fail open on disconnect — leave existing rules in place until a fresh snapshot arrives (see [Expiry While Disconnected](#expiry-while-disconnected))
- Reconnect with exponential backoff on connection loss

**ensure() steps:**
1. Check that the nftables table exists. The operator must create it, along with its `input` chain; without them no rules are applied and a warning is logged
2. Create the named sets if missing, and refresh the port and always-allowed sets
3. Create the dedicated chain if missing, or rebuild its rules if any are missing or unexpected
4. Append the jump rule to the `input` chain if missing; warn if it sits earlier than the last two rules
5. Replace the allowed IPs with the latest snapshot

Before the first snapshot arrives, existing rules are left alone. If there are none, as after a reboot, the structure is created with only `ALWAYS_ALLOW_IPS`, so the protected ports are closed to users until a snapshot arrives.

### nftables Structure

The `the_tyler_*` sets and chain are owned by the sync client; no other process should modify them. The table and its `input` chain belong to the operator. With the default port, the result looks like this. The `always_allowed` sets and their rules exist only when `ALWAYS_ALLOW_IPS` or per-key networks are configured:

```nft
table inet filter {
  set the_tyler_allowed_ips       { type ipv4_addr; }
  set the_tyler_allowed_ips_v6    { type ipv6_addr; flags interval; }
  set the_tyler_always_allowed    { type ipv4_addr; flags interval; }
  set the_tyler_always_allowed_v6 { type ipv6_addr; flags interval; }
  set the_tyler_ports             { type inet_service; flags interval; elements = { 8920 } }

  chain the_tyler_allowlist {
    ip saddr @the_tyler_always_allowed accept
    ip6 saddr @the_tyler_always_allowed_v6 accept
    ip saddr @the_tyler_allowed_ips accept
    ip6 saddr @the_tyler_allowed_ips_v6 accept
    drop
  }

  chain input {
    type filter hook input priority 0; policy drop;
    ct state established,related accept
    iif lo accept
    # ... other rules managed outside this system
    tcp dport @the_tyler_ports jump the_tyler_allowlist
  }
}
```

A snapshot replaces the allowed IPs in one transaction, so there is no window between old and new contents. The rules change only when they are missing or do not match the expected structure.

Only TCP traffic in the `input` chain is filtered. See [Forwarded Ports and UDP](#forwarded-ports-and-udp).

---

## Auth Flows

### User IP Authorization

```
1. User visits auth-e.domainx.com
2. Submits their email address
3. App checks email against authorized email list
4. If authorized: sends magic link email
5. Response is always "Check Your Email" (no enumeration)
6. User clicks link FROM the network they want to authorize; this uses up the link
   and starts a 30-day session
7. Page shows their current IP, e.g. 203.0.113.47, and an "Authorize this IP" button
8. User clicks it; the app checks again that the email is authorized
9. IP is stored with authed_at timestamp
10. Fresh AllowlistSnapshot is pushed to all connected sync clients
11. Each client atomically updates its nftables set
12. User sees: "203.0.113.47 has been authorized"
```

Visiting the site again from a live IP while signed in restarts its TTL.

If the token is expired or already used, the page shows a clear message with a link back to the email submission form.

### Admin Access

Admin emails are defined at startup via the `ADMIN_EMAILS` environment variable. Admins authenticate via the same magic link flow. If the email that completes the magic link flow is in the admin list, the admin panel is accessible.

### Sync Client Authentication

The sync client authenticates to the web app gRPC server using a long random API key (256-bit, base64 encoded) sent as gRPC metadata on every request:

```
authorization: Bearer <key>
```

Keys are generated in the admin panel ("API Keys"), stored server-side as a bcrypt hash of the salted key, and shown to the admin exactly once. The sync client is configured with the plaintext key via environment variable. Keys can be disabled from the admin panel without affecting other clients.

### Per-Key Operator Networks

Beyond the global user allowlist, an admin can assign **CIDR networks to a specific API key** from the admin panel (inline under each key). These are operator grants — an office range, a VPN egress, a monitoring host — that are **not tied to any user and never expire**. They are scoped to the key: each connected sync client receives only the networks assigned to the key it authenticated with, carried in the `cidrs` field of `AllowlistSnapshot` (the `ips` field remains the global, shared user allowlist).

On the client these networks are consolidated with the locally-configured `ALWAYS_ALLOW_IPS` and land in the same static "always-allowed" nftables sets. Because nftables interval sets reject overlapping or duplicate elements, the client **merges** the two sources into a minimal, non-overlapping set per address family (via `go4.org/netipx`) before applying them — so a server-pushed range that overlaps a locally-configured one is coalesced rather than rejected. Editing a key's CIDRs pushes a fresh snapshot to just that key's connected clients immediately; disabling a key drops its networks before its stream is closed. User IPs already on that client stay; see [Expiry While Disconnected](#expiry-while-disconnected).

### Magic Link Token Security

Tokens are short-lived (15 minutes by default), single-use, and signed with HMAC-SHA256. Opening the link uses it up, before the IP is confirmed, so a mail scanner that follows links can spend it first. The email containing the token is intentionally low-information — a link and a line of instructions, with nothing about the service being protected. The IP being authorized is shown only on the page after the link is opened.

---

## Email Design

### Contextual Secrecy

The magic link email is intentionally minimal. It must not contain:
- The name or description of the service being protected
- The domain or port being unlocked
- The user's current IP address
- Any information that would be useful to an interceptor

The email contains only:
- A single magic link URL
- A brief instruction, with a note that the link expires and works once

The link itself reveals the web app's domain.

All context is deferred to the confirmation page on the web app, which is served over TLS and only meaningful after the token is validated. An intercepted link gives the interceptor a 30-day session as that user: they can add IPs of their own, and **if the user is an admin, they get the admin panel**. Short token expiry and single use narrow the window for this, so admin mailboxes deserve the most protection.

### Email Providers

The email sending layer is abstracted behind a driver interface, selected with the `EMAIL_DRIVER` environment variable.

| Driver | Notes |
|--------|-------|
| `smtp` | Works with Proton Mail, Gmail app passwords, self-hosted Postfix, or any provider with an SMTP endpoint. Uses STARTTLS when the server offers it; implicit TLS (port 465) is not supported |
| `resend` | Resend HTTP API; needs an API key and a sender address |

For self-hosters using Proton Mail: use the `smtp` driver with `smtp.protonmail.ch:587`. Note that this is standard SMTP submission — end-to-end encryption to recipients is not available programmatically. The contextual secrecy approach described above makes this a non-issue.

---

## TTL and Record Lifecycle

- Each `(email, ip)` combination is unique — a user holds at most one record per IP. Re-authorizing or refreshing updates the existing record's `authed_at` in place rather than inserting a duplicate.
- IP records include an `authed_at` timestamp set at authorization time
- A record is **live** while `authed_at` is within the TTL (default 90 days) and **expired** once it ages past it. The admin panel shows this status per record.
- Records that are expired are excluded from `AllowlistSnapshot` responses
- TTL is enforced entirely on the web app side; the sync client has no TTL logic
- When a record ages out, the next snapshot omits that IP. Snapshots are pushed on every change and at least about once an hour, so removal can lag expiry by about an hour on connected clients
- Expired records are **not** deleted from the database. Instead the user can sign in again and refresh the same IP with a single "Reauthorize" click — no full re-authorization from scratch is required.
- A background job emails the user once when their IP expires, telling them they can sign in to refresh it. The notification flag is cleared whenever the record is refreshed, so a future lapse notifies again. De-authorized emails are excluded so a removed user is never invited back. The same job prunes stale single-use token records.
- Removing an email from the authorized list deletes its IP records in the same transaction and pushes a fresh snapshot, so connected clients block those IPs at once rather than waiting for the TTL. An IP that another authorized user also holds stays allowed. Connections already open continue if the operator's ruleset accepts established traffic.

---

## Configuration

### Web App Environment Variables

```env
# Admin
ADMIN_EMAILS=you@example.com,other@example.com

# Auth
MAGIC_LINK_SECRET=<256-bit random base64>   # Signs magic link tokens
API_KEY_SALT=<random salt>                  # For hashing sync client API keys

# Email
EMAIL_DRIVER=smtp                           # smtp | resend
SMTP_HOST=smtp.protonmail.ch               # SMTP driver
SMTP_PORT=587
SMTP_USER=you@proton.me
SMTP_PASS=<app password>
SMTP_FROM=you@proton.me
RESEND_API_KEY=re_...                       # Resend driver
RESEND_FROM=noreply@example.com

# App
BASE_URL=https://auth-e.domainx.com
TOKEN_EXPIRY_MINUTES=15
IP_TTL_DAYS=90
HTTP_PORT=8080
GRPC_PORT=9090
TRUST_PROXY=true                            # Only behind a proxy that overwrites X-Forwarded-For

# Database
DATABASE_URL=./data/app.db                  # Path to the SQLite file
```

### Sync Client Environment Variables

```env
GRPC_SERVER=localhost:9090
DEV_ALLOW_INSECURE_GRPC=true                # Same host only; elsewhere TLS is required
API_KEY=<plaintext key from admin panel>
ENSURE_INTERVAL_SECONDS=300
NFT_TABLE=inet filter
NFT_PORTS=8920                              # Comma-separated ports and ranges
ALWAYS_ALLOW_IPS=10.0.0.0/8                 # Optional; never expires
```

---

## Hosting

### Tested Setup

The web app, Caddy and the sync client run on one Linux host under systemd. Caddy terminates TLS for the web app, and the sync client reaches gRPC over loopback. The [Ubuntu install guide](docs/ubuntu-install.md) covers this, including the systemd units, which run the sync client as an unprivileged user with only `CAP_NET_ADMIN`.

```
auth-e.domainx.com {
    reverse_proxy localhost:8080
}
```

### Untested Setups

**Sync clients on other networks.** The design allows this, but it has not been run. The sync client requires TLS, and the web app serves gRPC in plain text on its own port, so a proxy that supports gRPC must terminate TLS in front of that port.

**Managed platforms.** None has been tried. A suitable platform must run one long-lived instance with a persistent volume for SQLite, and expose both the HTTP port and the gRPC port, with TLS in front of gRPC. Platforms that expose a single public port per service, or whose HTTP proxy does not pass gRPC through, cannot serve remote sync clients as is. Serverless platforms are not suitable, because sync clients hold a stream open.

---

## Architecture Decisions

Reviewed 2026-12-28. Each decision stands until its "revisit when" condition is met.

| Decision | Why | Revisit when |
|----------|-----|--------------|
| One user allowlist shared by every sync client | One list to manage. Anyone authorized can reach every protected server; only operator CIDRs are scoped to a key. | Services for different groups of people need protecting |
| Only the web app knows when access expires | Sync clients stay small and need no TTL logic. The cost is described in [Expiry While Disconnected](#expiry-while-disconnected). | Long outages must not extend access |
| Sync clients connect outbound to the web app | Protected servers need no open port for syncing, and by design can sit on other networks (untested). | — |
| Every update carries the full allowlist | A missed message cannot leave a client out of step. Cost grows with users times clients. | The list reaches many thousands of addresses |
| HTTP, gRPC and SQLite run in one process | One thing to deploy and back up, and notifying clients is an in-memory call. This is why only a single instance can run. | High availability is needed; storage and client notification must then change together |
| Three Go modules in one repository, linked by `replace` | The sync client does not pull in web or SQLite dependencies, and contract changes land in one commit. The cost is that `go install` does not work. | Someone outside the repository needs the contract as a versioned module |
| Sessions are signed cookies with no server-side record | Nothing to store or clean up. One session cannot be cancelled, so handlers must recheck access. | Users need to sign out other devices |
| Schema changes are checks run at startup | Enough for a handful of tables. There is no schema version number. | A change has to rewrite existing data |

---

## Known Gaps and Constraints

### Expiry While Disconnected

A sync client that cannot reach the web app keeps applying the last allowlist it received, with no time limit. IPs that expire or are removed in the meantime keep access until it reconnects. The same applies to a client whose API key is disabled: its operator CIDRs are removed, but the user IPs it already had stay in place.

To cut off access on such a server, remove the addresses from its nftables sets with the sync client stopped; while running, it restores the last list.

### Single Instance Only

The web app must run as a single instance. Multiple instances would each maintain their own set of connected gRPC sync clients, resulting in inconsistent snapshot delivery — some sync clients would be connected to one instance, others to another, and IP additions on one instance would not be pushed to clients connected to the other.

This is an intentional tradeoff for MVP simplicity. High availability is not a design goal. If the web app goes down, sync clients fail open (existing nftables rules remain in place) until it recovers.

Mitigation: run it under a supervisor with automatic restarts, such as systemd, to minimize downtime.

### Rate Limiting

`POST /submit` accepts 5 submissions per client IP every 5 minutes (IPv6 clients are counted per `/64`). Extra submissions get the normal response but send nothing. Counts are kept in memory and reset on restart. Mail is only ever sent to authorized addresses, so the form cannot be used to mail strangers, but someone who knows an authorized address can send that person repeated links from many IPs. Add a limit at the reverse proxy or CDN if that matters.

### Forwarded Ports and UDP

The sync client adds its jump rule to the `input` chain and matches TCP only. Traffic to ports published by Docker is normally rewritten and passes through the `forward` chain, so the allowlist does not apply to it. UDP, including HTTP/3, is not matched either.

Mitigation: run the service directly on the host, use host networking, or publish the container port on loopback behind a proxy on the host. Support for the `forward` chain is listed in [TODO.md](TODO.md).

### nftables Rule Position

The `ensure()` function can detect if the jump rule is absent and add it, but cannot safely reorder rules it does not own. If another process inserts a broad `drop` rule above the jump rule, traffic to the protected ports will be dropped even for authorized IPs. The sync client does not detect this. Likewise, a broad `accept` above the jump rule bypasses the allowlist. It warns only when the jump rule is followed by two or more other rules.

Mitigation: avoid broad rules in the input chain above the jump rule.

### IPv6

Both IPv4 and IPv6 are supported. The two families cannot share a single
nftables set (an IPv4 key is 4 bytes, an IPv6 key is 16), so the sync client
maintains a parallel `ipv6_addr` interval set (`the_tyler_allowed_ips_v6`)
alongside the IPv4 `the_tyler_allowed_ips` set, with a matching
`ip6 saddr @… accept` rule ahead of the `drop`. Which families are managed
follows the table family: an `inet` table carries both, `ip` only IPv4, `ip6`
only IPv6.

**Granularity.** An individual `/128` is not a stable identifier — privacy
extensions (RFC 8981) rotate the host bits on home and mobile networks alike,
and on cellular the whole `/64` is a single device's allocation. So an IPv6
client is authorized at its **`/64` prefix**, not its exact address. The web app
canonicalizes the source address with `net/netip` and stores the masked prefix
(e.g. `2001:db8:abcd:1234::/64`); the sync client encodes each prefix as a
half-open interval. This is the direct analogue of IPv4, where a single public
address already covers an entire NAT'd household, and it keeps a user authorized
as their address rotates within the `/64`. The prefix length is fixed at `/64`;
detecting a client's true delegated prefix from a request is not possible (it is
not carried in the packet), so no per-user or per-family override is attempted.

**One family per visit.** A visit authorizes only the address family the browser
used. A user who loads the web app over IPv6 but reaches the protected service
over IPv4 must authorize both addresses.

**Residual limitations.** Some ISPs — notably several German providers — rotate
the entire delegated prefix, often every 24 hours, so even the `/64` changes and
affected users re-authorize at that cadence (the same as they already do for
rotating IPv4 addresses); an operator whose ISP rotates within a stable `/56`
can widen the static bypass via `ALWAYS_ALLOW_IPS`. And a mobile device reaching
an IPv4-only service through NAT64/CGNAT may present shifting source addresses
regardless of family — a general limitation of IP allowlisting, not an IPv6 one.

### Shared / NAT IPs

If a user authorizes their IP from a shared network (corporate, university, CGNAT), all users behind that NAT will gain access. This is a fundamental limitation of IP-based allowlisting.

### Kubernetes / Container Environments

The sync client directly manipulates the host's nftables rules, which requires running on a VM or bare metal host with `CAP_NET_ADMIN`. Running it inside a Docker container or Kubernetes pod is untested.

**Adaptation path for Kubernetes:** The gRPC sync architecture is well-suited to adaptation as a Kubernetes controller. Instead of manipulating nftables, a controller could watch the `AllowlistSnapshot` stream and reconcile `NetworkPolicy` resources in the cluster to achieve equivalent access control. This is not implemented in the base release but is a natural extension of the design given the clean separation between the web app (source of truth) and the sync client (enforcement mechanism).

---

## Monorepo Structure

```
/
├── web-app/                  # Go HTTP + gRPC server
├── nftables-sync-client/     # Go nftables sync binary
├── proto/                    # Shared protobuf definitions and generated code
├── docs/
│   └── ubuntu-install.md     # Install guide: web app, Caddy and sync client on one host
├── examples/                 # Config and systemd timer for the update script
└── scripts/
    └── the-tyler-update.sh   # Installs new releases
```

---

## Security Properties

| Property | Mechanism |
|----------|-----------|
| Protected TCP ports invisible to scanners | nftables DROP (not REJECT) for unauthorized IPs — no SYN-ACK sent. Applies to the `input` chain only |
| Magic link confidentiality | Short expiry (15m by default), single use, low-information email body |
| Sync client authentication | Long random API key, bcrypt-hashed server-side; TLS required unless `DEV_ALLOW_INSECURE_GRPC=true` |
| Admin access | Magic link to admin email only; admin emails defined at startup, not in DB |
| Atomic allowlist updates | nftables named set replace — no window between old and new state |
| Fail open on disconnect | Existing rules preserved if gRPC connection is lost, including IPs that have since expired |
| No inbound attack surface for sync | Sync client connects outbound only; no listening port required on protected server |
