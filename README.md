<img src="logo.svg" alt="The Tyler" width="120">

# The Tyler

> In Freemasonry, the Tyler (or Tiler) is the outer guard of the lodge — the one who stands at the door and decides who may enter.

The Tyler is a lightweight, self-hostable IP allowlist manager. It lets you share access to a self-hosted service — a media server, photo album, SSH port, self-hosted web app — without requiring users to install a VPN client or join your network.

Users authorize their IP address via a magic link email flow. That allowlist is automatically propagated to one or more **sync agents** running on your protected servers, which enforce it at the firewall level. Unauthorized IPs never receive a response on the TCP ports you protect, so those ports are invisible to scanners. Your other ports are left to your own firewall rules.

## Why Not a VPN?

VPNs (Tailscale, WireGuard, etc.) are great tools, but they require the user to install a client, join your network, and, unless you restrict it, gain access to the rest of that network. Sometimes you just want to say: *"these people can reach this port."*

Maybe you're hosting a self-hosted site for friends and family — a media server, photo album, or home dashboard — and you want them to reach it from a browser or an app on a device that doesn't support a VPN client easily. Maybe they're not technical enough to set up WireGuard but can handle an email and a couple of clicks. The Tyler handles the access grant for you, hands-off: they enter their email, click a link, confirm their address, and they're in. Once their home IP is authorized, other devices on the same network normally get access too — their TV app, their tablet, other phones on the same WiFi (see [IPv4 and IPv6](#known-gaps) for the exception).

The Tyler is for that use case — lightweight access grants without client software, without enrolling users in your network, and without managing keys for each user.

## How It Works

```
User (browser)
    │
    │  1. submits email
    │  2. receives magic link
    │  3. clicks link from the network they want to authorize
    │  4. confirms IP authorization
    ▼
Web App  ─────────────────────────────────────────────────────
    │  · magic link email flow (any SMTP server with STARTTLS, or Resend)
    │  · IP record storage with TTL, 90 days by default (SQLite)
    │  · admin panel for managing emails and IP records
    │  · gRPC server that streams AllowlistSnapshot
    │
    ▲  outbound gRPC  (agents call in from your protected network)
    │
Sync Agent (on your protected server)
    │  · receives AllowlistSnapshot updates
    │  · replaces the allowed IPs atomically
    │
    ▼
Firewall / Network Policy
```

The tested setup runs the web app behind Caddy on your own server, with the agent on the same host; see the [Ubuntu install guide](docs/ubuntu-install.md). Agents **connect outbound** to the web app, so syncing needs no inbound port on the servers you're protecting.

## Sync Agents

The agent interface is intentionally simple: subscribe to a gRPC stream, receive `AllowlistSnapshot` updates, reconcile your enforcement mechanism. The initial agent targets Linux nftables, but the architecture is designed so other agents can be written against the same interface.

| Agent | Status | Enforcement |
|---|---|---|
| `nftables-sync-client` | included | Linux kernel firewall via nftables named sets |
| Kubernetes NetworkPolicy | planned, not started | `NetworkPolicy` / `CiliumNetworkPolicy` reconciliation |
| Other firewalls | none yet; contributions welcome | iptables, pf, Windows Firewall, etc. |

## Distributed Sync Agents

> **Not yet tested across networks.** So far agents have only been run on the same host as the web app.

The design does not require agents to share a network with the web app: each one connects outbound to the web app's gRPC endpoint, so agents could run in home labs, offices or cloud VMs. The agent requires TLS for this, but the web app serves gRPC without it, so you need a proxy that terminates TLS in front of the gRPC port (default 9090) and supports gRPC.

You can run many sync agents, each with its own API key, and disable any key without affecting the others. All agents share one user allowlist: anyone you authorize can reach every protected server. Only the fixed CIDR networks you assign to a key are specific to one agent.

## Email

Authorization is magic link based — no passwords. When a user submits their email, they receive a short-lived, single-use link. Opening it signs them in for 30 days; they then confirm the IP address shown on the page. Both steps should happen on the network they want to authorize.

Supported email providers (configured via `EMAIL_DRIVER` env var):

- `smtp` — works with Gmail app passwords, Proton Mail, or any SMTP server that accepts STARTTLS (port 587); implicit TLS (port 465) is not supported
- `resend` — the [Resend](https://resend.com) API; needs only an API key and a sender address

## Known Gaps

**IPv6** — IPv6 is supported. Because an individual `/128` address is not stable — privacy extensions (RFC 8981) rotate the host bits on both home and mobile networks — The Tyler authorizes the **`/64` network** a client presents rather than its exact address. This mirrors the IPv4 behavior, where authorizing one public address covers a whole NAT'd household, and it keeps a user authorized as their address rotates within the `/64`. Addresses are canonicalized before storage, and the nftables sync client maintains a parallel `ipv6_addr` set alongside the IPv4 one. Three residual limitations remain:

- **ISP prefix rotation.** Some ISPs (notably several German providers) rotate the entire delegated prefix, often every 24 hours, so even the `/64` changes. Affected users re-authorize at that cadence — the same experience they already have with rotating IPv4 addresses. An operator whose ISP rotates within a stable `/56` can widen the static bypass via `ALWAYS_ALLOW_IPS`.
- **IPv4 and IPv6 are authorized separately.** One visit authorizes only the address family the browser used. If the protected service is reached over the other family, or a device on the network uses it, that address must be authorized too. Serving the web app and the protected service over the same single family avoids this.
- **NAT64 / CGNAT.** Many mobile carriers reach IPv4-only services through NAT64 or CGNAT translation pools, so a device may present different source addresses on subsequent requests. Allowlisting the address seen at authorization time provides no reliable protection there — a fundamental limitation of IP-based allowlisting, not specific to IPv6.

**Kubernetes / Container Sync Agent** — A sync agent that reconciles Kubernetes `NetworkPolicy` or `CiliumNetworkPolicy` resources is a natural extension of this design but is not yet implemented. See the nftables sync client for reference on the gRPC subscription and reconnect pattern.

**Single Instance Only** — The web app must run as a single instance. Multiple instances would maintain separate sets of connected agents, leading to inconsistent snapshot delivery. High availability is not a design goal.

**Offline Agents** — An agent that cannot reach the web app keeps its last allowlist with no time limit, so IPs that expire or are removed meanwhile keep access until it reconnects. Disabling an agent's key also leaves the user IPs it already has in place. See [DESIGN.md](DESIGN.md#expiry-while-disconnected).

**Existing Connections** — Removing an IP blocks new connections. Connections already open continue if your ruleset accepts established traffic, as most do.

**Docker and Other Forwarded Ports** — The nftables agent filters the `input` chain, TCP only. Ports published by Docker normally pass through the `forward` chain instead, so **The Tyler does not protect them**. UDP is not filtered either. Run the service directly on the host, use host networking, or publish the port on loopback behind a proxy on the host.

**Rate Limiting** — The email form accepts 5 submissions per IP every 5 minutes, counted in memory. Extra submissions are ignored silently. Add a limit at your reverse proxy or CDN if you need more than that.

**Shared / NAT IPs** — If a user authorizes from a shared network (corporate, CGNAT, university), all users behind that NAT gain access. This is a fundamental limitation of IP-based allowlisting.

**nftables Rule Position** — The sync agent can detect and recreate a missing jump rule but cannot safely reorder rules it does not own. A broad `drop` rule inserted above the jump rule by another process will block traffic regardless of the allowlist.

## Releasing

Releases are cut by pushing a `v*` git tag; CI (GoReleaser) builds the binaries,
generates checksums and a changelog, and publishes the GitHub Release
automatically. See [RELEASING.md](RELEASING.md) for the full process.

## License

MIT — see [LICENSE](LICENSE)
