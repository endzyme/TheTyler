# Ubuntu Installation Guide

This guide covers self-hosting The Tyler on a single Ubuntu server running both the web app and the nftables sync client.

## Overview

The web app serves the auth flow and gRPC API. The sync client runs on the same host and connects to gRPC over loopback — no external gRPC exposure is needed in this topology. Caddy sits in front of the web app and handles TLS automatically.

## Prerequisites

- Ubuntu 24.04 or later
- A domain name with DNS pointed at the server
- Ports 80 and 443 open in any upstream firewall (required for Caddy ACME challenge and renewal)

---

## 1. Create directories and users

```bash
mkdir -p /opt/thetyler/bin /opt/thetyler/data

# Dedicated unprivileged user for the sync client (needs CAP_NET_ADMIN only)
useradd --system --no-create-home --shell /usr/sbin/nologin thetyler-nftables

chown www-data:www-data /opt/thetyler/data
```

---

## 2. Download and install binaries

Download the latest release archive from GitHub:

```
the-tyler_<version>_linux_amd64.tar.gz
```

The archive contains the two binaries (`thetyler` and `nftables-sync-client`) and the updater script (`the-tyler-update.sh`). Copy all three to `/opt/thetyler/bin/`:

```bash
tar -xzf the-tyler_<version>_linux_amd64.tar.gz
cp thetyler nftables-sync-client the-tyler-update.sh /opt/thetyler/bin/
chmod +x /opt/thetyler/bin/thetyler /opt/thetyler/bin/nftables-sync-client /opt/thetyler/bin/the-tyler-update.sh
```

`the-tyler-update.sh` is only needed if you want automatic updates (see the
"Automatic updates" section below). It is harmless to install now regardless.

---

## 3. Configure the web app

Create `/opt/thetyler/web-app.env`:

```bash
touch /opt/thetyler/thetyler.env
chmod 600 /opt/thetyler/thetyler.env
chown www-data:www-data /opt/thetyler/thetyler.env
```

Edit the file with the following variables:

```ini
# Required
ADMIN_EMAILS=you@example.com
MAGIC_LINK_SECRET=<base64-encoded 32+ bytes — generate: openssl rand -base64 32>
API_KEY_SALT=<random string — generate: openssl rand -base64 16>
BASE_URL=https://your.domain.com
TRUST_PROXY=true

# Email driver: "smtp" or "resend"
EMAIL_DRIVER=smtp

# --- If EMAIL_DRIVER=smtp ---
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=you@gmail.com
SMTP_PASS=<app password>
SMTP_FROM=you@gmail.com

# --- If EMAIL_DRIVER=resend ---
# RESEND_API_KEY=re_...
# RESEND_FROM=noreply@your.domain.com

# Optional (defaults shown)
# TOKEN_EXPIRY_MINUTES=15
# IP_TTL_DAYS=90
# DATABASE_URL=/opt/thetyler/data/app.db
# HTTP_PORT=8080
# GRPC_PORT=9090
```

`TRUST_PROXY` defaults to `false`: the app ignores `X-Forwarded-For` and uses the
address that connected to it. Behind Caddy or any other reverse proxy, set it to
exactly `true`, as above. Otherwise the app sees every visitor as the proxy's IP
and authorizes that instead of theirs. The app logs the current mode at startup.

Only turn it on behind a proxy that **overwrites** `X-Forwarded-For`, and keep
the app's HTTP port unreachable except through that proxy. The app uses the first
address in the header, so anyone who can set it can authorize any IP and get
around the submission limit. Caddy overwrites it by default. With nginx, use
`proxy_set_header X-Forwarded-For $remote_addr;` rather than
`$proxy_add_x_forwarded_for`, which appends (nginx is untested here).

The SQLite database runs in WAL mode: while the app is running, recent writes
live in `app.db-wal` next to `app.db`, so the data directory must be writable by
the app user. To back it up, either stop `thetyler` first (a clean shutdown
folds the WAL into `app.db`) or copy it online with
`sqlite3 /opt/thetyler/data/app.db ".backup /path/to/backup.db"`. Copying
`app.db` alone while the app runs can miss recent writes.

---

## 4. Configure the sync client

Create `/opt/thetyler/nftables-sync-client.env`:

```bash
touch /opt/thetyler/nftables-sync-client.env
chmod 600 /opt/thetyler/nftables-sync-client.env
chown thetyler-nftables:thetyler-nftables /opt/thetyler/nftables-sync-client.env
```

Edit the file:

```ini
# Required
GRPC_SERVER=localhost:9090

# Generate an API key from the admin panel after first start, then set it here
API_KEY=<key from admin panel>

# Same-host TLS shortcut — see warning below
DEV_ALLOW_INSECURE_GRPC=true

# Optional (defaults shown)
# ENSURE_INTERVAL_SECONDS=300
# NFT_TABLE=inet filter
# NFT_PORTS=8920
# ALWAYS_ALLOW_IPS=10.0.0.0/8,192.168.0.0/16
```

> **Warning — `DEV_ALLOW_INSECURE_GRPC`**: This skips TLS verification on the gRPC connection. It is acceptable when the sync client and web app are on the same host and gRPC traffic never leaves loopback. Do **not** use this flag if the gRPC port is exposed across a network boundary.

`NFT_PORTS` supports comma-separated ports and ranges (e.g. `8920,9080-9081`). `ALWAYS_ALLOW_IPS` accepts IPv4 and IPv6 addresses and CIDRs that always bypass the allowlist. A `NFT_TABLE` of the default `inet filter` enforces both address families; use an `ip`-family table for IPv4 only or an `ip6`-family table for IPv6 only.

---

## 5. Install and configure nftables

```bash
apt install nftables
systemctl enable nftables
```

> **Warning — read before enabling**: Review `/etc/nftables.conf` carefully before starting the service. A default-drop input policy with a missing SSH rule will lock you out immediately. Make sure you have console or out-of-band access before applying the ruleset.

The following is a generalized example based on a working setup. **YMMV — integrate with your existing rules carefully.**

`/etc/nftables.conf`:

```nft
#!/usr/sbin/nft -f

flush ruleset

table inet filter {
    chain input {
        type filter hook input priority 0; policy drop;

        # Loopback
        iifname "lo" accept

        # Established and related
        ct state established,related accept

        # Invalid
        ct state invalid drop

        # SSH — restricted to RFC-1918 ranges
        ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } tcp dport 22 accept

        # HTTP (required for Caddy ACME renewal)
        tcp dport 80 accept

        # HTTPS
        tcp dport 443 accept
    }

    chain forward {
        type filter hook forward priority 0; policy drop;
    }

    chain output {
        type filter hook output priority 0; policy accept;
    }
}
```

The sync client creates and manages the `the_tyler_allowlist` chain and the `the_tyler_*` named sets in the `inet filter` table. Do not define them manually — the sync client will own that state.

---

## 6. Install Caddy

Follow the [Debian/Ubuntu install instructions](https://caddyserver.com/docs/install#debian-ubuntu-raspbian) from the Caddy docs to add the official apt repository and install the package.

### Keep Caddy patched

Caddy terminates TLS for the public site, so it should pick up security
releases without waiting on a manual `apt upgrade`. Ubuntu's
`unattended-upgrades` only covers the Ubuntu archive by default; the Caddy
repository has to be added explicitly.

Find the origin and label of the Caddy repository:

```bash
apt-cache policy caddy
```

Look for the `release` line of the Caddy repository entry and note its `o=`
(origin) and `l=` (label) values. Create
`/etc/apt/apt.conf.d/51unattended-upgrades-caddy` with those values, so that
only the Caddy repository is matched and not every repository hosted on the same
service:

```
Unattended-Upgrade::Origins-Pattern {
    "origin=<o= value>,label=<l= value>";
};
```

Confirm it is picked up (run as root; the output should list `caddy` when an
update is pending):

```bash
sudo unattended-upgrade --dry-run --debug 2>&1 | grep -i caddy
```

The package restarts `caddy.service` on upgrade. Check the running version with
`caddy version` and compare it against the
[Caddy releases page](https://github.com/caddyserver/caddy/releases).

---

## 7. Configure Caddy

Edit `/etc/caddy/Caddyfile`:

```caddyfile
your.domain.com {
    reverse_proxy localhost:8080
}
```

Caddy handles TLS certificate issuance and renewal automatically via ACME. No additional configuration is needed.

**Note on gRPC**: proxying gRPC through Caddy on the same 443 port and hostname (using `transport http { versions h2c }`) is theoretically possible but is not a tested pattern with The Tyler. The sync client connects directly to the gRPC port (default 9090), so Caddy does not need to proxy it.

---

## 8. Create systemd service files

The `caddy.service` unit is installed and enabled automatically by the apt package — nothing to do there.

Create `/etc/systemd/system/thetyler.service`:

```ini
[Unit]
Description=thetyler Go App
After=network.target

[Service]
Type=simple
User=www-data
WorkingDirectory=/opt/thetyler
EnvironmentFile=/opt/thetyler/thetyler.env
ExecStart=/opt/thetyler/bin/thetyler
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```

Create `/etc/systemd/system/thetyler-nftables.service`:

```ini
[Unit]
Description=TheTyler NFTables Sync Client
After=network-online.target nftables.service
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=/opt/thetyler/nftables-sync-client.env
ExecStart=/opt/thetyler/bin/nftables-sync-client
Restart=always
RestartSec=5

# Run as a dedicated unprivileged user. CAP_NET_ADMIN is the only Linux
# capability required to manage nftables via netlink. CapabilityBoundingSet
# prevents the process from ever acquiring any other capability.
User=thetyler-nftables
AmbientCapabilities=CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_ADMIN

[Install]
WantedBy=multi-user.target
```

`AmbientCapabilities=CAP_NET_ADMIN` gives the sync client the privilege it needs to modify nftables without running as root. The nftables unit waits for `network-online.target` and `nftables.service` so the ruleset is loaded before the sync client starts.

---

## 9. Enable and start

```bash
systemctl daemon-reload

# Start the web app and Caddy first
systemctl enable --now thetyler caddy
```

Visit `https://your.domain.com` and log in to the admin panel. Generate an API key, then add it to `/opt/thetyler/nftables-sync-client.env`:

```ini
API_KEY=<key from admin panel>
```

Then start the sync client:

```bash
systemctl enable --now thetyler-nftables
```

---

## 10. Verify

```bash
# Check service status
systemctl status thetyler thetyler-nftables caddy

# Confirm the nftables rules after the sync client starts
nft list ruleset

# Confirm the web app is accessible
curl -I https://your.domain.com
```

Visit `https://your.domain.com` in a browser — the auth form should load.

---

## 11. Automatic updates (optional)

The Tyler can keep itself current by polling GitHub Releases on a systemd timer.
When a newer tagged release appears, the updater downloads the release tarball
for this host's architecture, verifies it against `checksums.txt`, atomically
swaps the binaries in `/opt/thetyler/bin`, and restarts only the units whose
binary actually changed. No inbound ports are opened — the server reaches out to
GitHub, matching the sync client's outbound-only model.

This is opt-in and per host. If you skip it, upgrading stays a manual "replace
the binary and `systemctl restart`" as before.

### Install the updater

The updater script (`the-tyler-update.sh`) ships inside the release tarball and
was copied to `/opt/thetyler/bin` in step 2. It refreshes itself from each new
release, so you never install it by hand again after the first time.

Create `/opt/thetyler/update.env`:

```ini
GITHUB_REPO=endzyme/thetyler
INSTALL_DIR=/opt/thetyler/bin

# Space-separated "binary:unit" pairs to keep updated on this host.
# Single-box setup (web app + client together): keep both.
COMPONENTS=thetyler:thetyler.service nftables-sync-client:thetyler-nftables.service

# Optional: raises the GitHub API rate limit (unauthenticated 60/hr is plenty
# for a 15-minute poll, so this is usually unnecessary).
# GITHUB_TOKEN=ghp_...
```

Install the timer and its service (from `examples/systemd/` in the repo):

```bash
cp examples/systemd/the-tyler-update.service /etc/systemd/system/
cp examples/systemd/the-tyler-update.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now the-tyler-update.timer
```

The service runs as root because it must write `/opt/thetyler/bin` and call
`systemctl restart`. This does not change how the services themselves run — the
web app still runs as `www-data` and the sync client still runs as the
unprivileged `thetyler-nftables` user.

### Verify

```bash
# Confirm the timer is scheduled
systemctl list-timers the-tyler-update.timer

# Run an update check immediately (instead of waiting for the timer)
systemctl start the-tyler-update.service
journalctl -u the-tyler-update.service --no-pager -n 30

# Confirm the installed versions
/opt/thetyler/bin/thetyler --version
/opt/thetyler/bin/nftables-sync-client --version
```

Restarting `thetyler-nftables.service` is safe: nftables rules persist across the
restart (the client fails open), so authorized access is never interrupted.
Restarting `thetyler.service` causes a sub-second blip on the web app.

### Rollback

The updater keeps the previous binary as `<binary>.bak` before each swap. To roll
back manually:

```bash
mv /opt/thetyler/bin/thetyler.bak /opt/thetyler/bin/thetyler
systemctl restart thetyler
```

### Splitting the web app offsite

If you later move the web app to a platform that deploys itself from GitHub (an
untested setup; see Hosting in [DESIGN.md](../DESIGN.md#hosting)), drop the web-app pair from `COMPONENTS` on the
firewall host so the updater only manages the sync client:

```ini
COMPONENTS=nftables-sync-client:thetyler-nftables.service
```

The managed platform handles the web app's deploys, and the timer keeps only the
onsite client in sync.

---

## Appendix: Home network / port forwarding setup

If your server is behind a home router using port forwarding, make sure your router preserves the client's original public IP when forwarding traffic — not the router's LAN IP. The Tyler uses the source IP from incoming requests to authorize access, so if every request arrives as `192.168.x.x`, the allowlist won't work correctly.

To verify your router is passing through the real public IP, run a packet capture on your server while hitting your domain from an external network (e.g. a mobile connection with WiFi off):

```bash
tcpdump -i eth0 -n port 80 or port 443
```

You should see the public source IP of the external client in the output. If you only see your router's LAN IP, check your router's port forwarding settings — some routers support a "hairpin NAT" or "DMZ" mode that preserves the original source IP.

---

## Appendix: Running certbot on the same host as Caddy

If you already run certbot on the same host, Caddy and certbot will conflict over port 80 during HTTP-01 challenges. To work around this, add a global block to `/etc/caddy/Caddyfile` that disables automatic HTTP-to-HTTPS redirects, then provide certificate paths manually:

```caddyfile
{
    auto_https disable_redirects
}

your.domain.com {
    tls /path/to/cert.pem /path/to/key.pem
    reverse_proxy localhost:8080
}
```

This is an edge case. Most users should let Caddy manage TLS automatically.
