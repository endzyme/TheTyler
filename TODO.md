# TODO

## Forwarded Ports (Docker)

The nftables sync client filters only TCP traffic in the `input` chain, so ports published by Docker are not protected.

- Optionally add the jump rule to the `forward` chain as well.
- Match the port the client connected to. By the time traffic reaches `forward`, Docker has rewritten the destination to the container's own port (`ct original proto-dst` still holds the original).
- Work out how this coexists with the rules Docker manages itself.
- Decide whether to filter UDP at the same time, which HTTP/3 needs.

## Sync Clients on Other Networks

Designed for but never run. The sync client requires TLS, and the web app serves gRPC in plain text.

- Run a sync client against a web app on another network, with a proxy such as Caddy terminating TLS in front of the gRPC port (`h2c` to the backend).
- Check that long-lived streams survive the proxy's timeouts.
- Document the working configuration in `docs/`, then remove the "not yet tested" notes from `README.md` and `DESIGN.md`.

## Idea: Kubernetes Sync Client

Not planned. A client could apply the allowlist as a Kubernetes `NetworkPolicy` instead of nftables rules. Two things to settle first:

- Kubernetes often replaces the visitor's IP with an internal one before the policy sees it. Filtering by visitor IP then does not work, so find out which network setups keep the original address.
- The stream and reconnect loop is private to the nftables client (`nftables-sync-client/internal/syncer`). It would have to move into a module both clients can import.

## Installation Examples

`docs/ubuntu-install.md` holds the systemd units and Caddy config inline. Possible additions:

- `examples/systemd/` units for the web app and sync client, with `ProtectSystem=strict`, `PrivateTmp=yes` and similar hardening.
- `examples/docker-compose.yml` with the web app and Caddy, for trying it out locally.

## Tests

`config` (web app), `session` and `token` have no tests of their own.

## Fixes

- **Removal race** — `access.AuthorizeIP` and `access.VisitFrom` check the user and save the IP in separate queries. An email removed in between leaves an active IP behind. See [issue #25](https://github.com/endzyme/TheTyler/issues/25).
- **Email expiry text** — the magic link email always says 15 minutes, whatever `TOKEN_EXPIRY_MINUTES` is set to.

## Security Hardening

1. **Spoofable client IP** — with `TRUST_PROXY=true`, `extractIP` (`web-app/internal/handler/submit.go`) trusts the *leftmost* `X-Forwarded-For` entry. Safe behind stock Caddy (it overwrites XFF from untrusted clients), but proxies that append (such as nginx with `$proxy_add_x_forwarded_for`) let a client choose that value: an authorized user can allowlist an arbitrary IP and evade the per-IP submit rate limit. Use the rightmost entry or a configurable trusted-hop count.
2. **Bind address** — HTTP `:8080` and plaintext gRPC `:9090` listen on all interfaces; only the host firewall keeps them private. Add bind-address config (default loopback when behind a proxy).
3. **Workflows** — actions are referenced by tag, including `goreleaser/goreleaser-action` in the release job, which has `contents: write`. Pin third-party actions to commit SHAs.
4. **CSP** — `script-src` allows `https://unpkg.com` and `'unsafe-inline'`. Self-host htmx and move the inline admin script to a file so both can be dropped.
