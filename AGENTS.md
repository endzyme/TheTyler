# Working in this repository

[DESIGN.md](DESIGN.md) explains how the system works and records the architecture decisions. Check that table before changing one of them. This file says where code goes.

## Web app (`web-app/internal`)

| Package | Put here | Keep out |
|---|---|---|
| `access` | Rules for who is allowed: emails, IPs, API keys, key networks, expiry, and what each sync client receives | HTTP, gRPC, templates |
| `handler` | Pages, forms, admin panel, sign-in links, rate limiting | Access rules |
| `grpc` | Authenticating a stream and sending snapshots | Access rules, SQL |
| `db` | All SQL | Decisions about who is allowed, except the IP lifetime filter and requiring an authorized email when saving or listing IPs, which must happen in the same statement |
| `apikey`, `email`, `session`, `token`, `config` | One small job each | Imports of other internal packages |

`cmd/web-app/main.go` only connects the packages and handles startup and shutdown.

- **Change access only through a method on `access.Service`.** The method checks, writes, then signals the sync clients that are affected. Without the signal, a revoked user stays in the firewalls until the next hourly run. Add a case to `TestChangesSignalTheClientsTheyAffect`.
- **Do not add methods that change access to the `store` interface in `handler`.** Leaving them out is what stops a handler from skipping the signal.
- **Background jobs** are blocking functions that take a `context.Context`, live in the package that owns the rule, and are started by `main`, which waits for them at shutdown.

## Sync client (`nftables-sync-client/internal`)

`syncer` holds the stream, reconnects and the last list received. `nft` holds everything about nftables. `config` reads the environment.

The sync client is a separate Go module and must not import the web app. The two share only the contract in `proto/tyler/v1`. Do not edit `proto/gen` by hand; run `buf generate` from the repository root.

## Before committing

Run in each module you changed:

```
gofmt -l .
go vet ./...
go test ./...
```

Do not describe a feature or setup in the docs as supported unless it exists and has been run. Label anything else as untested or as an idea.
