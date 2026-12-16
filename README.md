# drift-guard [WIP]

drift-guard is a lightweight background service that continuously monitors and enforces server configurations. It compares critical server state (SSH settings, listening ports, firewall rules) against a declarative baseline, and automatically reverts unauthorized changes.

## Status

**Goal 4 of 8 (M4) is complete.** drift-guard parses and validates a rulebook, checks `ssh_config`, `port` and `firewall` resources at startup, on file changes and on a periodic timer, and reacts to drift according to each resource's `mode` — including automatic reversion through a rate-limited, circuit-broken safety layer. Every decision is written to a hash-chained audit log.

- [x] Daemon structure, rulebook parsing, file monitoring
- [x] SSH config checking and reversion; resource registry; reconciler
- [x] Port monitoring and firewall rule management
- [x] Modes (dry-run / alert / enforce), rate limiting, circuit breaker, periodic reconcile, audit logging
- [ ] systemd integration, production hardening
- [ ] More resource types: file permissions, file integrity, sysctl, systemd services, port allowlist
- [ ] SIGHUP reload, `scan` report, approved-change windows, revert history
- [ ] Alerting, Prometheus metrics, self-protection

## How it works

```text
  rulebook (what should be)
            │
            ▼
  ┌───────────────────┐   watches + scans   ┌──────────────────────┐
  │  drift-guard      │ ──────────────────► │  the server          │
  │  daemon           │ ◄────────────────── │  (what actually is)  │
  └─────────┬─────────┘  drift detected     └──────────────────────┘
            │            alerts or reverts (enforce mode)
            ▼
  hash-chained audit log
```

The drift-guard daemon compares what the server *is* against what the rulebook says it *should be*, continuously. Matching state is left alone; drift is alerted on, or reverted safely in enforce mode. Everything it does is written to an append-only audit log whose entries are hash-chained, so tampering with the history is detectable.

## Quick start

Requires the Go version in `go.mod`.

```sh
go mod tidy
go build -o drift-guard ./cmd/drift-guard

# Validate a rulebook and exit
./drift-guard -check -config configs/example.yaml

# Run the daemon: detect drift, alert, and audit — but touch nothing
sudo ./drift-guard -config configs/example.yaml
```

### Modes

Every resource has a `mode`, set rulebook-wide under `defaults.mode` and overridable per resource. The effective default is **`alert`**: a new rulebook can never change a system until you opt in to `enforce`.

| Mode | On drift |
|------|----------|
| `dry-run` | Log what *would* be reverted. Touch nothing. |
| `alert` | Log and audit. Touch nothing. **Default.** |
| `enforce` | Log, audit, and revert — through the safety layer. |

### Safety layer

Every `enforce` revert passes through two protections (see `internal/engine/safety.go`):

- **Rate limit** — no more than 3 reverts per resource per 5 minutes.
- **Circuit breaker** — if a resource drifts again right after being reverted 3 times in a row, something is fighting drift-guard. The breaker opens, automatic reverts stop for that resource until restart, and the refusal is logged loudly and audited.

Reverts are minimal and idempotent, and file writes are atomic (temp file, fsync, rename, permissions preserved).

### Flags

| Flag | Default | Description |
|------|---------|-------------|
| `-config` | `configs/example.yaml` | Path to the rulebook YAML |
| `-check` | `false` | Validate the rulebook and exit |
| `-debounce` | `500ms` | Coalesce bursts of file changes within this window |
| `-interval` | `5m` | Periodic full scan of every resource; covers state inotify cannot see (ports, firewall); `0` disables |
| `-audit` | `audit.jsonl` | Append-only audit log, one JSON object per line |
| `-version` | `false` | Print the version and exit |

## Rulebook

A rulebook declares the desired baseline. Unknown fields are rejected and all validation errors are reported together, so a typo never silently weakens it.

```yaml
version: "1.1"

defaults:
  mode: alert            # alert | dry-run | enforce

resources:
  - type: "ssh_config"
    id: "sshd_config"
    path: "/etc/ssh/sshd_config"
    mode: enforce        # per-resource override of defaults.mode
    checks:
      - parameter: "PermitRootLogin"
        desired: "no"

  - type: "port"
    id: "ssh_port"
    port: 22
    protocol: "tcp"
    desired_state: "listening"

  - type: "firewall"
    id: "iptables_rules"
    backend: "iptables"
    rules:
      - chain: "INPUT"
        protocol: "tcp"
        port: 22
        action: "ACCEPT"
```

Version `1.0` rulebooks keep working; they reject `mode` fields so the schema bump cannot happen silently. Port state is never reverted automatically (starting or stopping the process behind a port is not drift-guard's call); firewall and ssh_config reverts only happen with an explicit `mode: enforce`.

### Audit log

Every decision lands in the audit log as one JSON object per line, written before and after each revert:

```json
{"time":"...","resource":"sshd_config","type":"ssh_config","mode":"enforce","severity":"HIGH","action":"revert_started","detail":"before revert","current":{"PermitRootLogin":"yes"},"desired":{"PermitRootLogin":"no"},"prev_hash":"...","hash":"..."}
```

Entries are hash-chained (each carries the previous entry's hash), so edits and deletions are detectable.

## Project layout

```
.
├── cmd/drift-guard/main.go
├── configs/example.yaml                    # Example rulebook
├── internal
│   ├── audit                               # Append-only, hash-chained audit log
│   ├── config                              # Rulebook parsing and validation
│   ├── engine                              # Resource/Drift types, registry, reconciler, safety
│   ├── monitor                             # Debounced file watching (fsnotify)
│   └── resources                           # Resource implementations (one file per type)
│       ├── fsutil.go                       # Atomic file write
│       ├── ssh_config.go
│       ├── port.go
│       └── firewall.go
├── testdata/valid.yaml                     # Test fixtures
├── go.mod
└── README.md
```

## Development

```sh
go test -race ./...
go vet ./...
gofmt -l .
```
