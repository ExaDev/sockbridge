# `sockbridge` — Pure-Rust aya eBPF Loopback & AF_UNIX Bridge for Fabric

Public, independently published pure-Rust component repository for **[Fabric](https://github.com/ExaDev/fabric)** (Workstream **W4**, Layer 5; tracked in [`ExaDev/fabric#7`](https://github.com/ExaDev/fabric/issues/7)).

## Scope & Strict Architectural Boundary

- **In Scope:** Tracks `active_listen_count` and `established_sock_count` in `BPF_MAP_TYPE_SK_STORAGE` (`is_registered_listener`) across `TCP_LISTEN_CB`/`STATE_CB`/`INET_SOCK_RELEASE` and UDP `POST_BIND`, intercepts `port=0`/`v6only`/`AF_UNIX` (including `waypipe`) via `CGROUP_SOCK_ADDR` and `fexit/unix_bind`, enforces `-EADDRINUSE` via `lsm/socket_bind` (or 4-socket sentinels), and syncs endpoints over CRDT (consuming `RouteTableSync`).
- **Observability Boundary:** Instruments strictly against the **OpenTelemetry Rust API** (`traces`/`metrics`/`logs`) and W3C Trace Context—zero OTLP SDK or collector coupling.
- **Out of Scope:** Peer discovery, global WAN consensus, VM/container orchestration, authentication, and storage.
- **Language Policy:** 100% pure Rust in git (all bindings, eBPF, and tooling compiled/emitted from Rust).
