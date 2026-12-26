# `sockbridge` — Pure-Rust aya eBPF Loopback & AF_UNIX Bridge for Fabric

Public, independently published pure-Rust component repository for **[Fabric](https://github.com/ExaDev/fabric)** (Workstream **W4**, Layer 5; tracked in [`ExaDev/fabric#7`](https://github.com/ExaDev/fabric/issues/7)).

## Scope & Strict Architectural Boundary

- **In Scope:** Tracks `active_listen_count` and `established_sock_count` in `BPF_MAP_TYPE_SK_STORAGE` (`is_registered_listener`) across `TCP_LISTEN_CB`/`STATE_CB`/`INET_SOCK_RELEASE` and UDP `POST_BIND`, intercepts `port=0`/`v6only`/`AF_UNIX` (including `waypipe`) via `CGROUP_SOCK_ADDR`, `fexit/unix_bind` and `fexit/unix_listen`, enforces `-EADDRINUSE` via `lsm/socket_bind` (or 4-socket sentinels), and syncs endpoints over CRDT (consuming `RouteTableSync`). Where hosts bind one address at the same time, the listener with the lowest `member_id` keeps the route and the conflict is reported.
- **Observability Boundary:** Instruments strictly against the **OpenTelemetry Rust API** (`traces`/`metrics`/`logs`) and W3C Trace Context—zero OTLP SDK or collector coupling.
- **Out of Scope:** Peer discovery, global WAN consensus, VM/container orchestration, authentication, and storage.
- **Language Policy:** 100% pure Rust in git (all bindings, eBPF, and tooling compiled/emitted from Rust).

## Using it

| Part | What it does | Needs |
|---|---|---|
| `SockbridgeController` | Registers the listeners of a host and decides who holds an address. A bind answers from local state; the caller runs `replicate()` while `needs_replication()` is true, and on a timer to learn what other hosts bound | Any platform |
| `LoopbackBridge` | Runs in the init process of a guest: listens at loopback addresses and relays each connection through a `PeerDialer` | Any platform |
| `bpf_loader::SockbridgeBpf` | Loads and attaches the eBPF programs | Linux, feature `loader` |

A guest init process turns the listeners of other hosts into routes and gives them to the bridge. With the programs attached, the bridge also reserves its addresses against processes in network namespaces of their own:

```rust,ignore
let remote = controller.remote_listeners(&wg_vip_controller, fabric_id)?;
let mut bridge = LoopbackBridge::with_dataplane(dialer, bpf, cgroup_of_this_process);
for error in bridge.set_routes(loopback_routes(&remote)) {
    eprintln!("{error}");
}
```

The feature `ebpf` builds the programs from source and embeds them, which takes a nightly toolchain and `bpf-linker`; `.github/workflows/ci.yml` shows both. Without it, the caller passes the built objects as `BpfObjects`. Refusing binds in the kernel needs `bpf` in the list of active Linux security modules (`lsm=`).
