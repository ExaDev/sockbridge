#![forbid(unsafe_code)]
//! `sockbridge` — Pure-Rust aya eBPF Loopback & AF_UNIX Bridge for Fabric
//!
//! Tracks `active_listen_count` and `established_sock_count` in `BPF_MAP_TYPE_SK_STORAGE` (`is_registered_listener`) across `TCP_LISTEN_CB`/`STATE_CB`/`INET_SOCK_RELEASE` and UDP `POST_BIND`, intercepts `port=0`/`v6only`/`AF_UNIX` (including `waypipe`) via `CGROUP_SOCK_ADDR` and `fexit/unix_bind`, enforces `-EADDRINUSE` via `lsm/socket_bind` (or 4-socket sentinels), and syncs endpoints over CRDT (consuming `RouteTableSync`).
//!
//! Instrumentation adheres strictly to the OpenTelemetry API boundary.

/// Crate scaffold version aligned with Track 0 contract freeze.
pub const CONTRACT_REVISION: &str = "track-0-scaffold";
