//! Pure-Rust `aya` CO-RE eBPF hook model for `BPF_MAP_TYPE_SK_STORAGE`, `TCP_LISTEN_CB`/`STATE_CB`,
//! UDP `POST_BIND`/`INET_SOCK_RELEASE`, `BPF_CGROUP_SETSOCKOPT`, `TRACING` `fexit/unix_bind` and `fexit/unix_listen`,
//! `CGROUP_SOCK_ADDR` `bpf_sock_addr_set_sun_path` (`waypipe`), and `NETLINK_SOCK_DIAG`.

use std::collections::BTreeMap;

use fabric_schema::identity::EntityId;
use fabric_traits::{EndpointTuple, LoopbackScope};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Hook lifecycle diagnostics in `sockbridge` eBPF maps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum EbpfHookError {
    #[error("unknown socket cookie {0}")]
    UnknownCookie(u64),
    #[error("unix socket bind path rewrite rejected: empty target")]
    EmptyUnixPath,
}

/// Type of an `AF_UNIX` socket, which decides when it is ready for its peers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UnixSocketKind {
    Stream,
    SeqPacket,
    Datagram,
}

impl UnixSocketKind {
    /// Whether peers can reach the socket once it is bound. The other kinds refuse connections until `listen(2)`.
    pub const fn is_ready_when_bound(self) -> bool {
        match self {
            Self::Datagram => true,
            Self::Stream | Self::SeqPacket => false,
        }
    }
}

/// Per-socket state mirrored in `BPF_MAP_TYPE_SK_STORAGE`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkStorageEntry {
    pub sock_cookie: u64,
    pub entity_id: EntityId,
    pub is_registered_listener: bool,
    pub so_reuseport: bool,
    pub so_reuseaddr: bool,
    pub ipv6_v6only: bool,
    pub bound_endpoint: Option<EndpointTuple>,
    pub is_accepted_child: bool,
    pub established: bool,
    pub loopback_scope: LoopbackScope,
}

/// Active `NETLINK_SOCK_DIAG` snapshot entry used during restore / `template-ready` hydration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SockDiagRecord {
    pub sock_cookie: u64,
    pub entity_id: EntityId,
    pub endpoint: EndpointTuple,
    pub is_listening: bool,
    pub established: bool,
    pub ipv6_v6only: bool,
    pub so_reuseport: bool,
    pub loopback_scope: LoopbackScope,
}

/// `aya` eBPF attachment tracking model for TCP/UDP listeners, established sockets,
/// `AF_UNIX` (`waypipe`), `setsockopt`, and `NETLINK_SOCK_DIAG` restore.
#[derive(Debug, Default)]
pub struct SockStorageTracker {
    entries: BTreeMap<u64, SkStorageEntry>,
    /// Count of active listener sockets per `(entity_id, endpoint)` (accept children excluded!).
    active_listen_counts: BTreeMap<(EntityId, String), u32>,
    /// `CGROUP_SOCK_ADDR` `AF_UNIX` path rewrites (`guest_sun_path -> host_waypipe_or_bridge_path`).
    unix_path_rewrites: BTreeMap<String, String>,
    /// Active bound `AF_UNIX` endpoints updated by `fexit/unix_bind` & cleared by `fentry/unix_release`.
    bound_unix_paths: BTreeMap<u64, (EntityId, String)>,
}

impl SockStorageTracker {
    pub fn endpoint_key(tuple: &EndpointTuple) -> String {
        match tuple {
            EndpointTuple::Ip {
                ip,
                port,
                protocol,
                v6only,
            } => format!("{protocol}://{ip}:{port}?v6only={v6only}"),
            EndpointTuple::Unix {
                sun_path,
                abstract_ns,
            } => format!("unix://{sun_path}?abstract={abstract_ns}"),
        }
    }

    /// `BPF_CGROUP_SETSOCKOPT`: record `SO_REUSEPORT`, `SO_REUSEADDR`, or `IPV6_V6ONLY` into `SK_STORAGE`.
    pub fn on_cgroup_setsockopt(
        &mut self,
        sock_cookie: u64,
        entity_id: EntityId,
        so_reuseport: Option<bool>,
        so_reuseaddr: Option<bool>,
        ipv6_v6only: Option<bool>,
    ) {
        let entry = self.entries.entry(sock_cookie).or_insert(SkStorageEntry {
            sock_cookie,
            entity_id,
            is_registered_listener: false,
            so_reuseport: false,
            so_reuseaddr: false,
            ipv6_v6only: false,
            bound_endpoint: None,
            is_accepted_child: false,
            established: false,
            loopback_scope: LoopbackScope::MeshShared,
        });
        if let Some(v) = so_reuseport {
            entry.so_reuseport = v;
        }
        if let Some(v) = so_reuseaddr {
            entry.so_reuseaddr = v;
        }
        if let Some(v) = ipv6_v6only {
            entry.ipv6_v6only = v;
        }
    }

    /// `TCP_LISTEN_CB`: register listening socket into `SK_STORAGE`, incrementing `active_listen_count`.
    pub fn on_tcp_listen(
        &mut self,
        sock_cookie: u64,
        entity_id: EntityId,
        endpoint: EndpointTuple,
        loopback_scope: LoopbackScope,
    ) -> u32 {
        let ep_key = Self::endpoint_key(&endpoint);
        let entry = self.entries.entry(sock_cookie).or_insert(SkStorageEntry {
            sock_cookie,
            entity_id,
            is_registered_listener: false,
            so_reuseport: false,
            so_reuseaddr: false,
            ipv6_v6only: matches!(endpoint, EndpointTuple::Ip { v6only: true, .. }),
            bound_endpoint: None,
            is_accepted_child: false,
            established: false,
            loopback_scope,
        });
        if !entry.is_registered_listener {
            entry.is_registered_listener = true;
            entry.bound_endpoint = Some(endpoint);
            entry.loopback_scope = loopback_scope;
            let cnt = self
                .active_listen_counts
                .entry((entity_id, ep_key))
                .or_insert(0);
            *cnt = cnt.saturating_add(1);
            return *cnt;
        }
        self.active_listen_counts
            .get(&(entity_id, ep_key))
            .copied()
            .unwrap_or(0)
    }

    /// `STATE_CB` / `accept(2)`: child accepted TCP sockets mark `established = true` WITHOUT
    /// touching `is_registered_listener` or `active_listen_count`!
    pub fn on_accept_child(&mut self, child_cookie: u64, entity_id: EntityId) {
        self.entries.insert(
            child_cookie,
            SkStorageEntry {
                sock_cookie: child_cookie,
                entity_id,
                is_registered_listener: false,
                so_reuseport: false,
                so_reuseaddr: false,
                ipv6_v6only: false,
                bound_endpoint: None,
                is_accepted_child: true,
                established: true,
                loopback_scope: LoopbackScope::MeshShared,
            },
        );
    }

    /// UDP `POST_BIND`: UDP server sockets register as active listeners cleanly.
    pub fn on_udp_post_bind(
        &mut self,
        sock_cookie: u64,
        entity_id: EntityId,
        endpoint: EndpointTuple,
        loopback_scope: LoopbackScope,
    ) -> u32 {
        self.on_tcp_listen(sock_cookie, entity_id, endpoint, loopback_scope)
    }

    /// `STATE_CB` `TCP_CLOSE` or `INET_SOCK_RELEASE` / `shutdown(2)`:
    /// decrements `active_listen_count` strictly when `is_registered_listener == true`.
    pub fn on_sock_close_or_release(
        &mut self,
        sock_cookie: u64,
    ) -> Option<(EntityId, EndpointTuple, u32)> {
        let entry = self.entries.remove(&sock_cookie)?;
        if entry.is_accepted_child || !entry.is_registered_listener {
            return None;
        }
        let ep = entry.bound_endpoint?;
        let ep_key = Self::endpoint_key(&ep);
        let new_cnt = if let Some(cnt) = self
            .active_listen_counts
            .get_mut(&(entry.entity_id, ep_key.clone()))
        {
            *cnt = cnt.saturating_sub(1);
            *cnt
        } else {
            0
        };
        if new_cnt == 0 {
            self.active_listen_counts.remove(&(entry.entity_id, ep_key));
        }
        Some((entry.entity_id, ep, new_cnt))
    }

    /// `TRACING` `fexit/unix_bind`: tracks the bound `AF_UNIX` socket, and counts it as a listener when its kind needs no `listen(2)`. Returns the listeners now on the name.
    pub fn on_fexit_unix_bind(
        &mut self,
        sock_cookie: u64,
        entity_id: EntityId,
        sun_path: &str,
        abstract_ns: bool,
        kind: UnixSocketKind,
        loopback_scope: LoopbackScope,
    ) -> u32 {
        self.bound_unix_paths
            .insert(sock_cookie, (entity_id, sun_path.to_string()));
        let endpoint = EndpointTuple::Unix {
            sun_path: sun_path.to_string(),
            abstract_ns,
        };
        if kind.is_ready_when_bound() {
            return self.on_tcp_listen(sock_cookie, entity_id, endpoint, loopback_scope);
        }
        let ready = self.active_listen_count(entity_id, &endpoint);
        self.entries.insert(
            sock_cookie,
            SkStorageEntry {
                sock_cookie,
                entity_id,
                is_registered_listener: false,
                so_reuseport: false,
                so_reuseaddr: false,
                ipv6_v6only: false,
                bound_endpoint: Some(endpoint),
                is_accepted_child: false,
                established: false,
                loopback_scope,
            },
        );
        ready
    }

    /// `TRACING` `fexit/unix_listen`: counts the bound socket as a listener, once however often it listens. Returns the listeners now on its name, or `None` for a socket whose bind was not tracked.
    pub fn on_fexit_unix_listen(&mut self, sock_cookie: u64) -> Option<u32> {
        let entry = self.entries.get(&sock_cookie)?;
        let (entity_id, loopback_scope) = (entry.entity_id, entry.loopback_scope);
        let endpoint = entry.bound_endpoint.clone()?;
        Some(self.on_tcp_listen(sock_cookie, entity_id, endpoint, loopback_scope))
    }

    /// `TRACING` `fentry/unix_release`: clears bound `AF_UNIX` path on close.
    pub fn on_fentry_unix_release(
        &mut self,
        sock_cookie: u64,
    ) -> Option<(EntityId, EndpointTuple, u32)> {
        self.bound_unix_paths.remove(&sock_cookie);
        self.on_sock_close_or_release(sock_cookie)
    }

    /// Register `CGROUP_SOCK_ADDR` `bpf_sock_addr_set_sun_path` rewrite (e.g. direct-link `waypipe`).
    pub fn register_sun_path_rewrite(
        &mut self,
        guest_path: &str,
        rewritten_path: &str,
    ) -> Result<(), EbpfHookError> {
        if rewritten_path.is_empty() {
            return Err(EbpfHookError::EmptyUnixPath);
        }
        self.unix_path_rewrites
            .insert(guest_path.to_string(), rewritten_path.to_string());
        Ok(())
    }

    /// Simulate `CGROUP_SOCK_ADDR` `bpf_sock_addr_set_sun_path` interception on `connect()`.
    pub fn rewrite_connect_sun_path(&self, guest_path: &str) -> String {
        self.unix_path_rewrites
            .get(guest_path)
            .cloned()
            .unwrap_or_else(|| guest_path.to_string())
    }

    /// One-shot `NETLINK_SOCK_DIAG` state dump on guest snapshot restore / `template-ready`.
    pub fn hydrate_from_sock_diag(&mut self, records: &[SockDiagRecord]) {
        for rec in records {
            if rec.is_listening {
                let count = self.on_tcp_listen(
                    rec.sock_cookie,
                    rec.entity_id,
                    rec.endpoint.clone(),
                    rec.loopback_scope,
                );
                let _ = count;
                if let Some(entry) = self.entries.get_mut(&rec.sock_cookie) {
                    entry.ipv6_v6only = rec.ipv6_v6only;
                    entry.so_reuseport = rec.so_reuseport;
                }
            } else if rec.established {
                self.on_accept_child(rec.sock_cookie, rec.entity_id);
            }
        }
    }

    pub fn active_listen_count(&self, entity_id: EntityId, tuple: &EndpointTuple) -> u32 {
        let key = Self::endpoint_key(tuple);
        self.active_listen_counts
            .get(&(entity_id, key))
            .copied()
            .unwrap_or(0)
    }

    pub fn established_sock_count(&self) -> usize {
        self.entries.values().filter(|e| e.established).count()
    }

    pub fn get_entry(&self, sock_cookie: u64) -> Option<&SkStorageEntry> {
        self.entries.get(&sock_cookie)
    }
}
