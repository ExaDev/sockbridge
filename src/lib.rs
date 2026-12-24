#![forbid(unsafe_code)]
//! `sockbridge` — Pure-Rust `aya` eBPF Loopback & `AF_UNIX` Bridge for Fabric
//!
//! Coordinates:
//! - `BPF_MAP_TYPE_SK_STORAGE` (`is_registered_listener`, `active_listen_count`, `established_sock_count`)
//! - `lsm/socket_bind` (`CONFIG_BPF_LSM=y`) and 4-socket sentinel `-EADDRINUSE` conflict exclusion
//! - Dual-stack `::` `v6only=0/1`, `port=0`, `SO_REUSEPORT`, `fexit/unix_bind`, `waypipe` `sun_path` rewrite
//! - `NETLINK_SOCK_DIAG` restore & causal CRDT endpoint replication over [`RouteTableSync`]

#[cfg(all(feature = "loader", target_os = "linux"))]
pub mod bpf_loader;
pub mod conflict;
pub mod crdt;
pub mod ebpf_model;
#[cfg(all(feature = "loader", target_os = "linux"))]
mod unix_connect;
pub mod waypipe;

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use fabric_schema::identity::{EntityId, HostId};
use fabric_traits::{
    EndpointTuple, FabricError, FabricResult, ListenerState, LoopbackScope, RouteTableSync,
};

#[cfg(all(feature = "loader", target_os = "linux"))]
pub use bpf_loader::{BindOwner, BpfLoaderError, BpfObjects, SockbridgeBpf, UnixBpfEvent};
pub use conflict::{BindConflictEnforcer, BindEnforcementMode, FourSocketSentinelBinding};
pub use crdt::{CrdtClock, CrdtListenerRecord, EndpointCrdt};
pub use ebpf_model::{EbpfHookError, SkStorageEntry, SockDiagRecord, SockStorageTracker};
#[cfg(all(feature = "loader", target_os = "linux"))]
pub use unix_connect::UnixConnectError;
pub use waypipe::{WaypipeError, WaypipePlan, WaypipeRole};

/// Crate revision aligned with Milestone M12 (B6: compiled `aya-ebpf` programs and `waypipe` wiring).
pub const CONTRACT_REVISION: &str = "m12-sockbridge-b6";

/// Full `sockbridge` dataplane + CRDT controller driving any [`RouteTableSync`] control plane.
#[derive(Debug)]
pub struct SockbridgeController<S: RouteTableSync> {
    local_host: HostId,
    sync: S,
    tracker: Arc<Mutex<SockStorageTracker>>,
    enforcer: Arc<Mutex<BindConflictEnforcer>>,
    crdt: Arc<Mutex<EndpointCrdt>>,
    seq: Arc<Mutex<u64>>,
}

impl<S: RouteTableSync> SockbridgeController<S> {
    pub fn new(local_host: HostId, sync: S, mode: BindEnforcementMode) -> Self {
        Self {
            local_host,
            sync,
            tracker: Arc::new(Mutex::new(SockStorageTracker::default())),
            enforcer: Arc::new(Mutex::new(BindConflictEnforcer::new(mode))),
            crdt: Arc::new(Mutex::new(EndpointCrdt::default())),
            seq: Arc::new(Mutex::new(1)),
        }
    }

    fn next_seq(&self) -> FabricResult<u64> {
        let mut s = self
            .seq
            .lock()
            .map_err(|_| FabricError::InvalidState("seq lock poisoned".into()))?;
        let val = *s;
        *s = s.saturating_add(1);
        Ok(val)
    }

    /// Handle a guest/container TCP bind+listen sequence end-to-end across eBPF `SK_STORAGE`,
    /// `-EADDRINUSE` enforcer, CRDT, and remote `RouteTableSync::publish_bind`.
    pub async fn bind_and_listen_tcp(
        &self,
        sock_cookie: u64,
        entity_id: EntityId,
        tuple: EndpointTuple,
        so_reuseport: bool,
        scope: LoopbackScope,
    ) -> FabricResult<(EndpointTuple, u32)> {
        let port_zero = matches!(tuple, EndpointTuple::Ip { port: 0, .. });
        let assigned = {
            let mut enf = self
                .enforcer
                .lock()
                .map_err(|_| FabricError::InvalidState("enforcer lock poisoned".into()))?;
            enf.try_bind(entity_id, tuple.clone(), so_reuseport, scope)?
        };

        let published = match self
            .sync
            .publish_bind(entity_id, assigned.clone(), port_zero)
            .await
        {
            Ok(ep) => ep,
            Err(err) => {
                if let Ok(mut enf) = self.enforcer.lock() {
                    enf.release_bind(entity_id, &assigned);
                }
                let _ = self.sync.invalidate_rejected(entity_id, assigned).await;
                return Err(err);
            }
        };

        let count = {
            let mut tr = self
                .tracker
                .lock()
                .map_err(|_| FabricError::InvalidState("tracker lock poisoned".into()))?;
            tr.on_cgroup_setsockopt(sock_cookie, entity_id, Some(so_reuseport), None, None);
            tr.on_tcp_listen(sock_cookie, entity_id, published.clone(), scope)
        };

        let listener = ListenerState {
            entity_id,
            endpoint: published.clone(),
            listen_refcount: count,
            is_registered_listener: true,
            loopback_scope: scope,
        };
        self.sync.set_listen_refcount(listener.clone()).await?;
        let seq = self.next_seq()?;
        if let Ok(mut c) = self.crdt.lock() {
            c.apply_local(self.local_host, seq, listener, false);
        }
        Ok((published, count))
    }

    /// Record child `accept(2)` connection in `SK_STORAGE` (must NOT increment `listen_refcount`).
    pub fn accept_connection(&self, child_cookie: u64, entity_id: EntityId) -> FabricResult<()> {
        let mut tr = self
            .tracker
            .lock()
            .map_err(|_| FabricError::InvalidState("tracker lock poisoned".into()))?;
        tr.on_accept_child(child_cookie, entity_id);
        Ok(())
    }

    /// Close or `shutdown(2)` socket cookie cleanly, decrementing `listen_refcount` (`2 -> 1 -> 0`)
    /// only when it was a registered listener, and publishing tombstone when `0`.
    pub async fn release_socket(&self, sock_cookie: u64) -> FabricResult<Option<u32>> {
        let res = {
            let mut tr = self
                .tracker
                .lock()
                .map_err(|_| FabricError::InvalidState("tracker lock poisoned".into()))?;
            tr.on_sock_close_or_release(sock_cookie)
        };
        let Some((entity_id, ep, new_cnt)) = res else {
            return Ok(None);
        };
        if new_cnt == 0 {
            if let Ok(mut enf) = self.enforcer.lock() {
                enf.release_bind(entity_id, &ep);
            }
        }
        let listener = ListenerState {
            entity_id,
            endpoint: ep,
            listen_refcount: new_cnt,
            is_registered_listener: new_cnt > 0,
            loopback_scope: LoopbackScope::MeshShared,
        };
        self.sync.set_listen_refcount(listener.clone()).await?;
        let seq = self.next_seq()?;
        if let Ok(mut c) = self.crdt.lock() {
            c.apply_local(self.local_host, seq, listener, new_cnt == 0);
        }
        Ok(Some(new_cnt))
    }

    /// Handle `TRACING` `fexit/unix_bind` + register optional `waypipe` `sun_path` rewrite.
    pub async fn bind_unix_socket(
        &self,
        sock_cookie: u64,
        entity_id: EntityId,
        guest_sun_path: &str,
        bridge_sun_path: Option<&str>,
        abstract_ns: bool,
        scope: LoopbackScope,
    ) -> FabricResult<u32> {
        let ep = EndpointTuple::Unix {
            sun_path: guest_sun_path.to_string(),
            abstract_ns,
        };
        {
            let mut enf = self
                .enforcer
                .lock()
                .map_err(|_| FabricError::InvalidState("enforcer lock poisoned".into()))?;
            enf.try_bind(entity_id, ep.clone(), false, scope)?;
        }
        self.sync.publish_bind(entity_id, ep.clone(), false).await?;

        let cnt = {
            let mut tr = self
                .tracker
                .lock()
                .map_err(|_| FabricError::InvalidState("tracker lock poisoned".into()))?;
            if let Some(target) = bridge_sun_path {
                tr.register_sun_path_rewrite(guest_sun_path, target)
                    .map_err(|e| FabricError::InvalidState(e.to_string()))?;
            }
            tr.on_fexit_unix_bind(sock_cookie, entity_id, guest_sun_path, abstract_ns, scope)
        };
        let listener = ListenerState {
            entity_id,
            endpoint: ep,
            listen_refcount: cnt,
            is_registered_listener: true,
            loopback_scope: scope,
        };
        self.sync.set_listen_refcount(listener.clone()).await?;
        let seq = self.next_seq()?;
        if let Ok(mut c) = self.crdt.lock() {
            c.apply_local(self.local_host, seq, listener, false);
        }
        Ok(cnt)
    }

    pub fn rewrite_unix_connect_path(&self, guest_sun_path: &str) -> String {
        self.tracker
            .lock()
            .map(|t| t.rewrite_connect_sun_path(guest_sun_path))
            .unwrap_or_else(|_| guest_sun_path.to_string())
    }

    /// Hydrate eBPF/tracker state via one-shot `NETLINK_SOCK_DIAG` after VM restore / `template-ready`.
    pub async fn restore_from_sock_diag(&self, records: &[SockDiagRecord]) -> FabricResult<()> {
        {
            let mut tr = self
                .tracker
                .lock()
                .map_err(|_| FabricError::InvalidState("tracker lock poisoned".into()))?;
            tr.hydrate_from_sock_diag(records);
        }
        for rec in records {
            if rec.is_listening {
                let mut enf = self
                    .enforcer
                    .lock()
                    .map_err(|_| FabricError::InvalidState("enforcer lock poisoned".into()))?;
                let _ = enf.try_bind(
                    rec.entity_id,
                    rec.endpoint.clone(),
                    rec.so_reuseport,
                    rec.loopback_scope,
                );
            }
        }
        Ok(())
    }

    pub fn listen_count(&self, entity_id: EntityId, tuple: &EndpointTuple) -> u32 {
        self.tracker
            .lock()
            .map(|t| t.active_listen_count(entity_id, tuple))
            .unwrap_or(0)
    }

    pub fn established_count(&self) -> usize {
        self.tracker
            .lock()
            .map(|t| t.established_sock_count())
            .unwrap_or(0)
    }

    pub fn sentinel_addrs(&self, proto: &str, port: u16) -> Option<[IpAddr; 4]> {
        self.enforcer
            .lock()
            .ok()
            .and_then(|e| e.active_sentinel_addrs(proto, port))
    }

    pub fn crdt_snapshot(&self) -> EndpointCrdt {
        self.crdt.lock().map(|c| c.clone()).unwrap_or_default()
    }
}

/// Local in-memory [`RouteTableSync`] useful for standalone tests & local dry-runs.
#[derive(Debug, Default)]
pub struct LocalRouteTableSync {
    endpoints: Mutex<BTreeMap<EntityId, Vec<ListenerState>>>,
    next_port: Mutex<u16>,
}

#[async_trait]
impl RouteTableSync for LocalRouteTableSync {
    async fn publish_bind(
        &self,
        entity_id: EntityId,
        tuple: EndpointTuple,
        port_zero: bool,
    ) -> FabricResult<EndpointTuple> {
        let resolved = match tuple {
            EndpointTuple::Ip {
                ip,
                port,
                protocol,
                v6only,
            } => {
                let p = if port_zero && port == 0 {
                    let mut np = self
                        .next_port
                        .lock()
                        .map_err(|_| FabricError::InvalidState("port lock poisoned".into()))?;
                    if *np == 0 {
                        *np = 40_000;
                    }
                    let assigned = *np;
                    *np = np.saturating_add(1);
                    assigned
                } else {
                    port
                };
                EndpointTuple::Ip {
                    ip,
                    port: p,
                    protocol,
                    v6only,
                }
            }
            unix @ EndpointTuple::Unix { .. } => unix,
        };
        let mut map = self
            .endpoints
            .lock()
            .map_err(|_| FabricError::InvalidState("route table poisoned".into()))?;
        let list = map.entry(entity_id).or_default();
        if !list.iter().any(|l| l.endpoint == resolved) {
            list.push(ListenerState {
                entity_id,
                endpoint: resolved.clone(),
                listen_refcount: 1,
                is_registered_listener: true,
                loopback_scope: LoopbackScope::MeshShared,
            });
        }
        let _ = (
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        );
        Ok(resolved)
    }

    async fn set_listen_refcount(&self, state: ListenerState) -> FabricResult<()> {
        let mut map = self
            .endpoints
            .lock()
            .map_err(|_| FabricError::InvalidState("route table poisoned".into()))?;
        let list = map.entry(state.entity_id).or_default();
        if state.listen_refcount == 0 {
            list.retain(|l| l.endpoint != state.endpoint);
        } else if let Some(existing) = list.iter_mut().find(|l| l.endpoint == state.endpoint) {
            *existing = state;
        } else {
            list.push(state);
        }
        Ok(())
    }

    async fn query_endpoint(&self, entity_id: EntityId) -> FabricResult<Vec<ListenerState>> {
        let map = self
            .endpoints
            .lock()
            .map_err(|_| FabricError::InvalidState("route table poisoned".into()))?;
        Ok(map.get(&entity_id).cloned().unwrap_or_default())
    }

    async fn invalidate_rejected(
        &self,
        entity_id: EntityId,
        endpoint: EndpointTuple,
    ) -> FabricResult<()> {
        let mut map = self
            .endpoints
            .lock()
            .map_err(|_| FabricError::InvalidState("route table poisoned".into()))?;
        if let Some(list) = map.get_mut(&entity_id) {
            list.retain(|l| l.endpoint != endpoint);
        }
        Ok(())
    }
}
