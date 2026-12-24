#![forbid(unsafe_code)]
//! `sockbridge` — Pure-Rust `aya` eBPF Loopback & `AF_UNIX` Bridge for Fabric
//!
//! Coordinates:
//! - `BPF_MAP_TYPE_SK_STORAGE` (`is_registered_listener`, `active_listen_count`, `established_sock_count`)
//! - `lsm/socket_bind` (`CONFIG_BPF_LSM=y`) and 4-socket sentinel `-EADDRINUSE` conflict exclusion
//! - Dual-stack `::` `v6only=0/1`, `port=0`, `SO_REUSEPORT`, `fexit/unix_bind`, `fexit/unix_listen` readiness, `waypipe` `sun_path` rewrite
//! - `NETLINK_SOCK_DIAG` restore & causal CRDT endpoint replication over [`RouteTableSync`], where an address bound on several hosts converges on the listener with the lowest `member_id`

#[cfg(all(feature = "loader", target_os = "linux"))]
pub mod bpf_loader;
pub mod conflict;
pub mod crdt;
pub mod ebpf_model;
pub mod guest;
mod peer;
mod telemetry;
#[cfg(all(feature = "loader", target_os = "linux"))]
mod unix_connect;
pub mod waypipe;

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use fabric_schema::identity::{EntityId, HostId, MemberId};
use fabric_traits::{
    EndpointTuple, FabricError, FabricResult, ListenerState, LoopbackScope, RouteTableSync,
};

#[cfg(all(feature = "loader", target_os = "linux"))]
pub use bpf_loader::{BindOwner, BpfLoaderError, BpfObjects, SockbridgeBpf, UnixBpfEvent};
pub use conflict::{BindConflictEnforcer, BindEnforcementMode, FourSocketSentinelBinding};
pub use crdt::{BindConflict, BoundListener, CrdtClock, CrdtListenerRecord, EndpointCrdt};
pub use ebpf_model::{
    EbpfHookError, SkStorageEntry, SockDiagRecord, SockStorageTracker, UnixSocketKind,
};
pub use guest::{
    BridgeStatus, LoopbackBridge, PeerDialer, PeerStream, RouteError, RouteErrorCause,
};
pub use peer::{loopback_routes, RemoteListener};
pub use telemetry::{BIND_CONFLICTS_METRIC, BIND_CONFLICT_SPAN};
#[cfg(all(feature = "loader", target_os = "linux"))]
pub use unix_connect::UnixConnectError;
pub use waypipe::{WaypipeError, WaypipePlan, WaypipeRole};

/// Crate revision aligned with Milestone M12 (B6: compiled `aya-ebpf` programs and `waypipe` wiring).
pub const CONTRACT_REVISION: &str = "m12-sockbridge-b6";

/// An `AF_UNIX` socket that `fexit/unix_bind` saw bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnixBind<'a> {
    pub sock_cookie: u64,
    pub entity_id: EntityId,
    pub sun_path: &'a str,
    pub abstract_ns: bool,
    pub kind: UnixSocketKind,
    pub scope: LoopbackScope,
}

/// Full `sockbridge` dataplane + CRDT controller driving any [`RouteTableSync`] control plane.
#[derive(Debug)]
pub struct SockbridgeController<S: RouteTableSync> {
    local_host: HostId,
    member_id: MemberId,
    sync: S,
    tracker: Arc<Mutex<SockStorageTracker>>,
    enforcer: Arc<Mutex<BindConflictEnforcer>>,
    crdt: Arc<Mutex<EndpointCrdt>>,
    seq: Arc<Mutex<u64>>,
    /// Conflicts whose loser has had its route withdrawn and that telemetry has counted.
    settled: Arc<Mutex<Vec<BindConflict>>>,
}

impl<S: RouteTableSync> SockbridgeController<S> {
    /// `member_id` is the identity under which this host contests addresses with the other hosts of the session.
    pub fn new(
        local_host: HostId,
        member_id: MemberId,
        sync: S,
        mode: BindEnforcementMode,
    ) -> Self {
        Self {
            local_host,
            member_id,
            sync,
            tracker: Arc::new(Mutex::new(SockStorageTracker::default())),
            enforcer: Arc::new(Mutex::new(BindConflictEnforcer::new(mode))),
            crdt: Arc::new(Mutex::new(EndpointCrdt::default())),
            seq: Arc::new(Mutex::new(1)),
            settled: Arc::default(),
        }
    }

    /// A sequence number above every one this host has used or seen, so that a write after a merge or a restart is the newest.
    fn next_seq(&self) -> FabricResult<u64> {
        let seen = self.lock_crdt()?.latest_seq();
        let mut next = self
            .seq
            .lock()
            .map_err(|_| FabricError::InvalidState("seq lock poisoned".into()))?;
        let seq = (*next).max(seen + 1);
        *next = seq + 1;
        Ok(seq)
    }

    /// Writes a listener of this host to the replica, and to the route table when the listener has the route.
    async fn publish_listener(
        &self,
        listener: ListenerState,
        so_reuseport: bool,
    ) -> FabricResult<()> {
        let live = listener.listen_refcount > 0;
        // A listener that lost its address has no route to update. The entry under its entity and endpoint may then be that of the winner.
        let writes_route = {
            let crdt = self.lock_crdt()?;
            let convergence = crdt.converge();
            let same = |record: &CrdtListenerRecord| {
                record.state.entity_id == listener.entity_id
                    && record.state.endpoint == listener.endpoint
            };
            let lost = convergence
                .unrouted
                .iter()
                .any(|(loser, _)| loser.member_id == self.member_id && same(loser));
            let routed_elsewhere = convergence
                .routed
                .iter()
                .any(|record| record.member_id != self.member_id && same(record));
            !(lost && live) && !routed_elsewhere
        };
        if writes_route {
            self.sync.set_listen_refcount(listener.clone()).await?;
        }
        let seq = self.next_seq()?;
        self.lock_crdt()?.apply(CrdtListenerRecord {
            clock: CrdtClock {
                seq,
                host_id: self.local_host,
            },
            member_id: self.member_id,
            so_reuseport,
            state: listener,
            tombstone: !live,
        });
        Ok(())
    }

    fn lock_crdt(&self) -> FabricResult<std::sync::MutexGuard<'_, EndpointCrdt>> {
        self.crdt
            .lock()
            .map_err(|_| FabricError::InvalidState("crdt lock poisoned".into()))
    }

    fn lock_tracker(&self) -> FabricResult<std::sync::MutexGuard<'_, SockStorageTracker>> {
        self.tracker
            .lock()
            .map_err(|_| FabricError::InvalidState("tracker lock poisoned".into()))
    }

    fn lock_enforcer(&self) -> FabricResult<std::sync::MutexGuard<'_, BindConflictEnforcer>> {
        self.enforcer
            .lock()
            .map_err(|_| FabricError::InvalidState("enforcer lock poisoned".into()))
    }

    fn lock_settled(&self) -> FabricResult<std::sync::MutexGuard<'_, Vec<BindConflict>>> {
        self.settled
            .lock()
            .map_err(|_| FabricError::InvalidState("settled conflicts lock poisoned".into()))
    }

    /// Merges the replica of another host and settles what it changes: a listener of this host that lost its address gives up its route, one whose winner is gone gets its route back, and later binds here are checked against the listeners elsewhere.
    ///
    /// Returns the conflicts that this merge brought to light, each of which is also counted under [`BIND_CONFLICTS_METRIC`] and described in a [`BIND_CONFLICT_SPAN`] span. Every host reports a conflict it sees, whichever hosts it is between.
    ///
    /// # Errors
    ///
    /// When the route table refuses a change. The merge itself stands, and the next call tries the change again.
    pub async fn merge_replica(&self, remote: &EndpointCrdt) -> FabricResult<Vec<BindConflict>> {
        let replicated = {
            let mut crdt = self.lock_crdt()?;
            crdt.merge(remote);
            crdt.live()
                .filter(|record| {
                    record.member_id != self.member_id
                        && record.state.loopback_scope == LoopbackScope::MeshShared
                })
                .map(|record| (record.state.endpoint.clone(), record.so_reuseport))
                .collect()
        };
        self.lock_enforcer()?.set_replicated(replicated);
        self.settle_conflicts().await
    }

    /// Conflicts in the merged replica, by ascending `member_id` of the loser.
    pub fn bind_conflicts(&self) -> FabricResult<Vec<BindConflict>> {
        Ok(self.lock_crdt()?.bind_conflicts())
    }

    /// Brings routes and telemetry in line with the conflicts of the replica and returns the new ones.
    async fn settle_conflicts(&self) -> FabricResult<Vec<BindConflict>> {
        let (conflicts, routed) = {
            let crdt = self.lock_crdt()?;
            let routed: Vec<_> = crdt
                .converge()
                .routed
                .into_iter()
                .map(|record| (record.member_id, record.state.clone()))
                .collect();
            (crdt.bind_conflicts(), routed)
        };
        let ended: Vec<_> = self
            .lock_settled()?
            .iter()
            .filter(|settled| !conflicts.contains(settled))
            .cloned()
            .collect();
        for conflict in ended {
            let loser = &conflict.loser;
            let regained = routed.iter().find(|(member_id, state)| {
                loser.member_id == self.member_id
                    && *member_id == self.member_id
                    && state.entity_id == loser.entity_id
                    && state.endpoint == loser.endpoint
            });
            if let Some((_, state)) = regained {
                self.sync.set_listen_refcount(state.clone()).await?;
            }
            self.lock_settled()?.retain(|settled| *settled != conflict);
        }

        let mut reported = Vec::new();
        for conflict in conflicts {
            if self.lock_settled()?.contains(&conflict) {
                continue;
            }
            let loser = &conflict.loser;
            // A route is named by entity and endpoint alone, so when both are the winner's too the route is the winner's to keep.
            let shared_with_winner = routed.iter().any(|(_, state)| {
                state.entity_id == loser.entity_id && state.endpoint == loser.endpoint
            });
            if loser.member_id == self.member_id && !shared_with_winner {
                self.sync
                    .invalidate_rejected(loser.entity_id, loser.endpoint.clone())
                    .await?;
            }
            {
                let mut settled = self.lock_settled()?;
                if settled.contains(&conflict) {
                    continue;
                }
                settled.push(conflict.clone());
            }
            telemetry::report_bind_conflict(&conflict);
            reported.push(conflict);
        }
        Ok(reported)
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
            let mut enf = self.lock_enforcer()?;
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
            let mut tr = self.lock_tracker()?;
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
        self.publish_listener(listener, so_reuseport).await?;
        Ok((published, count))
    }

    /// Record child `accept(2)` connection in `SK_STORAGE` (must NOT increment `listen_refcount`).
    pub fn accept_connection(&self, child_cookie: u64, entity_id: EntityId) -> FabricResult<()> {
        let mut tr = self.lock_tracker()?;
        tr.on_accept_child(child_cookie, entity_id);
        Ok(())
    }

    /// Close or `shutdown(2)` socket cookie cleanly, decrementing `listen_refcount` (`2 -> 1 -> 0`)
    /// only when it was a registered listener, and publishing tombstone when `0`. An `AF_UNIX` socket that was bound but never listened only gives up its name.
    pub async fn release_socket(&self, sock_cookie: u64) -> FabricResult<Option<u32>> {
        let (entry, released) = {
            let mut tr = self.lock_tracker()?;
            let entry = tr.get_entry(sock_cookie).cloned();
            (entry, tr.on_sock_close_or_release(sock_cookie))
        };
        let Some(entry) = entry else {
            return Ok(None);
        };
        let Some((entity_id, ep, new_cnt)) = released else {
            if let Some(name) = &entry.bound_endpoint {
                self.lock_enforcer()?.release_bind(entry.entity_id, name);
            }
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
            loopback_scope: entry.loopback_scope,
        };
        self.publish_listener(listener, entry.so_reuseport).await?;
        self.settle_conflicts().await?;
        Ok(Some(new_cnt))
    }

    /// Handles `TRACING` `fexit/unix_bind`: reserves the name, registers the optional `waypipe` rewrite of it to `bridge_sun_path`, and publishes the socket when its kind is ready once bound. A stream or seqpacket socket is published by [`Self::listen_unix_socket`].
    ///
    /// Returns the number of ready listeners on the name.
    pub async fn bind_unix_socket(
        &self,
        bind: UnixBind<'_>,
        bridge_sun_path: Option<&str>,
    ) -> FabricResult<u32> {
        let endpoint = EndpointTuple::Unix {
            sun_path: bind.sun_path.to_string(),
            abstract_ns: bind.abstract_ns,
        };
        self.lock_enforcer()?
            .try_bind(bind.entity_id, endpoint.clone(), false, bind.scope)?;
        if bind.kind.is_ready_when_bound() {
            let published = self
                .sync
                .publish_bind(bind.entity_id, endpoint.clone(), false)
                .await;
            if let Err(refused) = published {
                self.lock_enforcer()?
                    .release_bind(bind.entity_id, &endpoint);
                return Err(refused);
            }
        }
        let ready = {
            let mut tracker = self.lock_tracker()?;
            if let Some(target) = bridge_sun_path {
                tracker
                    .register_sun_path_rewrite(bind.sun_path, target)
                    .map_err(|e| FabricError::InvalidState(e.to_string()))?;
            }
            tracker.on_fexit_unix_bind(
                bind.sock_cookie,
                bind.entity_id,
                bind.sun_path,
                bind.abstract_ns,
                bind.kind,
                bind.scope,
            )
        };
        if bind.kind.is_ready_when_bound() {
            let listener = ListenerState {
                entity_id: bind.entity_id,
                endpoint,
                listen_refcount: ready,
                is_registered_listener: true,
                loopback_scope: bind.scope,
            };
            self.publish_listener(listener, false).await?;
        }
        Ok(ready)
    }

    /// Handles `TRACING` `fexit/unix_listen`: publishes the bound socket, which accepts connections from now on. A repeated `listen(2)` publishes nothing.
    ///
    /// Returns the number of ready listeners on the name.
    ///
    /// # Errors
    ///
    /// [`FabricError::NotFound`] for a socket whose bind did not go through [`Self::bind_unix_socket`], and whatever the route table refuses the name with.
    pub async fn listen_unix_socket(&self, sock_cookie: u64) -> FabricResult<u32> {
        let not_bound =
            || FabricError::NotFound(format!("socket {sock_cookie} has no tracked AF_UNIX bind"));
        let (entity_id, endpoint, loopback_scope) = {
            let tracker = self.lock_tracker()?;
            let entry = tracker.get_entry(sock_cookie).ok_or_else(not_bound)?;
            let endpoint = match &entry.bound_endpoint {
                Some(endpoint @ EndpointTuple::Unix { .. }) => endpoint.clone(),
                _ => return Err(not_bound()),
            };
            if entry.is_registered_listener {
                return Ok(tracker.active_listen_count(entry.entity_id, &endpoint));
            }
            (entry.entity_id, endpoint, entry.loopback_scope)
        };
        self.sync
            .publish_bind(entity_id, endpoint.clone(), false)
            .await?;
        let ready = self
            .lock_tracker()?
            .on_fexit_unix_listen(sock_cookie)
            .ok_or_else(not_bound)?;
        let listener = ListenerState {
            entity_id,
            endpoint,
            listen_refcount: ready,
            is_registered_listener: true,
            loopback_scope,
        };
        self.publish_listener(listener, false).await?;
        Ok(ready)
    }

    pub fn rewrite_unix_connect_path(&self, guest_sun_path: &str) -> String {
        self.tracker
            .lock()
            .map(|t| t.rewrite_connect_sun_path(guest_sun_path))
            .unwrap_or_else(|_| guest_sun_path.to_string())
    }

    /// Hydrate eBPF/tracker state via one-shot `NETLINK_SOCK_DIAG` after VM restore / `template-ready`, and publish the listeners found, which the kernel holds already.
    pub async fn restore_from_sock_diag(&self, records: &[SockDiagRecord]) -> FabricResult<()> {
        self.lock_tracker()?.hydrate_from_sock_diag(records);
        for rec in records.iter().filter(|rec| rec.is_listening) {
            self.lock_enforcer()?.hold(
                rec.entity_id,
                rec.endpoint.clone(),
                rec.so_reuseport,
                rec.loopback_scope,
            )?;
            let listener = ListenerState {
                entity_id: rec.entity_id,
                endpoint: rec.endpoint.clone(),
                listen_refcount: self.listen_count(rec.entity_id, &rec.endpoint),
                is_registered_listener: true,
                loopback_scope: rec.loopback_scope,
            };
            self.publish_listener(listener, rec.so_reuseport).await?;
        }
        self.settle_conflicts().await?;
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
