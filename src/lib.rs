#![forbid(unsafe_code)]
//! `sockbridge` — Pure-Rust `aya` eBPF Loopback & `AF_UNIX` Bridge for Fabric
//!
//! Coordinates:
//! - `BPF_MAP_TYPE_SK_STORAGE` (`is_registered_listener`, `active_listen_count`, `established_sock_count`)
//! - `lsm/socket_bind` (`CONFIG_BPF_LSM=y`) and 4-socket sentinel `-EADDRINUSE` conflict exclusion
//! - Dual-stack `::` `v6only=0/1`, `port=0`, `SO_REUSEPORT`, `fexit/unix_bind`, `fexit/unix_listen` readiness, `waypipe` `sun_path` rewrite
//! - `NETLINK_SOCK_DIAG` restore & replication of listeners over [`RouteTableSync::replicate_listeners`], where an address bound on several hosts converges on the listener with the lowest `member_id`

#[cfg(all(feature = "loader", target_os = "linux"))]
pub mod bpf_loader;
pub mod conflict;
pub mod ebpf_model;
pub mod guest;
mod listeners;
mod peer;
mod telemetry;
#[cfg(all(feature = "loader", target_os = "linux"))]
mod unix_connect;
pub mod waypipe;

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use fabric_schema::identity::{EntityId, HostId, MemberId};
use fabric_schema::route::{ListenerContractVersion, ListenerReplica, ListenerUpdate};
use fabric_traits::{
    EndpointTuple, FabricError, FabricResult, ListenerState, LoopbackScope, RouteTableSync,
};

#[cfg(all(feature = "loader", target_os = "linux"))]
pub use bpf_loader::{BindOwner, BpfLoaderError, BpfObjects, SockbridgeBpf, UnixBpfEvent};
pub use conflict::{BindConflictEnforcer, BindEnforcementMode, FourSocketSentinelBinding};
pub use ebpf_model::{
    EbpfHookError, SkStorageEntry, SockDiagRecord, SockStorageTracker, UnixSocketKind,
};
pub use guest::{
    BridgeStatus, LoopbackBridge, PeerDialer, PeerStream, RouteError, RouteErrorCause,
};
pub use listeners::{BindConflict, BoundListener};
pub use peer::{loopback_routes, RemoteListener};
pub use telemetry::{BIND_CONFLICTS_METRIC, BIND_CONFLICT_SPAN};
#[cfg(all(feature = "loader", target_os = "linux"))]
pub use unix_connect::UnixConnectError;
pub use waypipe::{WaypipeError, WaypipePlan, WaypipeRole};

use listeners::{OwnListener, SessionListeners};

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

/// Full `sockbridge` dataplane controller of one session on one host, over any [`RouteTableSync`] control plane.
///
/// A bind is decided on this host alone, against its own sockets and the listeners it has learnt of. [`Self::replicate`] tells the route table afterwards.
#[derive(Debug)]
pub struct SockbridgeController<S: RouteTableSync> {
    session_id: [u8; 16],
    member_id: MemberId,
    sync: S,
    tracker: Mutex<SockStorageTracker>,
    enforcer: Mutex<BindConflictEnforcer>,
    listeners: Mutex<SessionListeners>,
    /// Conflicts that telemetry has counted and that are not over.
    reported: Mutex<Vec<BindConflict>>,
}

impl<S: RouteTableSync> SockbridgeController<S> {
    /// `member_id` is the identity under which this host contests addresses with the other hosts of the session `session_id`.
    pub fn new(
        session_id: [u8; 16],
        local_host: HostId,
        member_id: MemberId,
        sync: S,
        mode: BindEnforcementMode,
    ) -> Self {
        Self {
            session_id,
            member_id,
            sync,
            tracker: Mutex::default(),
            enforcer: Mutex::new(BindConflictEnforcer::new(mode)),
            listeners: Mutex::new(SessionListeners::new(local_host, member_id)),
            reported: Mutex::default(),
        }
    }

    fn lock_listeners(&self) -> FabricResult<std::sync::MutexGuard<'_, SessionListeners>> {
        self.listeners
            .lock()
            .map_err(|_| FabricError::InvalidState("listeners lock poisoned".into()))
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

    /// Sends the route table the listeners it does not have yet and joins the ones it returns. Later binds here are then checked against the listeners elsewhere.
    ///
    /// Call it when [`Self::needs_replication`] says so, and from time to time to learn of the other hosts.
    ///
    /// Returns the conflicts that came to light, each of which is also counted under [`BIND_CONFLICTS_METRIC`] and described in a [`BIND_CONFLICT_SPAN`] span. Every host reports a conflict it sees, whichever hosts it is between.
    ///
    /// # Errors
    ///
    /// Those of [`RouteTableSync::replicate_listeners`]. No bind is undone, and the next call sends the same listeners again.
    pub async fn replicate(&self) -> FabricResult<Vec<BindConflict>> {
        // The second round sends what the first answer made this host say again about its own listeners.
        for _ in 0..2 {
            let update = ListenerUpdate {
                version: ListenerContractVersion::V1,
                session_id: self.session_id,
                listeners: self.lock_listeners()?.unconfirmed(),
            };
            let answer = self.sync.replicate_listeners(update).await?;
            if answer.session_id != self.session_id {
                return Err(FabricError::InvalidState(
                    "the route table answered for another session".into(),
                ));
            }
            self.lock_listeners()?.join_answer(answer.listeners)?;
            self.refresh_enforcer()?;
            if !self.needs_replication()? {
                break;
            }
        }
        self.report_conflicts()
    }

    /// Whether this host has a listener, or knows of one, that the route table did not have when it last answered.
    pub fn needs_replication(&self) -> FabricResult<bool> {
        Ok(!self.lock_listeners()?.unconfirmed().is_empty())
    }

    /// Withdraws a listener whose host rejected the first packet sent to it. [`Self::replicate`] tells the other hosts. If it still listens, its host says so again and gets the route back.
    pub fn withdraw_rejected(&self, listener: &BoundListener) -> FabricResult<()> {
        self.lock_listeners()?.withdraw(listener)?;
        self.refresh_enforcer()
    }

    fn refresh_enforcer(&self) -> FabricResult<()> {
        let elsewhere = self.lock_listeners()?.elsewhere();
        self.lock_enforcer()?.set_replicated(elsewhere);
        Ok(())
    }

    /// Conflicts in the replica of this host, by ascending `member_id` of the loser.
    pub fn bind_conflicts(&self) -> FabricResult<Vec<BindConflict>> {
        Ok(self.lock_listeners()?.conflicts())
    }

    /// Listeners of the session that this host knows of, withdrawn ones included.
    pub fn listeners(&self) -> FabricResult<ListenerReplica> {
        Ok(self.lock_listeners()?.replica().clone())
    }

    fn report_conflicts(&self) -> FabricResult<Vec<BindConflict>> {
        let conflicts = self.bind_conflicts()?;
        let mut reported = self
            .reported
            .lock()
            .map_err(|_| FabricError::InvalidState("reported conflicts lock poisoned".into()))?;
        let new: Vec<_> = conflicts
            .iter()
            .filter(|conflict| !reported.contains(conflict))
            .cloned()
            .collect();
        *reported = conflicts;
        new.iter().for_each(telemetry::report_bind_conflict);
        Ok(new)
    }

    /// Handles a TCP bind and listen of a guest or container. The address, whose port is assigned here when it is 0, is refused when it conflicts with a listener that this host knows of.
    ///
    /// Returns the address with its port, and the number of sockets that listen on it.
    pub fn bind_and_listen_tcp(
        &self,
        sock_cookie: u64,
        entity_id: EntityId,
        tuple: EndpointTuple,
        so_reuseport: bool,
        scope: LoopbackScope,
    ) -> FabricResult<(EndpointTuple, u32)> {
        let assigned = self
            .lock_enforcer()?
            .try_bind(entity_id, tuple, so_reuseport, scope)?;
        let listen_refcount = {
            let mut tracker = self.lock_tracker()?;
            tracker.on_cgroup_setsockopt(sock_cookie, entity_id, Some(so_reuseport), None, None);
            tracker.on_tcp_listen(sock_cookie, entity_id, assigned.clone(), scope)
        };
        let own = OwnListener {
            so_reuseport,
            loopback_scope: scope,
            listen_refcount,
        };
        self.lock_listeners()?
            .set_own(entity_id, assigned.clone(), own)?;
        Ok((assigned, listen_refcount))
    }

    /// Record child `accept(2)` connection in `SK_STORAGE` (must NOT increment `listen_refcount`).
    pub fn accept_connection(&self, child_cookie: u64, entity_id: EntityId) -> FabricResult<()> {
        let mut tr = self.lock_tracker()?;
        tr.on_accept_child(child_cookie, entity_id);
        Ok(())
    }

    /// Handles the close or `shutdown(2)` of a socket. The listener is withdrawn when its last socket goes. An `AF_UNIX` socket that was bound but never listened only gives up its name.
    ///
    /// Returns the sockets that still listen on the address, or `None` for a socket that did not listen.
    pub fn release_socket(&self, sock_cookie: u64) -> FabricResult<Option<u32>> {
        let (entry, released) = {
            let mut tr = self.lock_tracker()?;
            let entry = tr.get_entry(sock_cookie).cloned();
            (entry, tr.on_sock_close_or_release(sock_cookie))
        };
        let Some(entry) = entry else {
            return Ok(None);
        };
        let Some((entity_id, endpoint, listen_refcount)) = released else {
            if let Some(name) = &entry.bound_endpoint {
                self.lock_enforcer()?.release_bind(entry.entity_id, name);
            }
            return Ok(None);
        };
        if listen_refcount == 0 {
            self.lock_enforcer()?.release_bind(entity_id, &endpoint);
        }
        let own = OwnListener {
            so_reuseport: entry.so_reuseport,
            loopback_scope: entry.loopback_scope,
            listen_refcount,
        };
        self.lock_listeners()?.set_own(entity_id, endpoint, own)?;
        Ok(Some(listen_refcount))
    }

    /// Handles `TRACING` `fexit/unix_bind`: reserves the name, registers the optional `waypipe` rewrite of it to `bridge_sun_path`, and publishes the socket when its kind is ready once bound. A stream or seqpacket socket is published by [`Self::listen_unix_socket`].
    ///
    /// Returns the number of ready listeners on the name.
    pub fn bind_unix_socket(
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
            self.publish_unix(bind.entity_id, endpoint, bind.scope, ready)?;
        }
        Ok(ready)
    }

    /// Handles `TRACING` `fexit/unix_listen`: publishes the bound socket, which accepts connections from now on. A repeated `listen(2)` publishes nothing.
    ///
    /// Returns the number of ready listeners on the name.
    ///
    /// # Errors
    ///
    /// [`FabricError::NotFound`] for a socket whose bind did not go through [`Self::bind_unix_socket`].
    pub fn listen_unix_socket(&self, sock_cookie: u64) -> FabricResult<u32> {
        let not_bound =
            || FabricError::NotFound(format!("socket {sock_cookie} has no tracked AF_UNIX bind"));
        let (entity_id, endpoint, scope, ready) = {
            let mut tracker = self.lock_tracker()?;
            let entry = tracker.get_entry(sock_cookie).ok_or_else(not_bound)?;
            let (entity_id, scope) = (entry.entity_id, entry.loopback_scope);
            let endpoint = match &entry.bound_endpoint {
                Some(endpoint @ EndpointTuple::Unix { .. }) => endpoint.clone(),
                _ => return Err(not_bound()),
            };
            let ready = tracker
                .on_fexit_unix_listen(sock_cookie)
                .ok_or_else(not_bound)?;
            (entity_id, endpoint, scope, ready)
        };
        self.publish_unix(entity_id, endpoint, scope, ready)?;
        Ok(ready)
    }

    fn publish_unix(
        &self,
        entity_id: EntityId,
        endpoint: EndpointTuple,
        loopback_scope: LoopbackScope,
        listen_refcount: u32,
    ) -> FabricResult<()> {
        let own = OwnListener {
            so_reuseport: false,
            loopback_scope,
            listen_refcount,
        };
        Ok(self.lock_listeners()?.set_own(entity_id, endpoint, own)?)
    }

    pub fn rewrite_unix_connect_path(&self, guest_sun_path: &str) -> String {
        self.tracker
            .lock()
            .map(|t| t.rewrite_connect_sun_path(guest_sun_path))
            .unwrap_or_else(|_| guest_sun_path.to_string())
    }

    /// Hydrate eBPF/tracker state via one-shot `NETLINK_SOCK_DIAG` after VM restore / `template-ready`, and publish the listeners found, which the kernel holds already.
    pub fn restore_from_sock_diag(&self, records: &[SockDiagRecord]) -> FabricResult<()> {
        self.lock_tracker()?.hydrate_from_sock_diag(records);
        for rec in records.iter().filter(|rec| rec.is_listening) {
            self.lock_enforcer()?.hold(
                rec.entity_id,
                rec.endpoint.clone(),
                rec.so_reuseport,
                rec.loopback_scope,
            )?;
            let own = OwnListener {
                so_reuseport: rec.so_reuseport,
                loopback_scope: rec.loopback_scope,
                listen_refcount: self.listen_count(rec.entity_id, &rec.endpoint),
            };
            self.lock_listeners()?
                .set_own(rec.entity_id, rec.endpoint.clone(), own)?;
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
}

#[derive(Debug, Default)]
struct LocalRoutes {
    reservations: BTreeMap<EntityId, Vec<ListenerState>>,
    sessions: BTreeMap<[u8; 16], ListenerReplica>,
    next_port: u16,
}

/// In-memory [`RouteTableSync`] for standalone tests and local dry runs. Clones share one table.
#[derive(Debug, Clone, Default)]
pub struct LocalRouteTableSync(Arc<Mutex<LocalRoutes>>);

impl LocalRouteTableSync {
    fn lock(&self) -> FabricResult<std::sync::MutexGuard<'_, LocalRoutes>> {
        self.0
            .lock()
            .map_err(|_| FabricError::InvalidState("route table poisoned".into()))
    }
}

#[async_trait]
impl RouteTableSync for LocalRouteTableSync {
    async fn publish_bind(
        &self,
        entity_id: EntityId,
        tuple: EndpointTuple,
        port_zero: bool,
    ) -> FabricResult<EndpointTuple> {
        let mut routes = self.lock()?;
        let resolved = match tuple {
            EndpointTuple::Ip {
                ip,
                port: 0,
                protocol,
                v6only,
            } if port_zero => {
                routes.next_port = routes.next_port.max(40_000).saturating_add(1);
                EndpointTuple::Ip {
                    ip,
                    port: routes.next_port,
                    protocol,
                    v6only,
                }
            }
            resolved => resolved,
        };
        let reserved = routes.reservations.entry(entity_id).or_default();
        if !reserved.iter().any(|held| held.endpoint == resolved) {
            reserved.push(ListenerState {
                entity_id,
                endpoint: resolved.clone(),
                listen_refcount: 1,
                is_registered_listener: true,
                loopback_scope: LoopbackScope::MeshShared,
            });
        }
        Ok(resolved)
    }

    async fn set_listen_refcount(&self, state: ListenerState) -> FabricResult<()> {
        let mut routes = self.lock()?;
        let reserved = routes.reservations.entry(state.entity_id).or_default();
        reserved.retain(|held| held.endpoint != state.endpoint);
        if state.listen_refcount > 0 {
            reserved.push(state);
        }
        Ok(())
    }

    async fn query_endpoint(&self, entity_id: EntityId) -> FabricResult<Vec<ListenerState>> {
        let routes = self.lock()?;
        let reserved = routes.reservations.get(&entity_id).into_iter().flatten();
        let routed = routes
            .sessions
            .values()
            .flat_map(|session| session.routes().routed)
            .filter(|record| record.entity_id == entity_id)
            .map(|record| ListenerState {
                entity_id,
                endpoint: record.endpoint.clone(),
                listen_refcount: record.listen_refcount,
                is_registered_listener: true,
                loopback_scope: record.loopback_scope,
            });
        Ok(reserved.cloned().chain(routed).collect())
    }

    async fn invalidate_rejected(
        &self,
        entity_id: EntityId,
        endpoint: EndpointTuple,
    ) -> FabricResult<()> {
        if let Some(reserved) = self.lock()?.reservations.get_mut(&entity_id) {
            reserved.retain(|held| held.endpoint != endpoint);
        }
        Ok(())
    }

    async fn replicate_listeners(&self, update: ListenerUpdate) -> FabricResult<ListenerUpdate> {
        let mut routes = self.lock()?;
        let session = routes.sessions.entry(update.session_id).or_default();
        session.join(update.listeners)?;
        Ok(ListenerUpdate {
            listeners: session.records().cloned().collect(),
            ..update
        })
    }
}
