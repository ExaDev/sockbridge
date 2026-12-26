//! Listeners of the session that other hosts hold, and the mesh address behind which each one is reached.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use fabric_schema::identity::FabricId;
use fabric_traits::{EndpointTuple, FabricResult, LoopbackScope, RouteTableSync, WgVipController};

use crate::listeners::BoundListener;
use crate::SockbridgeController;

/// A listener on another host that receives the connections made to its address in this session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteListener {
    pub listener: BoundListener,
    /// Mesh address of the entity that listens. It follows the entity from host to host.
    pub wg_vip: Ipv6Addr,
}

impl RemoteListener {
    /// Local loopback addresses at which a process expects the listener: the address itself, or the loopback address of every family that a wildcard covers. Empty for a listener on another interface and for one that is not TCP.
    pub fn loopback_addrs(&self) -> Vec<SocketAddr> {
        let EndpointTuple::Ip {
            ip,
            port,
            protocol,
            v6only,
        } = &self.listener.endpoint
        else {
            return Vec::new();
        };
        if protocol != "tcp" {
            return Vec::new();
        }
        let (v4, v6) = (Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into());
        let ips: Vec<IpAddr> = match ip.to_canonical() {
            IpAddr::V4(ip) if ip.is_unspecified() => vec![v4],
            IpAddr::V6(ip) if ip.is_unspecified() && *v6only => vec![v6],
            IpAddr::V6(ip) if ip.is_unspecified() => vec![v4, v6],
            ip if ip.is_loopback() => vec![ip],
            _ => Vec::new(),
        };
        ips.into_iter()
            .map(|ip| SocketAddr::new(ip, *port))
            .collect()
    }

    /// Has the mesh wake the entity, for a listener that does not answer because its host suspended it. Returns the listener on the host that now runs it, still behind the same mesh address.
    ///
    /// # Errors
    ///
    /// As [`WgVipController::hrw_wake_dormant`].
    pub async fn wake<V: WgVipController + ?Sized>(self, vips: &V) -> FabricResult<Self> {
        let host_id = vips.hrw_wake_dormant(self.listener.entity_id).await?;
        Ok(Self {
            listener: BoundListener {
                host_id,
                ..self.listener
            },
            ..self
        })
    }
}

/// Routes for [`crate::LoopbackBridge::set_routes`] that make `listeners` reachable at their loopback addresses. Where several share an address through `SO_REUSEPORT`, the first gets it.
pub fn loopback_routes(listeners: &[RemoteListener]) -> BTreeMap<SocketAddr, RemoteListener> {
    let mut routes = BTreeMap::new();
    for listener in listeners {
        for addr in listener.loopback_addrs() {
            routes.entry(addr).or_insert_with(|| listener.clone());
        }
    }
    routes
}

impl<S: RouteTableSync> SockbridgeController<S> {
    /// Listeners in [`LoopbackScope::MeshShared`] that other hosts hold and that have the route to their address, each with the mesh address `vips` allocates to its entity in the fabric `fabric_id`.
    pub fn remote_listeners<V: WgVipController + ?Sized>(
        &self,
        vips: &V,
        fabric_id: FabricId,
    ) -> FabricResult<Vec<RemoteListener>> {
        let listeners = self.lock_listeners()?;
        Ok(listeners
            .replica()
            .routes()
            .routed
            .into_iter()
            .filter(|record| {
                record.member_id != self.member_id
                    && record.loopback_scope == LoopbackScope::MeshShared
            })
            .map(|record| RemoteListener {
                wg_vip: vips.allocate_vip(fabric_id, record.entity_id),
                listener: record.into(),
            })
            .collect())
    }
}
