//! `sockbridge` as a consumer of `WgVipController` and `HostAdoptionBridge`.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Mutex;

use async_trait::async_trait;
use fabric_schema::identity::{EndpointRecord, EntityId, FabricId, HostId, MemberId};
use fabric_schema::lease::Digest32;
use fabric_schema::runtime::RuntimeCapabilities;
use fabric_traits::{
    AdoptionPosture, EndpointTuple, FabricError, FabricResult, HostAdoptionBridge, LoopbackScope,
    PreemptReason, PskProposal, WgVipController,
};
use sockbridge::{
    loopback_routes, BindEnforcementMode, LocalRouteTableSync, SockbridgeController, WaypipePlan,
    WaypipeRole,
};

fn unused<T>(method: &str) -> FabricResult<T> {
    Err(FabricError::Unsupported(format!("{method} is not used")))
}

/// Mesh whose addresses end in the first byte of the entity, and which wakes every entity on `wakes_on`.
struct Mesh {
    wakes_on: HostId,
}

#[async_trait]
impl WgVipController for Mesh {
    fn derive_ula_ip(&self, _: FabricId, _: HostId, _: &str) -> Ipv6Addr {
        Ipv6Addr::UNSPECIFIED
    }

    fn allocate_vip(&self, fabric_id: FabricId, entity_id: EntityId) -> Ipv6Addr {
        let [fabric, entity] = [fabric_id.0[0], entity_id.0[0]].map(u16::from);
        Ipv6Addr::new(0xfd00, fabric, 0, 0, 0, 0, 0, entity)
    }

    async fn bind_vip(&self, _: EndpointRecord) -> FabricResult<()> {
        unused("bind_vip")
    }

    async fn handoff_vip(&self, _: EntityId, _: HostId, _: u64) -> FabricResult<()> {
        unused("handoff_vip")
    }

    async fn notify_vip_moved(&self, _: EntityId, _: Ipv6Addr) -> FabricResult<()> {
        unused("notify_vip_moved")
    }

    async fn hrw_wake_dormant(&self, _: EntityId) -> FabricResult<HostId> {
        Ok(self.wakes_on)
    }

    async fn propose_psk(&self, _: PskProposal) -> FabricResult<()> {
        unused("propose_psk")
    }

    async fn ack_psk(&self, _: HostId, _: [u8; 16], _: u64) -> FabricResult<()> {
        unused("ack_psk")
    }

    async fn set_cidr_route(&self, _: Ipv4Addr, _: u8, _: HostId) -> FabricResult<()> {
        unused("set_cidr_route")
    }
}

/// Host that records the sockets it projects.
#[derive(Default)]
struct Host {
    projected: Mutex<Vec<(String, String)>>,
}

#[async_trait]
impl HostAdoptionBridge for Host {
    async fn adopt_path(&self, _: &str, _: AdoptionPosture) -> FabricResult<Digest32> {
        unused("adopt_path")
    }

    async fn watch_external_mutations(&self, _: &str) -> FabricResult<Vec<String>> {
        unused("watch_external_mutations")
    }

    async fn mount_io_uring_lockstep(&self, _: &str, _: &str) -> FabricResult<()> {
        unused("mount_io_uring_lockstep")
    }

    async fn project_host_socket(&self, host_sock: &str, guest_sock: &str) -> FabricResult<()> {
        self.projected
            .lock()
            .unwrap()
            .push((host_sock.into(), guest_sock.into()));
        Ok(())
    }

    async fn bridge_non_linux_accel(&self, _: &str) -> FabricResult<RuntimeCapabilities> {
        unused("bridge_non_linux_accel")
    }

    async fn poll_owner_preempt_signals(&self) -> FabricResult<Option<PreemptReason>> {
        unused("poll_owner_preempt_signals")
    }
}

const FABRIC: FabricId = FabricId([0xAB; 5]);

/// Host ids are in the reverse order of the member ids, so that a mix-up of the two shows.
fn host_id(id: u8) -> HostId {
    HostId([!id; 32])
}

fn controller(id: u8, routes: &LocalRouteTableSync) -> SockbridgeController<LocalRouteTableSync> {
    SockbridgeController::new(
        [5; 16],
        host_id(id),
        MemberId([id; 32]),
        routes.clone(),
        BindEnforcementMode::BpfLsmSocketBind,
    )
}

fn ip(protocol: &str, ip: &str, port: u16, v6only: bool) -> EndpointTuple {
    EndpointTuple::Ip {
        ip: ip.parse().unwrap(),
        port,
        protocol: protocol.into(),
        v6only,
    }
}

fn listen(
    on: &SockbridgeController<LocalRouteTableSync>,
    entity: u8,
    endpoint: EndpointTuple,
    scope: LoopbackScope,
) {
    on.bind_and_listen_tcp(
        u64::from(entity),
        EntityId([entity; 32]),
        endpoint,
        false,
        scope,
    )
    .unwrap();
}

#[tokio::test]
async fn a_remote_listener_is_found_behind_the_mesh_address_of_its_entity() {
    let routes = LocalRouteTableSync::default();
    let (here, there) = (controller(1, &routes), controller(2, &routes));
    let mesh = Mesh {
        wakes_on: host_id(3),
    };
    let shared = LoopbackScope::MeshShared;
    listen(&here, 0x10, ip("tcp", "127.0.0.1", 80, false), shared);
    listen(&there, 0x20, ip("tcp", "127.0.0.1", 81, false), shared);
    let isolated = ip("tcp", "127.0.0.1", 82, false);
    listen(&there, 0x21, isolated, LoopbackScope::Isolated);
    // Contested by both, so it belongs to the lower member, which is this host.
    listen(&here, 0x11, ip("tcp", "127.0.0.1", 83, false), shared);
    listen(&there, 0x22, ip("tcp", "127.0.0.1", 83, false), shared);
    there.replicate().await.unwrap();
    here.replicate().await.unwrap();

    let found = here.remote_listeners(&mesh, FABRIC).unwrap();
    let [remote] = &found[..] else {
        panic!("expected the listener on port 81 alone, got {found:?}");
    };
    assert_eq!(remote.listener.entity_id, EntityId([0x20; 32]));
    assert_eq!(remote.listener.host_id, host_id(2));
    assert_eq!(remote.wg_vip, "fd00:ab::20".parse::<Ipv6Addr>().unwrap());

    let woken = remote.clone().wake(&mesh).await.unwrap();
    assert_eq!(woken.listener.host_id, host_id(3));
    assert_eq!(woken.wg_vip, remote.wg_vip);
    assert_eq!(woken.listener.endpoint, remote.listener.endpoint);
}

#[tokio::test]
async fn a_remote_listener_appears_at_the_loopback_addresses_it_covers() {
    let mesh = Mesh {
        wakes_on: host_id(2),
    };
    let (v4, v6) = ("127.0.0.1:80", "[::1]:80");
    for (endpoint, expected) in [
        (ip("tcp", "127.0.0.1", 80, false), vec![v4]),
        (ip("tcp", "::ffff:127.0.0.1", 80, false), vec![v4]),
        (ip("tcp", "::1", 80, false), vec![v6]),
        (ip("tcp", "0.0.0.0", 80, false), vec![v4]),
        (ip("tcp", "::", 80, true), vec![v6]),
        (ip("tcp", "::", 80, false), vec![v4, v6]),
        (ip("tcp", "192.0.2.1", 80, false), vec![]),
        (ip("udp", "127.0.0.1", 80, false), vec![]),
    ] {
        let routes = LocalRouteTableSync::default();
        let (here, there) = (controller(1, &routes), controller(2, &routes));
        listen(&there, 0x20, endpoint.clone(), LoopbackScope::MeshShared);
        there.replicate().await.unwrap();
        here.replicate().await.unwrap();
        let found = here.remote_listeners(&mesh, FABRIC).unwrap();
        let expected: Vec<SocketAddr> = expected.iter().map(|addr| addr.parse().unwrap()).collect();
        assert_eq!(found[0].loopback_addrs(), expected, "{endpoint:?}");
        let routes = loopback_routes(&found);
        assert!(routes.keys().eq(&expected), "{endpoint:?}: {routes:?}");
        assert!(routes.values().all(|listener| *listener == found[0]));
    }
}

#[tokio::test]
async fn a_waypipe_plan_projects_its_host_socket_under_the_bridge_name() {
    let host = Host::default();
    let plan = |guest: &str, bridge: &str, abstract_ns| {
        WaypipePlan::new(WaypipeRole::Client, guest, bridge, abstract_ns).unwrap()
    };
    let pathname = plan("/tmp/wayland-0", "/run/fabric/wayland-0", false);
    assert!(matches!(
        pathname.project_host_socket(&host).await,
        Err(FabricError::InvalidState(_))
    ));

    let with_host = |plan: WaypipePlan| plan.with_host_socket("/run/host/wayland-0", true).unwrap();
    let pathname = with_host(pathname);
    pathname.project_host_socket(&host).await.unwrap();
    let abstract_name = with_host(plan("wayland-0", "fabric-wayland-0", true));
    abstract_name.project_host_socket(&host).await.unwrap();
    let projected = |guest: &str| ("/run/host/wayland-0".to_owned(), guest.to_owned());
    assert_eq!(
        *host.projected.lock().unwrap(),
        [
            projected("/run/fabric/wayland-0"),
            projected("\0fabric-wayland-0")
        ]
    );
}
