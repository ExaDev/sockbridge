//! An `AF_UNIX` socket is published when its peers can reach it: at bind for a datagram socket, at `listen(2)` for the others.

use fabric_schema::identity::{EntityId, HostId, MemberId};
use fabric_traits::{EndpointTuple, FabricError, LoopbackScope, RouteTableSync};
use sockbridge::{
    BindEnforcementMode, LocalRouteTableSync, SockbridgeController, UnixBind, UnixSocketKind,
};

const ENTITY: EntityId = EntityId([1; 32]);

fn name(sun_path: &str) -> EndpointTuple {
    EndpointTuple::Unix {
        sun_path: sun_path.into(),
        abstract_ns: true,
    }
}

fn bind(sock_cookie: u64, sun_path: &str, kind: UnixSocketKind) -> UnixBind<'_> {
    UnixBind {
        sock_cookie,
        entity_id: ENTITY,
        sun_path,
        abstract_ns: true,
        kind,
        scope: LoopbackScope::MeshShared,
    }
}

fn controller(routes: &LocalRouteTableSync) -> SockbridgeController<LocalRouteTableSync> {
    SockbridgeController::new(
        [5; 16],
        HostId([!1; 32]),
        MemberId([1; 32]),
        routes.clone(),
        BindEnforcementMode::BpfLsmSocketBind,
    )
}

/// Sockets that the route table and this host have on any name.
async fn published(
    controller: &SockbridgeController<LocalRouteTableSync>,
    routes: &LocalRouteTableSync,
) -> usize {
    controller.replicate().await.unwrap();
    routes.query_endpoint(ENTITY).await.unwrap().len()
}

#[tokio::test]
async fn a_connection_oriented_socket_is_published_when_it_listens() {
    for kind in [UnixSocketKind::Stream, UnixSocketKind::SeqPacket] {
        let routes = LocalRouteTableSync::default();
        let controller = controller(&routes);
        let bound = controller.bind_unix_socket(bind(1, "app", kind), None);
        assert_eq!(bound.unwrap(), 0);
        assert_eq!(published(&controller, &routes).await, 0);
        let taken = controller.bind_unix_socket(bind(2, "app", kind), None);
        assert!(
            matches!(taken, Err(FabricError::AddrInUse(_))),
            "the name is taken before it is ready"
        );

        assert_eq!(controller.listen_unix_socket(1).unwrap(), 1);
        assert_eq!(published(&controller, &routes).await, 1);
        assert_eq!(controller.listen_unix_socket(1).unwrap(), 1);
        assert!(
            !controller.needs_replication().unwrap(),
            "a second listen changes nothing"
        );

        assert_eq!(controller.release_socket(1).unwrap(), Some(0));
        assert_eq!(published(&controller, &routes).await, 0);
    }
}

#[tokio::test]
async fn a_datagram_socket_is_published_when_it_is_bound() {
    let routes = LocalRouteTableSync::default();
    let controller = controller(&routes);
    let bound = controller.bind_unix_socket(bind(1, "log", UnixSocketKind::Datagram), None);
    assert_eq!(bound.unwrap(), 1);
    assert_eq!(published(&controller, &routes).await, 1);
}

#[tokio::test]
async fn a_socket_that_never_listened_gives_up_its_name() {
    let routes = LocalRouteTableSync::default();
    let controller = controller(&routes);
    for cookie in [1, 2] {
        let bound = controller.bind_unix_socket(bind(cookie, "app", UnixSocketKind::Stream), None);
        assert_eq!(bound.unwrap(), 0);
        assert_eq!(controller.release_socket(cookie).unwrap(), None);
    }
    assert_eq!(controller.listeners().unwrap().records().count(), 0);
}

#[test]
fn a_socket_whose_bind_was_not_seen_is_not_counted_as_ready() {
    let controller = controller(&LocalRouteTableSync::default());
    assert!(matches!(
        controller.listen_unix_socket(9),
        Err(FabricError::NotFound(_))
    ));
    assert_eq!(controller.listen_count(ENTITY, &name("app")), 0);
}
