//! An `AF_UNIX` socket is published when its peers can reach it: at bind for a datagram socket, at `listen(2)` for the others.

use std::sync::Arc;

use async_trait::async_trait;
use fabric_schema::identity::{EntityId, HostId, MemberId};
use fabric_traits::{
    EndpointTuple, FabricError, FabricResult, ListenerState, LoopbackScope, RouteTableSync,
};
use sockbridge::{
    BindEnforcementMode, LocalRouteTableSync, SockbridgeController, UnixBind, UnixSocketKind,
};

/// Route table the test can read behind the controller, refusing the name `refused`.
#[derive(Debug, Clone, Default)]
struct Routes(Arc<LocalRouteTableSync>);

#[async_trait]
impl RouteTableSync for Routes {
    async fn publish_bind(
        &self,
        entity_id: EntityId,
        tuple: EndpointTuple,
        port_zero: bool,
    ) -> FabricResult<EndpointTuple> {
        if tuple == name("refused") {
            return Err(FabricError::AddrInUse("refused".into()));
        }
        self.0.publish_bind(entity_id, tuple, port_zero).await
    }

    async fn set_listen_refcount(&self, state: ListenerState) -> FabricResult<()> {
        self.0.set_listen_refcount(state).await
    }

    async fn query_endpoint(&self, entity_id: EntityId) -> FabricResult<Vec<ListenerState>> {
        self.0.query_endpoint(entity_id).await
    }

    async fn invalidate_rejected(
        &self,
        entity_id: EntityId,
        endpoint: EndpointTuple,
    ) -> FabricResult<()> {
        self.0.invalidate_rejected(entity_id, endpoint).await
    }
}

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

fn controller(routes: &Routes) -> SockbridgeController<Routes> {
    SockbridgeController::new(
        HostId([!1; 32]),
        MemberId([1; 32]),
        routes.clone(),
        BindEnforcementMode::BpfLsmSocketBind,
    )
}

#[tokio::test]
async fn a_connection_oriented_socket_is_published_when_it_listens() {
    for kind in [UnixSocketKind::Stream, UnixSocketKind::SeqPacket] {
        let routes = Routes::default();
        let controller = controller(&routes);
        let bound = controller.bind_unix_socket(bind(1, "app", kind), None);
        assert_eq!(bound.await.unwrap(), 0);
        assert!(routes.query_endpoint(ENTITY).await.unwrap().is_empty());
        assert!(controller.crdt_snapshot().live_endpoints(ENTITY).is_empty());
        let taken = controller.bind_unix_socket(bind(2, "app", kind), None);
        assert!(
            matches!(taken.await, Err(FabricError::AddrInUse(_))),
            "the name is taken before it is ready"
        );

        assert_eq!(controller.listen_unix_socket(1).await.unwrap(), 1);
        assert_eq!(routes.query_endpoint(ENTITY).await.unwrap().len(), 1);
        let published = controller.crdt_snapshot();
        assert_eq!(published.live_endpoints(ENTITY).len(), 1);
        assert_eq!(controller.listen_unix_socket(1).await.unwrap(), 1);
        assert_eq!(
            controller.crdt_snapshot().convergence_digest(),
            published.convergence_digest(),
            "a second listen changes nothing"
        );

        assert_eq!(controller.release_socket(1).await.unwrap(), Some(0));
        assert!(routes.query_endpoint(ENTITY).await.unwrap().is_empty());
    }
}

#[tokio::test]
async fn a_datagram_socket_is_published_when_it_is_bound() {
    let routes = Routes::default();
    let controller = controller(&routes);
    let bound = controller.bind_unix_socket(bind(1, "log", UnixSocketKind::Datagram), None);
    assert_eq!(bound.await.unwrap(), 1);
    assert_eq!(routes.query_endpoint(ENTITY).await.unwrap().len(), 1);
}

#[tokio::test]
async fn a_socket_that_never_listened_gives_up_its_name() {
    let routes = Routes::default();
    let controller = controller(&routes);
    for cookie in [1, 2] {
        let bound = controller.bind_unix_socket(bind(cookie, "app", UnixSocketKind::Stream), None);
        assert_eq!(bound.await.unwrap(), 0);
        assert_eq!(controller.release_socket(cookie).await.unwrap(), None);
    }
    assert!(controller.crdt_snapshot().live_endpoints(ENTITY).is_empty());
}

#[tokio::test]
async fn a_refused_socket_is_not_counted_as_ready() {
    let routes = Routes::default();
    let controller = controller(&routes);
    assert!(matches!(
        controller.listen_unix_socket(9).await,
        Err(FabricError::NotFound(_))
    ));

    let bound = controller.bind_unix_socket(bind(1, "refused", UnixSocketKind::Stream), None);
    assert_eq!(bound.await.unwrap(), 0);
    assert!(controller.listen_unix_socket(1).await.is_err());
    assert_eq!(controller.listen_count(ENTITY, &name("refused")), 0);
    controller.release_socket(1).await.unwrap();

    for cookie in [2, 3] {
        let datagram = bind(cookie, "refused", UnixSocketKind::Datagram);
        let refused = controller.bind_unix_socket(datagram, None).await;
        assert!(
            matches!(&refused, Err(FabricError::AddrInUse(by)) if by == "refused"),
            "the route table refuses it each time, not a name left reserved: {refused:?}"
        );
    }
}
