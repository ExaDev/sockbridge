//! Hosts that bind one address before their replicas converge: the listener with the lowest `member_id` keeps the route, and the others are reported.

use std::net::IpAddr;
use std::sync::Arc;

use async_trait::async_trait;
use fabric_schema::identity::{EntityId, HostId, MemberId};
use fabric_traits::{
    EndpointTuple, FabricError, FabricResult, ListenerState, LoopbackScope, RouteTableSync,
};
use sockbridge::{
    BindConflict, BindEnforcementMode, BoundListener, CrdtClock, CrdtListenerRecord, EndpointCrdt,
    LocalRouteTableSync, SockbridgeController,
};

/// Route table that the hosts of a session share.
#[derive(Debug, Clone, Default)]
struct SessionRoutes(Arc<LocalRouteTableSync>);

#[async_trait]
impl RouteTableSync for SessionRoutes {
    async fn publish_bind(
        &self,
        entity_id: EntityId,
        tuple: EndpointTuple,
        port_zero: bool,
    ) -> FabricResult<EndpointTuple> {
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

type Host = SockbridgeController<SessionRoutes>;

/// Host ids are in the reverse order of the member ids, so that a mix-up of the two shows.
fn host_id(id: u8) -> HostId {
    HostId([!id; 32])
}

fn host(id: u8, routes: &SessionRoutes) -> Host {
    SockbridgeController::new(
        host_id(id),
        MemberId([id; 32]),
        routes.clone(),
        BindEnforcementMode::BpfLsmSocketBind,
    )
}

fn entity(id: u8) -> EntityId {
    EntityId([id; 32])
}

fn tcp(ip: &str, port: u16) -> EndpointTuple {
    EndpointTuple::Ip {
        ip: ip.parse::<IpAddr>().unwrap(),
        port,
        protocol: "tcp".into(),
        v6only: false,
    }
}

async fn listen(on: &Host, cookie: u64, by: EntityId, at: &EndpointTuple) -> FabricResult<()> {
    on.bind_and_listen_tcp(cookie, by, at.clone(), false, LoopbackScope::MeshShared)
        .await
        .map(|_| ())
}

/// Exchanges replicas in both directions and returns what each host found.
async fn exchange(a: &Host, b: &Host) -> (Vec<BindConflict>, Vec<BindConflict>) {
    let (from_a, from_b) = (a.crdt_snapshot(), b.crdt_snapshot());
    (
        a.merge_replica(&from_b).await.unwrap(),
        b.merge_replica(&from_a).await.unwrap(),
    )
}

async fn is_routed(routes: &SessionRoutes, entity: EntityId, endpoint: &EndpointTuple) -> bool {
    let listeners = routes.query_endpoint(entity).await.unwrap();
    listeners.iter().any(|state| state.endpoint == *endpoint)
}

fn listener(id: u8, entity_id: EntityId, endpoint: &EndpointTuple) -> BoundListener {
    BoundListener {
        member_id: MemberId([id; 32]),
        host_id: host_id(id),
        entity_id,
        endpoint: endpoint.clone(),
    }
}

#[tokio::test]
async fn the_lowest_member_keeps_the_route_and_the_other_gets_it_when_the_winner_leaves() {
    let routes = SessionRoutes::default();
    let (low, high) = (host(1, &routes), host(2, &routes));
    let (low_entity, high_entity) = (entity(0xF0), entity(0x0F));
    let (specific, wildcard) = (tcp("127.0.0.1", 8080), tcp("0.0.0.0", 8080));

    // The host with the higher identity binds first and to the wider address: neither matters.
    listen(&high, 1, high_entity, &wildcard).await.unwrap();
    listen(&low, 1, low_entity, &specific).await.unwrap();
    assert!(is_routed(&routes, high_entity, &wildcard).await);

    let conflict = BindConflict {
        winner: listener(1, low_entity, &specific),
        loser: listener(2, high_entity, &wildcard),
    };
    let (found_by_low, found_by_high) = exchange(&low, &high).await;
    let conflicts = [conflict];
    assert_eq!(found_by_low, conflicts);
    assert_eq!(found_by_high, conflicts);
    assert!(is_routed(&routes, low_entity, &specific).await);
    assert!(!is_routed(&routes, high_entity, &wildcard).await);
    assert_eq!(
        high.listen_count(high_entity, &wildcard),
        1,
        "the loser stays bound"
    );

    // A conflict is news once.
    assert_eq!(exchange(&low, &high).await, (vec![], vec![]));
    assert_eq!(low.bind_conflicts().unwrap(), conflicts);
    assert_eq!(high.bind_conflicts().unwrap(), conflicts);

    low.release_socket(1).await.unwrap();
    assert!(!is_routed(&routes, low_entity, &specific).await);
    exchange(&low, &high).await;
    assert!(is_routed(&routes, high_entity, &wildcard).await);
    assert_eq!(high.bind_conflicts().unwrap(), []);
}

#[tokio::test]
async fn a_loser_that_shares_the_entity_of_the_winner_leaves_the_route_alone() {
    let routes = SessionRoutes::default();
    let (low, high) = (host(1, &routes), host(2, &routes));
    let (shared, endpoint) = (entity(7), tcp("127.0.0.1", 8080));
    listen(&low, 1, shared, &endpoint).await.unwrap();
    listen(&high, 1, shared, &endpoint).await.unwrap();

    let (_, found) = exchange(&low, &high).await;
    assert_eq!(found.len(), 1);
    assert!(is_routed(&routes, shared, &endpoint).await);
    high.release_socket(1).await.unwrap();
    assert!(is_routed(&routes, shared, &endpoint).await);
    exchange(&low, &high).await;
    low.release_socket(1).await.unwrap();
    assert!(!is_routed(&routes, shared, &endpoint).await);
}

#[tokio::test]
async fn a_replicated_listener_refuses_a_later_bind() {
    let routes = SessionRoutes::default();
    let (low, high) = (host(1, &routes), host(2, &routes));
    let endpoint = tcp("127.0.0.1", 8080);
    listen(&high, 1, entity(2), &endpoint).await.unwrap();
    exchange(&low, &high).await;

    // Having the lower identity gives no right to an address that is known to be taken.
    assert!(matches!(
        listen(&low, 1, entity(1), &tcp("0.0.0.0", 8080)).await,
        Err(FabricError::AddrInUse(_))
    ));
    listen(&low, 2, entity(1), &tcp("127.0.0.2", 8080))
        .await
        .unwrap();
    low.bind_and_listen_tcp(3, entity(1), endpoint, false, LoopbackScope::Isolated)
        .await
        .unwrap();
    assert_eq!(exchange(&low, &high).await, (vec![], vec![]));

    high.release_socket(1).await.unwrap();
    exchange(&low, &high).await;
    listen(&low, 4, entity(3), &tcp("127.0.0.3", 8080))
        .await
        .unwrap();
}

fn record(id: u8, endpoint: EndpointTuple, so_reuseport: bool) -> CrdtListenerRecord {
    CrdtListenerRecord {
        clock: CrdtClock {
            seq: 1,
            host_id: host_id(id),
        },
        member_id: MemberId([id; 32]),
        so_reuseport,
        state: ListenerState {
            entity_id: entity(id),
            endpoint,
            listen_refcount: 1,
            is_registered_listener: true,
            loopback_scope: LoopbackScope::MeshShared,
        },
        tombstone: false,
    }
}

fn members(listeners: &[BoundListener]) -> Vec<u8> {
    listeners
        .iter()
        .map(|listener| listener.member_id.0[0])
        .collect()
}

#[test]
fn every_merge_order_gives_the_same_winners() {
    let records = [
        record(1, tcp("127.0.0.1", 80), false),
        record(2, tcp("::", 80), false),
        record(3, tcp("127.0.0.2", 80), false),
        record(4, tcp("127.0.0.1", 80), false),
    ];
    let orders = [[0, 1, 2, 3], [3, 2, 1, 0], [1, 3, 0, 2], [2, 0, 3, 1]];
    let replicas = orders.map(|order| {
        let mut replica = EndpointCrdt::default();
        for index in order {
            let mut other = EndpointCrdt::default();
            other.apply(records[index].clone());
            replica.merge(&other);
        }
        replica
    });
    for replica in &replicas {
        // `::` loses to 127.0.0.1, so it does not keep 127.0.0.2 from its route.
        assert_eq!(members(&replica.routed_listeners()), [1, 3]);
        let conflicts = replica.bind_conflicts();
        assert_eq!(conflicts, replicas[0].bind_conflicts());
        let losers: Vec<_> = conflicts.iter().map(|c| c.loser.clone()).collect();
        assert_eq!(members(&losers), [2, 4]);
        assert!(conflicts.iter().all(|c| c.winner.member_id.0[0] == 1));
        assert_eq!(
            replica.convergence_digest(),
            replicas[0].convergence_digest()
        );
    }
}

#[test]
fn listeners_that_all_set_so_reuseport_share_the_address() {
    let mut replica = EndpointCrdt::default();
    for id in [1, 2] {
        replica.apply(record(id, tcp("127.0.0.1", 80), true));
    }
    assert_eq!(members(&replica.routed_listeners()), [1, 2]);
    replica.apply(record(3, tcp("127.0.0.1", 80), false));
    assert_eq!(members(&replica.routed_listeners()), [1, 2]);
    assert_eq!(replica.bind_conflicts().len(), 1);
}
