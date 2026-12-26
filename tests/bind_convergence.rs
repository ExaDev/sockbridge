//! Hosts that bind one address before their replicas converge: no bind waits for the route table, the listener with the lowest `member_id` keeps the route, and the others are reported.

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use fabric_schema::identity::{EntityId, HostId, MemberId};
use fabric_schema::route::{
    ListenerContractVersion, ListenerRecord, ListenerReplica, ListenerUpdate,
};
use fabric_traits::{
    EndpointTuple, FabricError, FabricResult, ListenerState, LoopbackScope, RouteTableSync,
};
use sockbridge::{
    BindConflict, BindEnforcementMode, BoundListener, LocalRouteTableSync, SockbridgeController,
};

const SESSION: [u8; 16] = [5; 16];

type Host = SockbridgeController<LocalRouteTableSync>;

/// Host ids are in the reverse order of the member ids, so that a mix-up of the two shows.
fn host_id(id: u8) -> HostId {
    HostId([!id; 32])
}

fn host_over<S: RouteTableSync>(id: u8, routes: S) -> SockbridgeController<S> {
    SockbridgeController::new(
        SESSION,
        host_id(id),
        MemberId([id; 32]),
        routes,
        BindEnforcementMode::BpfLsmSocketBind,
    )
}

fn host(id: u8, routes: &LocalRouteTableSync) -> Host {
    host_over(id, routes.clone())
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

fn listen<S: RouteTableSync>(
    on: &SockbridgeController<S>,
    cookie: u64,
    by: EntityId,
    at: &EndpointTuple,
) -> FabricResult<()> {
    on.bind_and_listen_tcp(cookie, by, at.clone(), false, LoopbackScope::MeshShared)
        .map(|_| ())
}

/// Has every host send its listeners and then learn those of the others, and returns what each found.
async fn exchange<const N: usize>(hosts: [&Host; N]) -> Vec<Vec<BindConflict>> {
    let mut found = vec![Vec::new(); N];
    for _ in 0..2 {
        for (host, found) in hosts.iter().zip(&mut found) {
            found.extend(host.replicate().await.unwrap());
        }
    }
    found
}

async fn is_routed(
    routes: &LocalRouteTableSync,
    entity: EntityId,
    endpoint: &EndpointTuple,
) -> bool {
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
    let routes = LocalRouteTableSync::default();
    let (low, high) = (host(1, &routes), host(2, &routes));
    let (low_entity, high_entity) = (entity(0xF0), entity(0x0F));
    let (specific, wildcard) = (tcp("127.0.0.1", 8080), tcp("0.0.0.0", 8080));

    // The host with the higher identity binds first and to the wider address: neither matters.
    listen(&high, 1, high_entity, &wildcard).unwrap();
    listen(&low, 1, low_entity, &specific).unwrap();
    assert_eq!(high.replicate().await.unwrap(), []);
    assert!(is_routed(&routes, high_entity, &wildcard).await);

    let conflicts = [BindConflict {
        winner: listener(1, low_entity, &specific),
        loser: listener(2, high_entity, &wildcard),
    }];
    let found = exchange([&low, &high]).await;
    assert_eq!(found, [&conflicts, &conflicts]);
    assert!(is_routed(&routes, low_entity, &specific).await);
    assert!(!is_routed(&routes, high_entity, &wildcard).await);
    assert_eq!(
        high.listen_count(high_entity, &wildcard),
        1,
        "the loser stays bound"
    );

    // A conflict is news once.
    assert_eq!(exchange([&low, &high]).await, [vec![], vec![]]);
    assert_eq!(low.bind_conflicts().unwrap(), conflicts);
    assert_eq!(high.bind_conflicts().unwrap(), conflicts);

    low.release_socket(1).unwrap();
    exchange([&low, &high]).await;
    assert!(!is_routed(&routes, low_entity, &specific).await);
    assert!(is_routed(&routes, high_entity, &wildcard).await);
    assert_eq!(high.bind_conflicts().unwrap(), []);
}

#[tokio::test]
async fn members_that_run_one_entity_leave_its_address_one_by_one() {
    let routes = LocalRouteTableSync::default();
    let (low, high) = (host(1, &routes), host(2, &routes));
    let (shared, endpoint) = (entity(7), tcp("127.0.0.1", 8080));
    listen(&low, 1, shared, &endpoint).unwrap();
    listen(&high, 1, shared, &endpoint).unwrap();

    let found = exchange([&low, &high]).await;
    assert_eq!(found[1].len(), 1);
    high.release_socket(1).unwrap();
    exchange([&low, &high]).await;
    assert!(is_routed(&routes, shared, &endpoint).await);
    low.release_socket(1).unwrap();
    exchange([&low, &high]).await;
    assert!(!is_routed(&routes, shared, &endpoint).await);
}

#[tokio::test]
async fn a_replicated_listener_refuses_a_later_bind() {
    let routes = LocalRouteTableSync::default();
    let (low, high) = (host(1, &routes), host(2, &routes));
    let endpoint = tcp("127.0.0.1", 8080);
    listen(&high, 1, entity(2), &endpoint).unwrap();
    exchange([&low, &high]).await;

    // Having the lower identity gives no right to an address that is known to be taken.
    assert!(matches!(
        listen(&low, 1, entity(1), &tcp("0.0.0.0", 8080)),
        Err(FabricError::AddrInUse(_))
    ));
    listen(&low, 2, entity(1), &tcp("127.0.0.2", 8080)).unwrap();
    low.bind_and_listen_tcp(3, entity(1), endpoint, false, LoopbackScope::Isolated)
        .unwrap();
    assert_eq!(exchange([&low, &high]).await, [vec![], vec![]]);

    high.release_socket(1).unwrap();
    exchange([&low, &high]).await;
    listen(&low, 4, entity(3), &tcp("127.0.0.1", 8080)).unwrap();
}

#[tokio::test]
async fn an_isolated_listener_leaves_its_address_to_the_other_hosts() {
    let routes = LocalRouteTableSync::default();
    let (low, high) = (host(1, &routes), host(2, &routes));
    let (endpoint, scope) = (tcp("127.0.0.1", 8080), LoopbackScope::Isolated);
    low.bind_and_listen_tcp(1, entity(1), endpoint.clone(), false, scope)
        .unwrap();
    exchange([&low, &high]).await;

    listen(&high, 1, entity(2), &endpoint).unwrap();
    assert_eq!(exchange([&low, &high]).await, [vec![], vec![]]);
    assert!(is_routed(&routes, entity(2), &endpoint).await);
}

#[tokio::test]
async fn a_host_shares_its_address_only_with_binds_that_set_so_reuseport_as_well() {
    let routes = LocalRouteTableSync::default();
    let (low, high) = (host(1, &routes), host(2, &routes));
    let (endpoint, scope) = (tcp("127.0.0.1", 8080), LoopbackScope::MeshShared);
    low.bind_and_listen_tcp(1, entity(1), endpoint.clone(), true, scope)
        .unwrap();
    exchange([&low, &high]).await;

    assert!(matches!(
        listen(&high, 1, entity(2), &endpoint),
        Err(FabricError::AddrInUse(_))
    ));
    high.bind_and_listen_tcp(2, entity(2), endpoint.clone(), true, scope)
        .unwrap();
    assert_eq!(exchange([&low, &high]).await, [vec![], vec![]]);
    for by in [entity(1), entity(2)] {
        assert!(is_routed(&routes, by, &endpoint).await);
    }
}

/// Route table that cannot be reached until `up`, and that nobody may ask for a reservation.
#[derive(Debug, Clone, Default)]
struct Unreachable {
    routes: LocalRouteTableSync,
    up: Arc<AtomicBool>,
}

#[async_trait]
impl RouteTableSync for Unreachable {
    async fn publish_bind(
        &self,
        _: EntityId,
        _: EndpointTuple,
        _: bool,
    ) -> FabricResult<EndpointTuple> {
        panic!("a bind asked for a reservation")
    }

    async fn set_listen_refcount(&self, _: ListenerState) -> FabricResult<()> {
        panic!("a listener was written as a reservation")
    }

    async fn query_endpoint(&self, _: EntityId) -> FabricResult<Vec<ListenerState>> {
        panic!("a bind asked for the routes")
    }

    async fn invalidate_rejected(&self, _: EntityId, _: EndpointTuple) -> FabricResult<()> {
        panic!("a listener was ended as a reservation")
    }

    async fn replicate_listeners(&self, update: ListenerUpdate) -> FabricResult<ListenerUpdate> {
        if !self.up.load(Ordering::SeqCst) {
            return Err(FabricError::Transport("no quorum".into()));
        }
        self.routes.replicate_listeners(update).await
    }
}

#[tokio::test]
async fn a_bind_needs_no_route_table_and_is_sent_once_there_is_one() {
    let table = Unreachable::default();
    let host = host_over(1, table.clone());
    let endpoint = tcp("127.0.0.1", 8080);
    assert!(!host.needs_replication().unwrap());
    let (assigned, count) = host
        .bind_and_listen_tcp(
            1,
            entity(1),
            tcp("127.0.0.1", 0),
            false,
            LoopbackScope::MeshShared,
        )
        .unwrap();
    assert_eq!(count, 1);
    assert!(matches!(assigned, EndpointTuple::Ip { port, .. } if port != 0));
    listen(&host, 2, entity(1), &endpoint).unwrap();

    assert!(matches!(
        host.replicate().await,
        Err(FabricError::Transport(_))
    ));
    assert_eq!(
        host.listen_count(entity(1), &endpoint),
        1,
        "the bind stands"
    );
    assert!(host.needs_replication().unwrap());

    table.up.store(true, Ordering::SeqCst);
    host.replicate().await.unwrap();
    assert!(!host.needs_replication().unwrap());
    for endpoint in [&assigned, &endpoint] {
        assert!(is_routed(&table.routes, entity(1), endpoint).await);
    }
}

/// Route table from before listeners were replicated.
#[derive(Debug)]
struct Older;

#[async_trait]
impl RouteTableSync for Older {
    async fn publish_bind(
        &self,
        _: EntityId,
        _: EndpointTuple,
        _: bool,
    ) -> FabricResult<EndpointTuple> {
        panic!("a listener was sent to an older table as a reservation")
    }

    async fn set_listen_refcount(&self, _: ListenerState) -> FabricResult<()> {
        panic!("a listener was sent to an older table as a reservation")
    }

    async fn query_endpoint(&self, _: EntityId) -> FabricResult<Vec<ListenerState>> {
        Ok(Vec::new())
    }

    async fn invalidate_rejected(&self, _: EntityId, _: EndpointTuple) -> FabricResult<()> {
        Ok(())
    }
}

#[tokio::test]
async fn an_older_route_table_is_reported_and_undoes_no_bind() {
    let host = host_over(1, Older);
    listen(&host, 1, entity(1), &tcp("127.0.0.1", 8080)).unwrap();
    assert!(matches!(
        host.replicate().await,
        Err(FabricError::Unsupported(_))
    ));
    assert_eq!(host.listen_count(entity(1), &tcp("127.0.0.1", 8080)), 1);
}

/// The listeners that a table holds as live, as entity and count.
async fn live(routes: &LocalRouteTableSync) -> Vec<(EntityId, u32)> {
    let read = ListenerUpdate {
        version: ListenerContractVersion::V1,
        session_id: SESSION,
        listeners: Vec::new(),
    };
    let held = routes.replicate_listeners(read).await.unwrap();
    held.listeners
        .iter()
        .filter(|record| record.is_live())
        .map(|record| (record.entity_id, record.listen_refcount))
        .collect()
}

#[tokio::test]
async fn a_host_that_starts_again_replaces_what_it_said_before() {
    let routes = LocalRouteTableSync::default();
    let (kept, gone) = (tcp("127.0.0.1", 8080), tcp("127.0.0.1", 9090));
    let before = host(1, &routes);
    for cookie in [1, 2, 3] {
        before
            .bind_and_listen_tcp(
                cookie,
                entity(1),
                kept.clone(),
                true,
                LoopbackScope::MeshShared,
            )
            .unwrap();
    }
    listen(&before, 4, entity(2), &gone).unwrap();
    before.replicate().await.unwrap();
    assert_eq!(live(&routes).await, [(entity(1), 3), (entity(2), 1)]);

    // It knows nothing of its earlier sequence numbers.
    let after = host(1, &routes);
    listen(&after, 1, entity(1), &kept).unwrap();
    after.replicate().await.unwrap();
    assert_eq!(live(&routes).await, [(entity(1), 1)]);
    assert!(!after.needs_replication().unwrap());
}

#[tokio::test]
async fn a_rejected_listener_loses_its_route_until_its_host_says_that_it_listens() {
    let routes = LocalRouteTableSync::default();
    let (here, there) = (host(1, &routes), host(2, &routes));
    let endpoint = tcp("127.0.0.1", 8080);
    listen(&there, 1, entity(2), &endpoint).unwrap();
    exchange([&here, &there]).await;

    here.withdraw_rejected(&listener(2, entity(2), &endpoint))
        .unwrap();
    here.replicate().await.unwrap();
    assert!(!is_routed(&routes, entity(2), &endpoint).await);
    listen(&here, 1, entity(1), &endpoint).expect("the address of a dead listener is free");
    here.release_socket(1).unwrap();
    here.replicate().await.unwrap();

    there.replicate().await.unwrap();
    assert!(is_routed(&routes, entity(2), &endpoint).await);
}

/// Route table that answers for a session that it was not asked about.
#[derive(Debug)]
struct Mixed;

#[async_trait]
impl RouteTableSync for Mixed {
    async fn publish_bind(
        &self,
        _: EntityId,
        tuple: EndpointTuple,
        _: bool,
    ) -> FabricResult<EndpointTuple> {
        Ok(tuple)
    }

    async fn set_listen_refcount(&self, _: ListenerState) -> FabricResult<()> {
        Ok(())
    }

    async fn query_endpoint(&self, _: EntityId) -> FabricResult<Vec<ListenerState>> {
        Ok(Vec::new())
    }

    async fn invalidate_rejected(&self, _: EntityId, _: EndpointTuple) -> FabricResult<()> {
        Ok(())
    }

    async fn replicate_listeners(&self, update: ListenerUpdate) -> FabricResult<ListenerUpdate> {
        Ok(ListenerUpdate {
            session_id: [6; 16],
            listeners: vec![record(2, tcp("127.0.0.1", 80), false)],
            ..update
        })
    }
}

#[tokio::test]
async fn listeners_of_another_session_are_not_taken() {
    let host = host_over(1, Mixed);
    assert!(matches!(
        host.replicate().await,
        Err(FabricError::InvalidState(_))
    ));
    assert_eq!(host.listeners().unwrap().records().count(), 0);
}

fn record(id: u8, endpoint: EndpointTuple, so_reuseport: bool) -> ListenerRecord {
    ListenerRecord {
        entity_id: entity(id),
        endpoint,
        member_id: MemberId([id; 32]),
        host_id: host_id(id),
        seq: 1,
        so_reuseport,
        loopback_scope: LoopbackScope::MeshShared,
        listen_refcount: 1,
    }
}

/// The members with a route and those without, in the replica that a host ends up with.
async fn settled(records: &[ListenerRecord]) -> (Vec<u8>, Vec<u8>) {
    let routes = LocalRouteTableSync::default();
    let observer = host(9, &routes);
    for record in records {
        routes
            .replicate_listeners(ListenerUpdate {
                version: ListenerContractVersion::V1,
                session_id: SESSION,
                listeners: vec![record.clone()],
            })
            .await
            .unwrap();
        observer.replicate().await.unwrap();
    }
    let replica: ListenerReplica = observer.listeners().unwrap();
    let routed = replica.routes().routed;
    let losers = observer.bind_conflicts().unwrap();
    (
        routed.iter().map(|record| record.member_id.0[0]).collect(),
        losers
            .iter()
            .map(|conflict| conflict.loser.member_id.0[0])
            .collect(),
    )
}

#[tokio::test]
async fn every_order_of_arrival_gives_the_same_winners() {
    let records = [
        record(1, tcp("127.0.0.1", 80), false),
        record(2, tcp("::", 80), false),
        record(3, tcp("127.0.0.2", 80), false),
        record(4, tcp("127.0.0.1", 80), false),
    ];
    for order in [[0, 1, 2, 3], [3, 2, 1, 0], [1, 3, 0, 2], [2, 0, 3, 1]] {
        let arriving = order.map(|index| records[index].clone());
        // `::` loses to 127.0.0.1, so it does not keep 127.0.0.2 from its route.
        assert_eq!(settled(&arriving).await, (vec![1, 3], vec![2, 4]));
    }
}

#[tokio::test]
async fn listeners_that_all_set_so_reuseport_share_the_address() {
    let shared = [1, 2].map(|id| record(id, tcp("127.0.0.1", 80), true));
    assert_eq!(settled(&shared).await, (vec![1, 2], vec![]));
    let [first, second] = shared;
    let alone = record(3, tcp("127.0.0.1", 80), false);
    assert_eq!(
        settled(&[first, second, alone]).await,
        (vec![1, 2], vec![3])
    );
}
