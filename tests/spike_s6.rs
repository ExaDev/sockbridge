//! Spike S6 & Seam 9 verification suite for `sockbridge`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use fabric_schema::identity::{EntityId, HostId, MemberId};
use fabric_traits::{EndpointTuple, FabricError, ListenerState, LoopbackScope, RouteTableSync};
use sockbridge::{
    BindEnforcementMode, CrdtClock, CrdtListenerRecord, EndpointCrdt, LocalRouteTableSync,
    SockDiagRecord, SockbridgeController, UnixBind, UnixSocketKind,
};

fn entity(b: u8) -> EntityId {
    EntityId([b; 32])
}

/// Host ids are in the reverse order of the member ids, so that a mix-up of the two shows.
fn host(b: u8) -> HostId {
    HostId([!b; 32])
}

#[tokio::test]
async fn spike_s6_sk_storage_refcount_dual_stack_v6only_port0_and_eaddrinuse() {
    let sync = LocalRouteTableSync::default();
    let ctrl = SockbridgeController::new(
        host(1),
        MemberId([1; 32]),
        sync,
        BindEnforcementMode::BpfLsmSocketBind,
    );
    let e1 = entity(0x11);
    let e2 = entity(0x22);

    // 1. Ephemeral port=0 binds & resolves automatically.
    let (ep_dyn, cnt) = ctrl
        .bind_and_listen_tcp(
            100,
            e1,
            EndpointTuple::Ip {
                ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                port: 0,
                protocol: "tcp".into(),
                v6only: false,
            },
            false,
            LoopbackScope::MeshShared,
        )
        .await
        .unwrap();
    assert_eq!(cnt, 1);
    let dyn_port = match &ep_dyn {
        EndpointTuple::Ip { port, .. } => {
            assert_ne!(*port, 0);
            *port
        }
        _ => panic!("expected Ip endpoint"),
    };

    // 2. Dual-stack :: with v6only=0 blocks 127.0.0.1 / 0.0.0.0 on the same port (-EADDRINUSE)!
    assert!(matches!(
        ctrl.bind_and_listen_tcp(
            101,
            e2,
            EndpointTuple::Ip {
                ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                port: dyn_port,
                protocol: "tcp".into(),
                v6only: false,
            },
            false,
            LoopbackScope::MeshShared,
        )
        .await,
        Err(FabricError::AddrInUse(_))
    ));

    // 3. Dual-stack :: with v6only=1 DOES allow separate IPv4 bind on same port by another entity!
    let v6_only_ep = EndpointTuple::Ip {
        ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        port: 8080,
        protocol: "tcp".into(),
        v6only: true,
    };
    let v4_ep = EndpointTuple::Ip {
        ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        port: 8080,
        protocol: "tcp".into(),
        v6only: false,
    };
    assert_eq!(
        ctrl.bind_and_listen_tcp(
            200,
            e1,
            v6_only_ep.clone(),
            false,
            LoopbackScope::MeshShared
        )
        .await
        .unwrap()
        .1,
        1
    );
    assert_eq!(
        ctrl.bind_and_listen_tcp(201, e2, v4_ep.clone(), false, LoopbackScope::MeshShared)
            .await
            .unwrap()
            .1,
        1
    );

    // 4. SO_REUSEPORT refcount 2 -> 1 -> 0 ignores accept(2) child sockets!
    let reuse_ep = EndpointTuple::Ip {
        ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        port: 9000,
        protocol: "tcp".into(),
        v6only: false,
    };
    assert_eq!(
        ctrl.bind_and_listen_tcp(300, e1, reuse_ep.clone(), true, LoopbackScope::MeshShared)
            .await
            .unwrap()
            .1,
        1
    );
    assert_eq!(
        ctrl.bind_and_listen_tcp(301, e1, reuse_ep.clone(), true, LoopbackScope::MeshShared)
            .await
            .unwrap()
            .1,
        2
    );

    // accept(2) increments established_sock_count WITHOUT altering listen_refcount!
    ctrl.accept_connection(302, e1).unwrap();
    ctrl.accept_connection(303, e1).unwrap();
    assert_eq!(ctrl.listen_count(e1, &reuse_ep), 2);
    assert_eq!(ctrl.established_count(), 2);

    // Closing accepted child returns None and keeps listen_refcount == 2!
    assert_eq!(ctrl.release_socket(302).await.unwrap(), None);
    assert_eq!(ctrl.listen_count(e1, &reuse_ep), 2);

    // Closing 1 of 2 listeners drops 2 -> 1; closing final listener drops 1 -> 0!
    assert_eq!(ctrl.release_socket(300).await.unwrap(), Some(1));
    assert_eq!(ctrl.listen_count(e1, &reuse_ep), 1);
    assert_eq!(ctrl.release_socket(301).await.unwrap(), Some(0));
    assert_eq!(ctrl.listen_count(e1, &reuse_ep), 0);
}

#[tokio::test]
async fn spike_s6_four_sentinel_unix_waypipe_diag_and_crdt_isolation() {
    let sync = LocalRouteTableSync::default();
    let ctrl = SockbridgeController::new(
        host(2),
        MemberId([2; 32]),
        sync,
        BindEnforcementMode::FourSocketSentinel,
    );
    let e1 = entity(0xAA);
    let e2 = entity(0xBB);

    // 1. Isolated LoopbackScope lets two different entities both bind 127.0.0.1:5000 independently!
    let iso_ep = EndpointTuple::Ip {
        ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        port: 5000,
        protocol: "tcp".into(),
        v6only: false,
    };
    ctrl.bind_and_listen_tcp(10, e1, iso_ep.clone(), false, LoopbackScope::Isolated)
        .await
        .unwrap();
    ctrl.bind_and_listen_tcp(11, e2, iso_ep.clone(), false, LoopbackScope::Isolated)
        .await
        .unwrap();

    // Verify 4-socket sentinel guarded all 4 required addresses (127.0.0.1, ::1, 0.0.0.0, ::).
    let addrs = ctrl.sentinel_addrs("tcp", 5000).unwrap();
    assert_eq!(addrs.len(), 4);

    // 2. fexit/unix_bind, not yet ready, + CGROUP_SOCK_ADDR bpf_sock_addr_set_sun_path for direct waypipe sockets!
    assert_eq!(
        ctrl.bind_unix_socket(
            UnixBind {
                sock_cookie: 20,
                entity_id: e1,
                sun_path: "/tmp/wayland-0",
                abstract_ns: false,
                kind: UnixSocketKind::Stream,
                scope: LoopbackScope::MeshShared,
            },
            Some("/run/fabric/waypipe-e1.sock"),
        )
        .await
        .unwrap(),
        0
    );
    assert_eq!(
        ctrl.rewrite_unix_connect_path("/tmp/wayland-0"),
        "/run/fabric/waypipe-e1.sock"
    );

    // 3. One-shot NETLINK_SOCK_DIAG restore populates SK_STORAGE & established count!
    ctrl.restore_from_sock_diag(&[
        SockDiagRecord {
            sock_cookie: 500,
            entity_id: e2,
            endpoint: EndpointTuple::Ip {
                ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                port: 7000,
                protocol: "tcp".into(),
                v6only: false,
            },
            is_listening: true,
            established: false,
            ipv6_v6only: false,
            so_reuseport: false,
            loopback_scope: LoopbackScope::MeshShared,
        },
        SockDiagRecord {
            sock_cookie: 501,
            entity_id: e2,
            endpoint: EndpointTuple::Unix {
                sun_path: "/run/app.sock".into(),
                abstract_ns: false,
            },
            is_listening: false,
            established: true,
            ipv6_v6only: false,
            so_reuseport: false,
            loopback_scope: LoopbackScope::MeshShared,
        },
    ])
    .await
    .unwrap();
    assert_eq!(
        ctrl.listen_count(
            e2,
            &EndpointTuple::Ip {
                ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                port: 7000,
                protocol: "tcp".into(),
                v6only: false,
            }
        ),
        1
    );
    assert_eq!(ctrl.established_count(), 1);

    // 4. Causal CRDT convergence across two partitioned replicas!
    let mut c_a = EndpointCrdt::default();
    let mut c_b = EndpointCrdt::default();
    let st1 = ListenerState {
        entity_id: e1,
        endpoint: iso_ep.clone(),
        listen_refcount: 1,
        is_registered_listener: true,
        loopback_scope: LoopbackScope::MeshShared,
    };
    let record = |seq, state: ListenerState| CrdtListenerRecord {
        clock: CrdtClock {
            seq,
            host_id: host(1),
        },
        member_id: MemberId([1; 32]),
        so_reuseport: false,
        tombstone: state.listen_refcount == 0,
        state,
    };
    c_a.apply(record(1, st1.clone()));
    c_b.apply(record(
        2,
        ListenerState {
            listen_refcount: 0,
            is_registered_listener: false,
            ..st1
        },
    ));
    let mut m1 = c_a.clone();
    m1.merge(&c_b);
    let mut m2 = c_b.clone();
    m2.merge(&c_a);
    assert_eq!(m1.convergence_digest(), m2.convergence_digest());
    assert!(m1.live_endpoints(e1).is_empty());

    // Verify RouteTableSync local adapter query & invalidation!
    let local = LocalRouteTableSync::default();
    local.publish_bind(e1, iso_ep.clone(), false).await.unwrap();
    assert_eq!(local.query_endpoint(e1).await.unwrap().len(), 1);
    local.invalidate_rejected(e1, iso_ep).await.unwrap();
    assert!(local.query_endpoint(e1).await.unwrap().is_empty());
}
