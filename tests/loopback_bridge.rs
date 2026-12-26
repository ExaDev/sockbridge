//! The guest loopback bridge over real sockets.

use std::collections::BTreeMap;
use std::io::{self, Read as _, Write as _};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU16, Ordering};
use std::thread;

use sockbridge::guest::{LoopbackBridge, PeerDialer, RouteError, RouteErrorCause};

/// Reaches a peer at the address that names it.
struct Direct;

impl PeerDialer for Direct {
    type Peer = SocketAddr;
    type Stream = TcpStream;

    fn dial(&self, peer: &SocketAddr, _: SocketAddr) -> io::Result<TcpStream> {
        TcpStream::connect(peer)
    }
}

/// Binds a socket that shares its address with nothing, not even with the connections in `TIME_WAIT` that `SO_REUSEADDR` would allow.
fn bind_exclusively(addr: SocketAddr) -> io::Result<()> {
    let domain = socket2::Domain::for_address(addr);
    socket2::Socket::new(domain, socket2::Type::STREAM, None)?.bind(&addr.into())
}

/// A loopback address that nothing uses. No other call returns its port, and it lies below the ports that the system chooses from, so no socket bound to port 0 takes it either.
fn free_addr(ip: &str) -> SocketAddr {
    static NEXT: AtomicU16 = AtomicU16::new(20_000);
    loop {
        let addr = SocketAddr::new(ip.parse().unwrap(), NEXT.fetch_add(1, Ordering::Relaxed));
        if bind_exclusively(addr).is_ok() {
            return addr;
        }
    }
}

/// Starts a peer that reads a request to its end and only then answers with its name and the request.
fn peer(name: &'static str) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            thread::spawn(move || {
                let mut request = String::new();
                stream.read_to_string(&mut request).unwrap();
                write!(stream, "{name}: {request}").unwrap();
            });
        }
    });
    addr
}

fn ask(addr: SocketAddr, request: &str) -> io::Result<String> {
    let mut stream = TcpStream::connect(addr)?;
    stream.write_all(request.as_bytes())?;
    stream.shutdown(Shutdown::Write)?;
    let mut answer = String::new();
    stream.read_to_string(&mut answer)?;
    Ok(answer)
}

fn routes(routes: &[(SocketAddr, SocketAddr)]) -> BTreeMap<SocketAddr, SocketAddr> {
    routes.iter().copied().collect()
}

fn assert_all_set(errors: Vec<RouteError>) {
    assert!(errors.is_empty(), "{errors:?}");
}

#[test]
fn a_connection_reaches_the_peer_of_its_address_and_ends_one_direction_at_a_time() {
    let mut bridge = LoopbackBridge::new(Direct);
    let (one, two) = (free_addr("127.0.0.1"), free_addr("::1"));
    assert_all_set(bridge.set_routes(routes(&[(one, peer("one")), (two, peer("two"))])));
    // The peer answers after the end of the request, so the end must arrive while the connection stays open for the answer.
    let long = "x".repeat(1 << 20);
    assert_eq!(ask(one, &long).unwrap(), format!("one: {long}"));
    assert_eq!(ask(two, "hello").unwrap(), "two: hello");
    let mut addrs = vec![one, two];
    addrs.sort();
    assert_eq!(bridge.status().routes, addrs);
}

#[test]
fn a_changed_peer_takes_over_without_the_address_being_given_up() {
    let mut bridge = LoopbackBridge::new(Direct);
    let addr = free_addr("127.0.0.1");
    assert_all_set(bridge.set_routes(routes(&[(addr, peer("old"))])));
    let mut open = TcpStream::connect(addr).unwrap();
    open.write_all(b"started").unwrap();
    // Connections are accepted in the order they came, so an answer on a second one shows that the first has its peer.
    assert_eq!(ask(addr, "hello").unwrap(), "old: hello");

    assert_all_set(bridge.set_routes(routes(&[(addr, peer("new"))])));
    assert_eq!(ask(addr, "hello").unwrap(), "new: hello");
    open.shutdown(Shutdown::Write).unwrap();
    let mut answer = String::new();
    open.read_to_string(&mut answer).unwrap();
    assert_eq!(answer, "old: started", "an open connection keeps its peer");
}

#[test]
fn a_routed_address_is_taken_and_a_dropped_one_is_free_at_once() {
    let mut bridge = LoopbackBridge::new(Direct);
    let (kept, dropped) = (free_addr("127.0.0.1"), free_addr("127.0.0.1"));
    let peer = peer("peer");
    assert_all_set(bridge.set_routes(routes(&[(kept, peer), (dropped, peer)])));
    let taken = TcpListener::bind(dropped).unwrap_err();
    assert_eq!(taken.kind(), io::ErrorKind::AddrInUse);

    assert_all_set(bridge.set_routes(routes(&[(kept, peer)])));
    bind_exclusively(dropped).unwrap();
    drop(bridge);
    bind_exclusively(kept).unwrap();
}

/// Elsewhere the connections of a socket keep its address in use, whatever its options.
#[cfg(target_os = "linux")]
#[test]
fn an_address_that_has_carried_connections_can_be_taken_over() {
    let mut bridge = LoopbackBridge::new(Direct);
    let (addr, unreachable) = (free_addr("127.0.0.1"), free_addr("127.0.0.1"));
    let peer = peer("peer");
    // The bridge closes this connection first, so the entry in `TIME_WAIT` is at its address.
    assert_all_set(bridge.set_routes(routes(&[(addr, unreachable)])));
    let mut refused = TcpStream::connect(addr).unwrap();
    assert_eq!(refused.read(&mut [0; 1]).unwrap(), 0);
    drop(refused);
    assert_all_set(bridge.set_routes(routes(&[(addr, peer)])));
    let mut open = TcpStream::connect(addr).unwrap();
    open.write_all(b"started").unwrap();
    assert_eq!(ask(addr, "hello").unwrap(), "peer: hello");

    // `std` sets `SO_REUSEADDR`, as servers do.
    assert_all_set(bridge.set_routes(BTreeMap::new()));
    drop(TcpListener::bind(addr).unwrap());
    assert_all_set(bridge.set_routes(routes(&[(addr, peer)])));
    assert_eq!(ask(addr, "hello").unwrap(), "peer: hello");
    let taken = TcpListener::bind(addr).unwrap_err();
    assert_eq!(taken.kind(), io::ErrorKind::AddrInUse);
    open.shutdown(Shutdown::Write).unwrap();
    let mut answer = String::new();
    open.read_to_string(&mut answer).unwrap();
    assert_eq!(answer, "peer: started");
}

#[test]
fn an_address_held_by_a_local_process_is_routed_once_it_is_released() {
    let mut bridge = LoopbackBridge::new(Direct);
    let local = TcpListener::bind("127.0.0.1:0").unwrap();
    let (held, other) = (local.local_addr().unwrap(), free_addr("127.0.0.1"));
    let peer = peer("peer");
    let wanted = routes(&[(held, peer), (other, peer)]);

    let errors = bridge.set_routes(wanted.clone());
    let [RouteError { addr, cause }] = &errors[..] else {
        panic!("expected one failed route, got {errors:?}");
    };
    assert_eq!(*addr, held);
    assert!(
        matches!(cause, RouteErrorCause::Bind(error) if error.kind() == io::ErrorKind::AddrInUse)
    );
    assert_eq!(ask(other, "hello").unwrap(), "peer: hello");

    drop(local);
    assert_all_set(bridge.set_routes(wanted));
    assert_eq!(ask(held, "hello").unwrap(), "peer: hello");
}

#[test]
fn only_loopback_addresses_are_bridged() {
    let mut bridge = LoopbackBridge::new(Direct);
    let peer = peer("peer");
    for addr in ["0.0.0.0:8080", "192.0.2.1:8080", "[::]:8080", "127.0.0.1:0"] {
        let errors = bridge.set_routes(routes(&[(addr.parse().unwrap(), peer)]));
        assert!(
            matches!(
                errors[..],
                [RouteError {
                    cause: RouteErrorCause::NotLoopback,
                    ..
                }]
            ),
            "{addr}: {errors:?}"
        );
    }
    assert!(bridge.status().routes.is_empty());
}

#[test]
fn a_client_of_an_unreachable_peer_is_disconnected() {
    let mut bridge = LoopbackBridge::new(Direct);
    let addr = free_addr("127.0.0.1");
    assert_all_set(bridge.set_routes(routes(&[(addr, free_addr("127.0.0.1"))])));
    let mut client = TcpStream::connect(addr).unwrap();
    // The end of the stream or a reset, depending on the system.
    assert!(matches!(client.read(&mut [0; 1]), Ok(0) | Err(_)));
    assert_eq!(bridge.status().failed_dials, 1);
}
