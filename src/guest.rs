//! Loopback bridge for the init process of a guest: local TCP listeners that stand in for listeners on other hosts and relay each connection to them.
//!
//! It uses threads and blocking sockets, so an init process needs no async runtime. How a peer is reached is left to a [`PeerDialer`], for example over vsock to the host or over the mesh to [`crate::RemoteListener::wg_vip`].

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
#[cfg(all(feature = "loader", target_os = "linux"))]
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use socket2::{Domain, SockRef, Socket, Type};
use thiserror::Error;

#[cfg(all(feature = "loader", target_os = "linux"))]
use crate::bpf_loader::{BindOwner, BpfLoaderError, SockbridgeBpf};
use crate::conflict::BindEnforcementMode;

/// Connections the kernel queues for a listener between two calls of `accept(2)`.
const BACKLOG: i32 = 128;
/// Pause after a failed `accept(2)`. The usual cause is a lack of file descriptors, which lasts, so an immediate retry would spin.
const ACCEPT_RETRY: Duration = Duration::from_millis(50);
/// How long one attempt to wake an acceptor may take before the next.
const WAKE_RETRY: Duration = Duration::from_millis(50);

/// Two-way byte stream to a peer.
pub trait PeerStream: Read + Write + Send + Sized + 'static {
    /// A second handle to the same stream, so that both directions can be copied at once.
    fn try_clone(&self) -> io::Result<Self>;

    /// Tells the peer that nothing more will be written, while its own data still arrives.
    fn shutdown_write(&self) -> io::Result<()>;
}

impl PeerStream for TcpStream {
    fn try_clone(&self) -> io::Result<Self> {
        TcpStream::try_clone(self)
    }

    fn shutdown_write(&self) -> io::Result<()> {
        self.shutdown(Shutdown::Write)
    }
}

#[cfg(unix)]
impl PeerStream for std::os::unix::net::UnixStream {
    fn try_clone(&self) -> io::Result<Self> {
        std::os::unix::net::UnixStream::try_clone(self)
    }

    fn shutdown_write(&self) -> io::Result<()> {
        self.shutdown(Shutdown::Write)
    }
}

/// Opens the connections that a [`LoopbackBridge`] relays to.
pub trait PeerDialer: Send + Sync + 'static {
    /// Names the listener behind a route.
    type Peer: Clone + Send + 'static;
    type Stream: PeerStream;

    /// Connects to `peer`, for a client that connected to the local address `addr`. Runs on a thread of its own, so it may block.
    fn dial(&self, peer: &Self::Peer, addr: SocketAddr) -> io::Result<Self::Stream>;
}

/// A route that [`LoopbackBridge::set_routes`] could not set up.
#[derive(Debug, Error)]
#[error("route for {addr}: {cause}")]
pub struct RouteError {
    pub addr: SocketAddr,
    #[source]
    pub cause: RouteErrorCause,
}

#[derive(Debug, Error)]
pub enum RouteErrorCause {
    #[error("not a loopback address with a port")]
    NotLoopback,
    /// With [`io::ErrorKind::AddrInUse`], a local process holds the address.
    #[error("binding: {0}")]
    Bind(io::Error),
    #[error("starting a thread: {0}")]
    Thread(io::Error),
    #[cfg(all(feature = "loader", target_os = "linux"))]
    #[error(transparent)]
    Reserve(#[from] BpfLoaderError),
}

/// What a [`LoopbackBridge`] is doing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeStatus {
    /// Addresses at which it accepts connections.
    pub routes: Vec<SocketAddr>,
    /// Connections it closed because the peer could not be reached.
    pub failed_dials: u64,
    /// How conflicting binds by other processes are refused beyond what the listeners themselves do. `None` without BPF programs.
    pub enforcement: Option<BindEnforcementMode>,
}

/// Accepts connections at loopback addresses and relays each to the peer that its address is routed to.
///
/// A local process that binds the address of a route gets `EADDRINUSE`. Dropping the bridge closes them; connections in progress run on.
pub struct LoopbackBridge<D: PeerDialer> {
    dialer: Arc<D>,
    failed_dials: Arc<AtomicU64>,
    routes: BTreeMap<SocketAddr, Route<D::Peer>>,
    #[cfg(all(feature = "loader", target_os = "linux"))]
    dataplane: Option<Dataplane>,
}

/// Attached programs, and the cgroup of this process, which their reservations exempt.
#[cfg(all(feature = "loader", target_os = "linux"))]
struct Dataplane {
    bpf: SockbridgeBpf,
    owner: PathBuf,
}

impl<D: PeerDialer> LoopbackBridge<D> {
    pub fn new(dialer: D) -> Self {
        Self {
            dialer: Arc::new(dialer),
            failed_dials: Arc::default(),
            routes: BTreeMap::new(),
            #[cfg(all(feature = "loader", target_os = "linux"))]
            dataplane: None,
        }
    }

    /// A bridge that also reserves its addresses in `bpf`, which refuses them to processes in network namespaces of their own as well. `owner` is the cgroup directory this process sits in.
    #[cfg(all(feature = "loader", target_os = "linux"))]
    pub fn with_dataplane(dialer: D, bpf: SockbridgeBpf, owner: PathBuf) -> Self {
        Self {
            dataplane: Some(Dataplane { bpf, owner }),
            ..Self::new(dialer)
        }
    }

    /// The attached programs, to redirect `AF_UNIX` connections and to read events and counters.
    #[cfg(all(feature = "loader", target_os = "linux"))]
    pub fn dataplane(&mut self) -> Option<&mut SockbridgeBpf> {
        self.dataplane.as_mut().map(|dataplane| &mut dataplane.bpf)
    }

    pub fn status(&self) -> BridgeStatus {
        #[cfg(all(feature = "loader", target_os = "linux"))]
        let enforcement = self
            .dataplane
            .as_ref()
            .map(|dataplane| dataplane.bpf.enforcement_mode());
        #[cfg(not(all(feature = "loader", target_os = "linux")))]
        let enforcement = None;
        BridgeStatus {
            routes: self.routes.keys().copied().collect(),
            failed_dials: self.failed_dials.load(Ordering::Relaxed),
            enforcement,
        }
    }

    /// Makes `wanted` the routes of the bridge. The listener of an address that is not in it is closed when this returns, and one whose peer changed stays open throughout. Connections in progress are left alone.
    ///
    /// They remain at an address that is given up. On Linux it can be bound at once all the same by a process that sets `SO_REUSEADDR`, as servers do.
    ///
    /// Returns the addresses for which this failed, and leaves each as it was, so that the next call tries it again.
    pub fn set_routes(&mut self, wanted: BTreeMap<SocketAddr, D::Peer>) -> Vec<RouteError> {
        let mut errors = Vec::new();
        let unwanted: Vec<_> = self
            .routes
            .keys()
            .filter(|addr| !wanted.contains_key(addr))
            .copied()
            .collect();
        for addr in unwanted {
            match self.release(addr) {
                Ok(()) => drop(self.routes.remove(&addr)),
                Err(cause) => errors.push(RouteError { addr, cause }),
            }
        }
        for (addr, peer) in wanted {
            if let Some(route) = self.routes.get(&addr) {
                *lock(&route.peer) = peer;
                continue;
            }
            if let Err(cause) = self.add_route(addr, peer) {
                errors.push(RouteError { addr, cause });
            }
        }
        errors
    }

    fn add_route(&mut self, addr: SocketAddr, peer: D::Peer) -> Result<(), RouteErrorCause> {
        if !addr.ip().is_loopback() || addr.port() == 0 {
            return Err(RouteErrorCause::NotLoopback);
        }
        let listener = bind_exclusively(addr).map_err(RouteErrorCause::Bind)?;
        let peer = Arc::new(Mutex::new(peer));
        let stopping = Arc::new(AtomicBool::new(false));
        let acceptor = thread::Builder::new().spawn({
            let (peer, stopping) = (Arc::clone(&peer), Arc::clone(&stopping));
            let (dialer, failed_dials) = (Arc::clone(&self.dialer), Arc::clone(&self.failed_dials));
            move || {
                accept_until_stopped(&listener, &stopping, |client| {
                    let peer = lock(&peer).clone();
                    let (dialer, failed_dials) = (Arc::clone(&dialer), Arc::clone(&failed_dials));
                    // Without a thread to serve it the client is disconnected, and the route goes on.
                    let _ = thread::Builder::new().spawn(move || match dialer.dial(&peer, addr) {
                        Ok(stream) => relay(client, stream),
                        Err(_) => {
                            failed_dials.fetch_add(1, Ordering::Relaxed);
                        }
                    });
                });
            }
        });
        let route = Route {
            addr,
            peer,
            stopping,
            acceptor: Some(acceptor.map_err(RouteErrorCause::Thread)?),
        };
        self.reserve(addr)?;
        self.routes.insert(addr, route);
        Ok(())
    }

    #[cfg(all(feature = "loader", target_os = "linux"))]
    fn reserve(&mut self, addr: SocketAddr) -> Result<(), RouteErrorCause> {
        if let Some(Dataplane { bpf, owner }) = &mut self.dataplane {
            bpf.reserve_bind(BindOwner::Cgroup(owner), &endpoint(addr), false)?;
        }
        Ok(())
    }

    #[cfg(all(feature = "loader", target_os = "linux"))]
    fn release(&mut self, addr: SocketAddr) -> Result<(), RouteErrorCause> {
        if let Some(Dataplane { bpf, owner }) = &mut self.dataplane {
            bpf.release_bind(BindOwner::Cgroup(owner), &endpoint(addr), false)?;
        }
        Ok(())
    }

    #[cfg(not(all(feature = "loader", target_os = "linux")))]
    fn reserve(&mut self, _: SocketAddr) -> Result<(), RouteErrorCause> {
        Ok(())
    }

    #[cfg(not(all(feature = "loader", target_os = "linux")))]
    fn release(&mut self, _: SocketAddr) -> Result<(), RouteErrorCause> {
        Ok(())
    }
}

#[cfg(all(feature = "loader", target_os = "linux"))]
fn endpoint(addr: SocketAddr) -> fabric_traits::EndpointTuple {
    fabric_traits::EndpointTuple::Ip {
        ip: addr.ip(),
        port: addr.port(),
        protocol: "tcp".into(),
        v6only: false,
    }
}

struct Route<P> {
    addr: SocketAddr,
    peer: Arc<Mutex<P>>,
    stopping: Arc<AtomicBool>,
    /// Present until the route is dropped.
    acceptor: Option<JoinHandle<()>>,
}

impl<P> Drop for Route<P> {
    /// Returns once the listener is closed. Its thread blocks in `accept(2)`, so it is woken with a connection, tried again for as long as none can be made.
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::Release);
        let Some(acceptor) = self.acceptor.take() else {
            return;
        };
        while !acceptor.is_finished() && TcpStream::connect_timeout(&self.addr, WAKE_RETRY).is_err()
        {
            thread::sleep(WAKE_RETRY);
        }
        // An acceptor that panicked has closed the listener as well.
        let _ = acceptor.join();
    }
}

/// A peer is replaced whole, so a panic elsewhere cannot have left it half written.
fn lock<P>(peer: &Mutex<P>) -> MutexGuard<'_, P> {
    peer.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Binds `addr` so that nobody else can while the listener is open.
fn bind_exclusively(addr: SocketAddr) -> io::Result<TcpListener> {
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, None)?;
    // Accepted connections inherit `SO_REUSEADDR`, and on Linux both they and a later socket need it for that socket to bind their address. There it never lets anyone bind the address of a listener, as it does on other systems for one that overlaps.
    #[cfg(target_os = "linux")]
    socket.set_reuse_address(true)?;
    socket.bind(&addr.into())?;
    socket.listen(BACKLOG)?;
    Ok(socket.into())
}

fn accept_until_stopped(
    listener: &TcpListener,
    stopping: &AtomicBool,
    mut serve: impl FnMut(TcpStream),
) {
    loop {
        let accepted = listener.accept();
        if stopping.load(Ordering::Acquire) {
            if let Ok((client, _)) = accepted {
                // Closing with a reset leaves no `TIME_WAIT` entry, so on an address that carried no other connection even a socket without `SO_REUSEADDR` can be bound at once. Should this fail, it can be later.
                let _ = SockRef::from(&client).set_linger(Some(Duration::ZERO));
            }
            return;
        }
        match accepted {
            Ok((client, _)) => serve(client),
            Err(_) => thread::sleep(ACCEPT_RETRY),
        }
    }
}

/// Copies both directions until each has ended, passing the end of one on without cutting the other short. A stream that breaks ends both.
fn relay<S: PeerStream>(client: TcpStream, mut peer: S) {
    let (Ok(mut from_client), Ok(mut to_peer)) = (client.try_clone(), peer.try_clone()) else {
        return;
    };
    let Ok(upstream) = thread::Builder::new().spawn(move || {
        // The peer learns of a broken client in the same way as of one that has finished.
        let _ = io::copy(&mut from_client, &mut to_peer);
        let _ = to_peer.shutdown_write();
    }) else {
        return;
    };
    let ended = match io::copy(&mut peer, &mut &client) {
        Ok(_) => Shutdown::Write,
        Err(_) => Shutdown::Both,
    };
    // It fails only for a client that is gone already.
    let _ = client.shutdown(ended);
    let _ = upstream.join();
}
