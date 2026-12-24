//! Linux loader for the `sockbridge-ebpf` programs: loads and attaches them, and reads the maps back as the numbers [`crate::SockStorageTracker`] models.

use std::fs::File;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use crate::conflict::BindEnforcementMode;
use crate::ebpf_model::UnixSocketKind;
use crate::unix_connect::{UnixConnect, UnixConnectError};
use crate::waypipe::{WaypipeError, WaypipePlan};
use aya::maps::{HashMap, MapData, MapError, PerCpuArray, RingBuf};
use aya::programs::{CgroupAttachMode, CgroupSock, CgroupSockopt, FEntry, FExit, Lsm, SockOps};
use aya::{Btf, Ebpf, EbpfError};
use fabric_traits::EndpointTuple;
use sockbridge_common::{
    BindKey, BoundAddr, ReservedBind, ReservedBinds, SockState, SunPathBuf, UnixEvent,
    UnixRewriteKey, COUNTER_ESTABLISHED, COUNTER_SLOTS, LISTEN_SLOTS, OWNER_ELSEWHERE, PROTO_TCP,
    PROTO_UDP, RESERVED_BINDS_PER_PORT, SOCK_DGRAM, SOCK_SEQPACKET, SOCK_STREAM, SUN_PATH_LEN,
    UNIX_EVENT_BOUND, UNIX_EVENT_LISTENING, UNIX_EVENT_RELEASED,
};
use thiserror::Error;

/// Compiled `sockbridge-ebpf` ELF object emitted from Rust via `aya-ebpf` by `build.rs`.
#[cfg(feature = "ebpf")]
pub static SOCKBRIDGE_EBPF_BYTES: &[u8] =
    aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/sockbridge-ebpf"));

/// Compiled `sockbridge-unix-connect` ELF object emitted from Rust via `aya-ebpf` by `build.rs`.
#[cfg(feature = "ebpf")]
pub static SOCKBRIDGE_UNIX_CONNECT_BYTES: &[u8] =
    aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/sockbridge-unix-connect"));

/// The two ELF objects that make up the dataplane, as built from the `sockbridge-ebpf` crate.
///
/// The bytes must be aligned to 8, which a `Vec` filled by [`std::fs::read`] is.
#[derive(Debug, Clone, Copy)]
pub struct BpfObjects<'a> {
    /// The `sockbridge-ebpf` binary: every program except the next one.
    pub programs: &'a [u8],
    /// The `sockbridge-unix-connect` binary.
    pub unix_connect: &'a [u8],
}

#[cfg(feature = "ebpf")]
impl BpfObjects<'static> {
    /// The objects built together with this crate.
    pub fn embedded() -> Self {
        Self {
            programs: SOCKBRIDGE_EBPF_BYTES,
            unix_connect: SOCKBRIDGE_UNIX_CONNECT_BYTES,
        }
    }
}

/// Failure loading, attaching or reading the programs.
#[derive(Debug, Error)]
pub enum BpfLoaderError {
    #[error("loading the BPF object: {0}")]
    Load(#[from] EbpfError),
    #[error("kernel BTF: {0}")]
    Btf(#[from] aya::BtfError),
    #[error("program {name}: {source}")]
    Program {
        name: &'static str,
        source: aya::programs::ProgramError,
    },
    #[error("map {name}: {source}")]
    Map {
        name: &'static str,
        source: aya::maps::MapError,
    },
    #[error("object has no {kind} named {name}")]
    Missing {
        kind: &'static str,
        name: &'static str,
    },
    #[error(transparent)]
    Waypipe(#[from] WaypipeError),
    #[error(transparent)]
    UnixConnect(#[from] UnixConnectError),
    #[error("the unix connect program is not attached, because the kernel predates Linux 6.7")]
    UnixConnectUnavailable,
    #[error("`bpf` is not in the active `lsm=` list, so bind reservations would not be enforced")]
    BpfLsmInactive,
    #[error("the EVENTS ring buffer holds an event this loader does not know: {0:?}")]
    UnknownEvent(Vec<u8>),
    #[error("only a TCP or UDP address with a port can be reserved, not {0:?}")]
    UnsupportedEndpoint(EndpointTuple),
    #[error("no room to reserve {0:?}: its port already holds {RESERVED_BINDS_PER_PORT} binds")]
    PortFull(EndpointTuple),
    #[error("{0:?} is not reserved by this owner with this SO_REUSEPORT")]
    NotReserved(EndpointTuple),
    #[error("cgroup {path}: {source}")]
    Cgroup {
        path: String,
        source: std::io::Error,
    },
}

/// An `AF_UNIX` event decoded from the ring buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnixBpfEvent {
    /// `fexit/unix_bind` succeeded for the `struct socket` at `sock`. `sun_path` starts with NUL for an abstract name and is empty when the kernel chose the name.
    Bound {
        sock: u64,
        kind: UnixSocketKind,
        sun_path: Vec<u8>,
    },
    /// `fexit/unix_listen` succeeded for the `struct socket` at `sock`, which accepts connections from now on.
    Listening { sock: u64 },
    /// `fentry/unix_release` for the `struct socket` at `sock`.
    Released { sock: u64 },
}

/// A loaded and attached `sockbridge` dataplane.
pub struct SockbridgeBpf {
    ebpf: Ebpf,
    enforcement_mode: BindEnforcementMode,
    unix_connect: Option<UnixConnect>,
}

/// Returns `true` when `bpf` is listed in `/sys/kernel/security/lsm` on the running kernel.
pub fn bpf_lsm_active() -> bool {
    std::fs::read_to_string("/sys/kernel/security/lsm")
        .map(|s| s.split(',').any(|lsm| lsm.trim() == "bpf"))
        .unwrap_or(false)
}

/// Reads the bytes of a [`UnixEvent`]. `None` when they are not one the programs emit.
fn decode_unix_event(raw: &[u8]) -> Option<UnixBpfEvent> {
    const _: () = assert!(size_of::<UnixEvent>() == 16 + size_of::<SunPathBuf>());
    let (kind, rest) = raw.split_first_chunk::<4>()?;
    let (sock_type, rest) = rest.split_first_chunk::<4>()?;
    let (sock, sun_path) = rest.split_first_chunk::<8>()?;
    let (path, len) = sun_path.split_first_chunk::<SUN_PATH_LEN>()?;
    let sock = u64::from_ne_bytes(*sock);
    match u32::from_ne_bytes(*kind) {
        UNIX_EVENT_BOUND => {
            let kind = match i16::try_from(u32::from_ne_bytes(*sock_type)).ok()? {
                SOCK_STREAM => UnixSocketKind::Stream,
                SOCK_SEQPACKET => UnixSocketKind::SeqPacket,
                SOCK_DGRAM => UnixSocketKind::Datagram,
                _ => return None,
            };
            let len = u32::from_ne_bytes(*len.first_chunk()?) as usize;
            Some(UnixBpfEvent::Bound {
                sock,
                kind,
                sun_path: path.get(..len)?.to_vec(),
            })
        }
        UNIX_EVENT_LISTENING => Some(UnixBpfEvent::Listening { sock }),
        UNIX_EVENT_RELEASED => Some(UnixBpfEvent::Released { sock }),
        _ => None,
    }
}

/// Who may bind a reserved address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindOwner<'a> {
    /// Processes that sit directly in this cgroup directory.
    Cgroup(&'a Path),
    /// A listener on another host, so nobody here.
    Elsewhere,
}

const RESERVED_BINDS: &str = "RESERVED_BINDS";

fn held(
    map: &HashMap<&mut MapData, BindKey, ReservedBinds>,
    key: &BindKey,
) -> Result<ReservedBinds, BpfLoaderError> {
    match map.get(key, 0) {
        Ok(reserved) => Ok(reserved),
        Err(MapError::KeyNotFound) => Ok(ReservedBinds::default()),
        Err(source) => Err(map_err(RESERVED_BINDS)(source)),
    }
}

fn reservation(
    owner: BindOwner<'_>,
    endpoint: &EndpointTuple,
    so_reuseport: bool,
) -> Result<(BindKey, ReservedBind), BpfLoaderError> {
    let unsupported = || BpfLoaderError::UnsupportedEndpoint(endpoint.clone());
    let EndpointTuple::Ip {
        ip,
        port,
        protocol,
        v6only,
    } = endpoint
    else {
        return Err(unsupported());
    };
    let proto = match protocol.as_str() {
        "tcp" => PROTO_TCP,
        "udp" => PROTO_UDP,
        _ => return Err(unsupported()),
    };
    if *port == 0 {
        return Err(unsupported());
    }
    let owner = match owner {
        BindOwner::Cgroup(path) => cgroup_id(path)?,
        BindOwner::Elsewhere => OWNER_ELSEWHERE,
    };
    Ok((
        BindKey::new(proto, *port),
        ReservedBind {
            owner,
            bound: BoundAddr::new(*ip, *v6only, so_reuseport),
        },
    ))
}

/// The id `bpf_get_current_cgroup_id` reports for a process in the cgroup directory `path`, which is its inode number.
fn cgroup_id(path: &Path) -> Result<u64, BpfLoaderError> {
    Ok(std::fs::metadata(path)
        .map_err(|source| BpfLoaderError::Cgroup {
            path: path.display().to_string(),
            source,
        })?
        .ino())
}

fn program_err(name: &'static str) -> impl FnOnce(aya::programs::ProgramError) -> BpfLoaderError {
    move |source| BpfLoaderError::Program { name, source }
}

fn map_err(name: &'static str) -> impl FnOnce(aya::maps::MapError) -> BpfLoaderError {
    move |source| BpfLoaderError::Map { name, source }
}

impl SockbridgeBpf {
    /// Loads `objects` and attaches every program: the cgroup programs to `cgroup`, the LSM and tracing programs system-wide.
    ///
    /// Requires `CAP_BPF` and `CAP_NET_ADMIN` (in practice root), a kernel with BTF, `bpf` in the active `lsm=` list for `sb_socket_bind`, and Linux 6.7 or later for `sb_connect_unix`.
    ///
    /// # Errors
    ///
    /// The first program that does not load or attach; nothing stays attached.
    pub fn load_and_attach(objects: BpfObjects<'_>, cgroup: &Path) -> Result<Self, BpfLoaderError> {
        Self::attach(objects, cgroup, true, true)
    }

    /// Like [`Self::load_and_attach`], but leaves out what the running kernel cannot do: `lsm/socket_bind` without `bpf` in `/sys/kernel/security/lsm`, when [`Self::enforcement_mode`] is [`BindEnforcementMode::FourSocketSentinel`] and userspace holds the sentinels, and `cgroup/connect_unix` before Linux 6.7, when [`Self::unix_connect_attached`] is false.
    ///
    /// # Errors
    ///
    /// As [`Self::load_and_attach`], for the programs the kernel does support.
    pub fn load_and_attach_with_fallback(
        objects: BpfObjects<'_>,
        cgroup: &Path,
    ) -> Result<Self, BpfLoaderError> {
        Self::attach(objects, cgroup, bpf_lsm_active(), false)
    }

    fn attach(
        objects: BpfObjects<'_>,
        cgroup: &Path,
        attach_lsm: bool,
        require_unix_connect: bool,
    ) -> Result<Self, BpfLoaderError> {
        // The program would attach without the LSM too, but nothing would call it.
        if attach_lsm && !bpf_lsm_active() {
            return Err(BpfLoaderError::BpfLsmInactive);
        }
        let mut ebpf = Ebpf::load(objects.programs)?;
        let btf = Btf::from_sys_fs()?;
        let cgroup_file = File::open(cgroup).map_err(|source| BpfLoaderError::Cgroup {
            path: cgroup.display().to_string(),
            source,
        })?;

        macro_rules! cgroup_program {
            ($name:literal, $ty:ty) => {{
                let program: &mut $ty = ebpf
                    .program_mut($name)
                    .ok_or(BpfLoaderError::Missing {
                        kind: "program",
                        name: $name,
                    })?
                    .try_into()
                    .map_err(program_err($name))?;
                program.load().map_err(program_err($name))?;
                program
                    .attach(&cgroup_file, CgroupAttachMode::Single)
                    .map_err(program_err($name))?;
            }};
        }
        cgroup_program!("sb_sockops", SockOps);
        cgroup_program!("sb_setsockopt", CgroupSockopt);
        cgroup_program!("sb_post_bind4", CgroupSock);
        cgroup_program!("sb_post_bind6", CgroupSock);
        cgroup_program!("sb_sock_release", CgroupSock);

        let enforcement_mode = if attach_lsm {
            let lsm: &mut Lsm = ebpf
                .program_mut("sb_socket_bind")
                .ok_or(BpfLoaderError::Missing {
                    kind: "program",
                    name: "sb_socket_bind",
                })?
                .try_into()
                .map_err(program_err("sb_socket_bind"))?;
            lsm.load("socket_bind", &btf)
                .map_err(program_err("sb_socket_bind"))?;
            lsm.attach().map_err(program_err("sb_socket_bind"))?;
            BindEnforcementMode::BpfLsmSocketBind
        } else {
            BindEnforcementMode::FourSocketSentinel
        };

        for (name, function) in [
            ("sb_unix_bind", "unix_bind"),
            ("sb_unix_listen", "unix_listen"),
        ] {
            let fexit: &mut FExit = ebpf
                .program_mut(name)
                .ok_or(BpfLoaderError::Missing {
                    kind: "program",
                    name,
                })?
                .try_into()
                .map_err(program_err(name))?;
            fexit.load(function, &btf).map_err(program_err(name))?;
            fexit.attach().map_err(program_err(name))?;
        }

        let fentry: &mut FEntry = ebpf
            .program_mut("sb_unix_release")
            .ok_or(BpfLoaderError::Missing {
                kind: "program",
                name: "sb_unix_release",
            })?
            .try_into()
            .map_err(program_err("sb_unix_release"))?;
        fentry
            .load("unix_release", &btf)
            .map_err(program_err("sb_unix_release"))?;
        fentry.attach().map_err(program_err("sb_unix_release"))?;

        let unix_connect = match UnixConnect::attach(objects.unix_connect, &btf, &cgroup_file) {
            Ok(attached) => Some(attached),
            Err(UnixConnectError::MissingKernelFunction(_)) if !require_unix_connect => None,
            Err(error) => return Err(error.into()),
        };

        Ok(Self {
            ebpf,
            enforcement_mode,
            unix_connect,
        })
    }

    /// Whether `cgroup/connect_unix` is attached, so that [`Self::redirect_unix_connect`] works.
    pub const fn unix_connect_attached(&self) -> bool {
        self.unix_connect.is_some()
    }

    /// Makes a `connect(2)` to the guest socket of `plan` reach its bridge socket, for processes that sit directly in the cgroup directory `cgroup`, itself inside the attached one. Other names and other cgroups are untouched.
    ///
    /// # Errors
    ///
    /// [`BpfLoaderError::UnixConnectUnavailable`] when the program is not attached.
    pub fn redirect_unix_connect(
        &mut self,
        cgroup: &Path,
        plan: &WaypipePlan,
    ) -> Result<(), BpfLoaderError> {
        let key = Self::rewrite_key(cgroup, plan)?;
        let target = plan.to_bpf_sun_path_buf()?;
        self.unix_connect
            .as_mut()
            .ok_or(BpfLoaderError::UnixConnectUnavailable)?
            .redirect(&key, &target)?;
        Ok(())
    }

    /// Undoes [`Self::redirect_unix_connect`].
    ///
    /// # Errors
    ///
    /// As [`Self::redirect_unix_connect`], and when there is no such redirect.
    pub fn remove_unix_redirect(
        &mut self,
        cgroup: &Path,
        plan: &WaypipePlan,
    ) -> Result<(), BpfLoaderError> {
        let key = Self::rewrite_key(cgroup, plan)?;
        self.unix_connect
            .as_mut()
            .ok_or(BpfLoaderError::UnixConnectUnavailable)?
            .remove(&key)?;
        Ok(())
    }

    fn rewrite_key(cgroup: &Path, plan: &WaypipePlan) -> Result<UnixRewriteKey, BpfLoaderError> {
        Ok(UnixRewriteKey {
            cgroup_id: cgroup_id(cgroup)?,
            sun_path: plan.guest_sun_path_buf()?,
        })
    }

    /// Returns the bind conflict enforcement mode active on this attachment.
    pub const fn enforcement_mode(&self) -> BindEnforcementMode {
        self.enforcement_mode
    }

    fn per_cpu_sum(&self, name: &'static str, slot: u32) -> Result<i64, BpfLoaderError> {
        let map = self
            .ebpf
            .map(name)
            .ok_or(BpfLoaderError::Missing { kind: "map", name })?;
        let array: PerCpuArray<_, i32> = PerCpuArray::try_from(map).map_err(map_err(name))?;
        let values = array.get(&slot, 0).map_err(map_err(name))?;
        Ok(values.iter().map(|v| i64::from(*v)).sum())
    }

    /// `active_listen_count` for `(proto, port)`: TCP listeners (accepted children excluded) or UDP
    /// bound sockets. `proto` is [`sockbridge_common::PROTO_TCP`] or [`sockbridge_common::PROTO_UDP`].
    pub fn active_listen_count(&self, proto: u8, port: u16) -> Result<i64, BpfLoaderError> {
        let slot = (u32::from(proto == PROTO_UDP) << 16) | u32::from(port);
        debug_assert!(slot < LISTEN_SLOTS);
        self.per_cpu_sum("LISTEN_COUNT", slot)
    }

    /// `established_sock_count` across every socket in the attached cgroup.
    pub fn established_sock_count(&self) -> Result<i64, BpfLoaderError> {
        const { assert!(COUNTER_ESTABLISHED < COUNTER_SLOTS) };
        self.per_cpu_sum("COUNTERS", COUNTER_ESTABLISHED)
    }

    /// Reserves `endpoint` for `owner`: `sb_socket_bind` then returns `-EADDRINUSE` to a conflicting `bind(2)` by anyone else, when [`Self::enforcement_mode`] is [`BindEnforcementMode::BpfLsmSocketBind`]. Reserving the same again changes nothing.
    ///
    /// A bind conflicts when its address overlaps (a wildcard covers its family, and a `::` without `IPV6_V6ONLY` covers IPv4 as well) unless both it and `so_reuseport` have `SO_REUSEPORT` set. The options of the binding socket are known only when it sits in the attached cgroup; elsewhere both count as off.
    ///
    /// # Errors
    ///
    /// [`BpfLoaderError::UnsupportedEndpoint`] for an endpoint that is not TCP or UDP or has port 0, and [`BpfLoaderError::PortFull`] when the port already holds [`RESERVED_BINDS_PER_PORT`] reservations.
    pub fn reserve_bind(
        &mut self,
        owner: BindOwner<'_>,
        endpoint: &EndpointTuple,
        so_reuseport: bool,
    ) -> Result<(), BpfLoaderError> {
        let (key, bind) = reservation(owner, endpoint, so_reuseport)?;
        let mut map = self.reserved_binds()?;
        let mut reserved = held(&map, &key)?;
        if !reserved.insert(bind) {
            return Err(BpfLoaderError::PortFull(endpoint.clone()));
        }
        map.insert(&key, &reserved, 0)
            .map_err(map_err(RESERVED_BINDS))
    }

    /// Undoes [`Self::reserve_bind`] with the same arguments.
    ///
    /// # Errors
    ///
    /// As [`Self::reserve_bind`], and [`BpfLoaderError::NotReserved`] when there is no such reservation.
    pub fn release_bind(
        &mut self,
        owner: BindOwner<'_>,
        endpoint: &EndpointTuple,
        so_reuseport: bool,
    ) -> Result<(), BpfLoaderError> {
        let (key, bind) = reservation(owner, endpoint, so_reuseport)?;
        let mut map = self.reserved_binds()?;
        let mut reserved = held(&map, &key)?;
        if !reserved.remove(&bind) {
            return Err(BpfLoaderError::NotReserved(endpoint.clone()));
        }
        if reserved.as_slice().is_empty() {
            map.remove(&key).map_err(map_err(RESERVED_BINDS))
        } else {
            map.insert(&key, &reserved, 0)
                .map_err(map_err(RESERVED_BINDS))
        }
    }

    fn reserved_binds(
        &mut self,
    ) -> Result<HashMap<&mut MapData, BindKey, ReservedBinds>, BpfLoaderError> {
        let map = self
            .ebpf
            .map_mut(RESERVED_BINDS)
            .ok_or(BpfLoaderError::Missing {
                kind: "map",
                name: RESERVED_BINDS,
            })?;
        HashMap::try_from(map).map_err(map_err(RESERVED_BINDS))
    }

    /// Drains the `AF_UNIX` events the tracing programs queued since the last call.
    pub fn drain_unix_events(&mut self) -> Result<Vec<UnixBpfEvent>, BpfLoaderError> {
        let map = self.ebpf.map_mut("EVENTS").ok_or(BpfLoaderError::Missing {
            kind: "map",
            name: "EVENTS",
        })?;
        let mut ring = RingBuf::try_from(map).map_err(map_err("EVENTS"))?;
        let mut events = Vec::new();
        while let Some(item) = ring.next() {
            events.push(
                decode_unix_event(&item)
                    .ok_or_else(|| BpfLoaderError::UnknownEvent(item.to_vec()))?,
            );
        }
        Ok(events)
    }

    /// The per-socket state the BPF programs keep, for diagnostics: not exposed by aya for
    /// `SK_STORAGE` from userspace, so this only documents the layout shared with the programs.
    pub const fn sock_state_layout() -> usize {
        size_of::<SockState>()
    }
}
