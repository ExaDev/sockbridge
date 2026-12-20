//! Linux loader for the `sockbridge-ebpf` programs: loads the object built by `build.rs`, attaches
//! every program and reads the maps back as the numbers [`crate::SockStorageTracker`] models.

use std::fs::File;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use crate::conflict::BindEnforcementMode;
use aya::maps::{HashMap, PerCpuArray, RingBuf};
use aya::programs::{CgroupAttachMode, CgroupSock, CgroupSockopt, FEntry, FExit, Lsm, SockOps};
use aya::{Btf, Ebpf, EbpfError};
use sockbridge_common::{
    SockState, UnixEvent, COUNTER_ESTABLISHED, COUNTER_SLOTS, LISTEN_SLOTS, PROTO_UDP,
};
use thiserror::Error;

/// Compiled `sockbridge-ebpf` ELF object emitted from Rust via `aya-ebpf` by `build.rs`.
pub static SOCKBRIDGE_EBPF_BYTES: &[u8] =
    aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/sockbridge-ebpf"));

/// Compiled `sockbridge-unix-connect` ELF object (`cgroup/connect_unix` +
/// `bpf_sock_addr_set_sun_path`) emitted from Rust via `aya-ebpf` by `build.rs`.
///
/// Kept separate from [`SOCKBRIDGE_EBPF_BYTES`] because `aya` 0.16 rejects the
/// `cgroup/connect_unix` section (`BPF_CGROUP_UNIX_CONNECT`).
pub static SOCKBRIDGE_UNIX_CONNECT_BYTES: &[u8] =
    aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/sockbridge-unix-connect"));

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
    #[error("cgroup {path}: {source}")]
    Cgroup {
        path: String,
        source: std::io::Error,
    },
}

/// An `AF_UNIX` event decoded from the ring buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnixBpfEvent {
    /// `fexit/unix_bind` succeeded for the `struct socket` at `sock`.
    Bound { sock: u64, sun_path: Vec<u8> },
    /// `fentry/unix_release` for the `struct socket` at `sock`.
    Released { sock: u64 },
}

/// A loaded and attached `sockbridge` dataplane.
pub struct SockbridgeBpf {
    ebpf: Ebpf,
    enforcement_mode: BindEnforcementMode,
}

/// Returns `true` when `bpf` is listed in `/sys/kernel/security/lsm` on the running kernel.
pub fn bpf_lsm_active() -> bool {
    std::fs::read_to_string("/sys/kernel/security/lsm")
        .map(|s| s.split(',').any(|lsm| lsm.trim() == "bpf"))
        .unwrap_or(false)
}

fn program_err(name: &'static str) -> impl FnOnce(aya::programs::ProgramError) -> BpfLoaderError {
    move |source| BpfLoaderError::Program { name, source }
}

fn map_err(name: &'static str) -> impl FnOnce(aya::maps::MapError) -> BpfLoaderError {
    move |source| BpfLoaderError::Map { name, source }
}

impl SockbridgeBpf {
    /// Loads the object and attaches every program, including `lsm/socket_bind`: the cgroup
    /// programs attach to `cgroup`, and the LSM and tracing programs attach system-wide.
    ///
    /// Requires `CAP_BPF` and `CAP_NET_ADMIN` (in practice root), a kernel with BTF, `CONFIG_BPF_LSM`
    /// with `bpf` in the active `lsm=` list for `sb_socket_bind`, and kernel 6.1+ for the
    /// `post_bind` and `sock_release` hooks.
    pub fn load_and_attach(cgroup: &Path) -> Result<Self, BpfLoaderError> {
        Self::load_and_attach_inner(cgroup, true)
    }

    /// Loads the object and attaches the cgroup and tracing programs, attaching `lsm/socket_bind`
    /// when `bpf` is active in `/sys/kernel/security/lsm` and otherwise reporting
    /// [`BindEnforcementMode::FourSocketSentinel`] so userspace enforces `-EADDRINUSE` via the
    /// 4-socket sentinel fallback.
    pub fn load_and_attach_with_fallback(
        cgroup: &Path,
    ) -> Result<(Self, BindEnforcementMode), BpfLoaderError> {
        let require_lsm = bpf_lsm_active();
        let bpf = Self::load_and_attach_inner(cgroup, require_lsm)?;
        let mode = bpf.enforcement_mode;
        Ok((bpf, mode))
    }

    fn load_and_attach_inner(cgroup: &Path, attach_lsm: bool) -> Result<Self, BpfLoaderError> {
        let mut ebpf = Ebpf::load(SOCKBRIDGE_EBPF_BYTES)?;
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

        let fexit: &mut FExit = ebpf
            .program_mut("sb_unix_bind")
            .ok_or(BpfLoaderError::Missing {
                kind: "program",
                name: "sb_unix_bind",
            })?
            .try_into()
            .map_err(program_err("sb_unix_bind"))?;
        fexit
            .load("unix_bind", &btf)
            .map_err(program_err("sb_unix_bind"))?;
        fexit.attach().map_err(program_err("sb_unix_bind"))?;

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

        Ok(Self {
            ebpf,
            enforcement_mode,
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

    /// Reserves `port` for the cgroup directory `owner`: `sb_socket_bind` then returns `-EADDRINUSE`
    /// to a `bind(2)` on that port from any other cgroup when
    /// [`Self::enforcement_mode`] is [`BindEnforcementMode::BpfLsmSocketBind`].
    pub fn reserve_port(&mut self, port: u16, owner: &Path) -> Result<(), BpfLoaderError> {
        // The cgroup id the BPF helper reports is the inode number of the cgroup directory.
        let cgroup_id = std::fs::metadata(owner)
            .map_err(|source| BpfLoaderError::Cgroup {
                path: owner.display().to_string(),
                source,
            })?
            .ino();
        let map = self
            .ebpf
            .map_mut("RESERVED_PORTS")
            .ok_or(BpfLoaderError::Missing {
                kind: "map",
                name: "RESERVED_PORTS",
            })?;
        let mut ports: HashMap<_, u16, u64> =
            HashMap::try_from(map).map_err(map_err("RESERVED_PORTS"))?;
        ports
            .insert(&port, &cgroup_id, 0)
            .map_err(map_err("RESERVED_PORTS"))
    }

    /// Removes the reservation made by [`Self::reserve_port`].
    pub fn release_port(&mut self, port: u16) -> Result<(), BpfLoaderError> {
        let map = self
            .ebpf
            .map_mut("RESERVED_PORTS")
            .ok_or(BpfLoaderError::Missing {
                kind: "map",
                name: "RESERVED_PORTS",
            })?;
        let mut ports: HashMap<_, u16, u64> =
            HashMap::try_from(map).map_err(map_err("RESERVED_PORTS"))?;
        ports.remove(&port).map_err(map_err("RESERVED_PORTS"))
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
            let Some(raw) = item.get(..size_of::<UnixEvent>()) else {
                continue;
            };
            let kind = u32::from_ne_bytes([raw[0], raw[1], raw[2], raw[3]]);
            let sock = u64::from_ne_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]);
            let path = &raw[16..16 + sockbridge_common::SUN_PATH_LEN];
            events.push(match kind {
                sockbridge_common::UNIX_EVENT_BOUND => {
                    let end = if path.first() == Some(&0) {
                        // Abstract name: the length is not NUL-terminated, keep up to the last non-NUL.
                        path.iter().rposition(|b| *b != 0).map_or(1, |i| i + 1)
                    } else {
                        path.iter().position(|b| *b == 0).unwrap_or(path.len())
                    };
                    UnixBpfEvent::Bound {
                        sock,
                        sun_path: path[..end].to_vec(),
                    }
                }
                _ => UnixBpfEvent::Released { sock },
            });
        }
        Ok(events)
    }

    /// The per-socket state the BPF programs keep, for diagnostics: not exposed by aya for
    /// `SK_STORAGE` from userspace, so this only documents the layout shared with the programs.
    pub const fn sock_state_layout() -> usize {
        size_of::<SockState>()
    }
}
