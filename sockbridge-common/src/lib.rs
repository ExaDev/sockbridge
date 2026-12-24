#![no_std]
//! `#[repr(C)]` layouts shared by the `sockbridge-ebpf` programs and the userspace loader.
//!
//! Every type has no implicit padding, so a map value read from the kernel is exactly the bytes the
//! program wrote.

#[cfg(all(feature = "user", target_os = "linux"))]
extern crate std;

mod bind;
mod sun_path;
#[cfg(all(feature = "user", target_os = "linux"))]
pub mod sys;

pub use bind::{
    BindKey, BoundAddr, ReservedBind, ReservedBinds, AF_INET, AF_INET6, OWNER_ELSEWHERE,
    RESERVED_BINDS_PER_PORT,
};
pub use sun_path::{SunPathBuf, UnixRewriteKey, SUN_PATH_LEN};

/// IP protocol number for TCP.
pub const PROTO_TCP: u8 = 6;
/// IP protocol number for UDP.
pub const PROTO_UDP: u8 = 17;

/// [`UnixEvent::kind`] for a successful `unix_bind`.
pub const UNIX_EVENT_BOUND: u32 = 1;
/// [`UnixEvent::kind`] for `unix_release`.
pub const UNIX_EVENT_RELEASED: u32 = 2;

/// Slots in the `LISTEN_COUNT` per-CPU array: `(proto == udp) << 16 | port`.
pub const LISTEN_SLOTS: u32 = 1 << 17;

/// Index of the `established_sock_count` slot in the `COUNTERS` array.
pub const COUNTER_ESTABLISHED: u32 = 0;
/// Number of slots in the `COUNTERS` array.
pub const COUNTER_SLOTS: u32 = 4;

/// Per-socket value stored in the `SK_STATE` `BPF_MAP_TYPE_SK_STORAGE` map.
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct SockState {
    /// 1 once the socket counted towards `active_listen_count` (TCP `listen(2)` or UDP bind).
    pub is_registered_listener: u8,
    /// Last `SO_REUSEPORT` value set through `setsockopt(2)`.
    pub so_reuseport: u8,
    /// Last `SO_REUSEADDR` value set through `setsockopt(2)`.
    pub so_reuseaddr: u8,
    /// Last `IPV6_V6ONLY` value set through `setsockopt(2)`.
    pub ipv6_v6only: u8,
    /// 1 for an accepted or connected TCP socket counted in `established_sock_count`.
    pub established: u8,
    /// [`PROTO_TCP`] or [`PROTO_UDP`] when `is_registered_listener` is 1.
    pub proto: u8,
    /// Host-order local port when `is_registered_listener` is 1.
    pub port: u16,
}

/// Event emitted on the `EVENTS` ring buffer by the `AF_UNIX` tracing programs.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct UnixEvent {
    /// [`UNIX_EVENT_BOUND`] or [`UNIX_EVENT_RELEASED`].
    pub kind: u32,
    /// Always zero.
    pub pad: u32,
    /// Kernel address of the `struct socket` that both `unix_bind` and `unix_release` receive.
    pub sock: u64,
    /// `sockaddr_un.sun_path` of the bind (zeroed for a release); an abstract name starts with NUL.
    pub sun_path: [u8; SUN_PATH_LEN],
    /// Always zero; keeps the struct free of implicit padding.
    pub tail: [u8; 4],
}

const _: () = {
    assert!(size_of::<SockState>() == 8);
    assert!(size_of::<UnixEvent>() == 128);
};

#[cfg(all(feature = "user", target_os = "linux"))]
mod user {
    use super::{BindKey, ReservedBinds, SockState, SunPathBuf, UnixEvent, UnixRewriteKey};

    // SAFETY: each type is `#[repr(C)]`, `Copy`, built only from integers and byte arrays, and the
    // assertions above pin their sizes to the sum of their fields, so there is no padding and every
    // bit pattern is valid.
    unsafe impl aya::Pod for SockState {}
    // SAFETY: as above.
    unsafe impl aya::Pod for UnixEvent {}
    // SAFETY: as above.
    unsafe impl aya::Pod for SunPathBuf {}
    // SAFETY: as above.
    unsafe impl aya::Pod for UnixRewriteKey {}
    // SAFETY: as above.
    unsafe impl aya::Pod for BindKey {}
    // SAFETY: as above.
    unsafe impl aya::Pod for ReservedBinds {}
}
