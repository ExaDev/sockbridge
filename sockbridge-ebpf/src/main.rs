#![no_std]
#![no_main]
//! `sockbridge` eBPF programs, emitted from Rust with `aya-ebpf` (no C, no generated bindings).
//!
//! | Program | Hook | Purpose |
//! | --- | --- | --- |
//! | `sb_sockops` | `sock_ops` | `TCP_LISTEN_CB`, `STATE_CB` and the established callbacks drive `SK_STATE`, `LISTEN_COUNT` and `COUNTERS`; accepted children never count as listeners |
//! | `sb_setsockopt` | `cgroup/setsockopt` | caches `SO_REUSEPORT`, `SO_REUSEADDR` and `IPV6_V6ONLY` into `SK_STATE` |
//! | `sb_post_bind4`, `sb_post_bind6` | `cgroup/post_bind4`, `cgroup/post_bind6` | UDP `POST_BIND` registers a listener |
//! | `sb_sock_release` | `cgroup/sock_release` | `INET_SOCK_RELEASE` unregisters a listener or established socket |
//! | `sb_socket_bind` | `lsm/socket_bind` | returns `-EADDRINUSE` for an address reserved by another cgroup or host, honouring the address family, `IPV6_V6ONLY` and `SO_REUSEPORT` |
//! | `sb_unix_bind`, `sb_unix_listen`, `sb_unix_release` | `fexit/unix_bind`, `fexit/unix_listen`, `fentry/unix_release` | `AF_UNIX` bind, listen and release events on a ring buffer |
//! | `sb_connect_unix` | `cgroup/connect_unix` | `bpf_sock_addr_set_sun_path` redirect for `waypipe` display sockets |

use core::{
    ffi::c_void,
    mem::MaybeUninit,
    ptr::{addr_of, addr_of_mut, null, null_mut},
};

use aya_ebpf::{
    bindings::{bpf_sock, BPF_SK_STORAGE_GET_F_CREATE},
    btf_maps::{HashMap, PerCpuArray, RingBuf, SkStorage},
    helpers::{
        bpf_probe_read_kernel,
        generated::{bpf_get_current_cgroup_id, bpf_sk_storage_get},
    },
    macros::{btf_map, cgroup_sock, cgroup_sockopt, fentry, fexit, lsm, sock_ops},
    programs::{
        FEntryContext, FExitContext, LsmContext, SockContext, SockOpsContext, SockoptContext,
    },
};
use sockbridge_common::{
    BindKey, BoundAddr, ReservedBinds, SockState, UnixEvent, AF_INET, AF_INET6,
    COUNTER_ESTABLISHED, COUNTER_SLOTS, LISTEN_SLOTS, PROTO_TCP, PROTO_UDP, SOCK_DGRAM,
    SOCK_STREAM, UNIX_EVENT_BOUND, UNIX_EVENT_LISTENING, UNIX_EVENT_RELEASED,
};

mod sun_path;

const EADDRINUSE: i32 = 98;
const AF_UNSPEC: u16 = 0;
/// `offsetof(struct sockaddr_in, sin_addr)`.
const SIN_ADDR: usize = 4;
/// `sizeof(struct sockaddr_in)`, the least length the kernel accepts for an IPv4 bind.
const SOCKADDR_IN_LEN: i32 = 16;
/// `offsetof(struct sockaddr_in6, sin6_addr)`.
const SIN6_ADDR: usize = 8;
/// `SIN6_LEN_RFC2133`, the least length the kernel accepts for an IPv6 bind.
const SOCKADDR_IN6_LEN: i32 = 24;

const SOL_SOCKET: i32 = 1;
const SO_REUSEADDR: i32 = 2;
const SO_REUSEPORT: i32 = 15;
const SOL_IPV6: i32 = 41;
const IPV6_V6ONLY: i32 = 26;

const BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB: u32 = 5;
const BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB: u32 = 4;
const BPF_SOCK_OPS_STATE_CB: u32 = 10;
const BPF_SOCK_OPS_TCP_LISTEN_CB: u32 = 11;
const BPF_SOCK_OPS_STATE_CB_FLAG: i32 = 4;
const TCP_CLOSE: u32 = 7;

/// Per-socket listener and option state.
#[btf_map]
static SK_STATE: SkStorage<SockState> = SkStorage::new();

/// `active_listen_count` deltas, indexed by [`listen_slot`]. The BPF target has no atomics, so each
/// CPU adds to its own slot (a program never migrates mid-run) and userspace sums the CPUs; a
/// listener that closes on another CPU leaves a negative delta there, which the sum cancels.
/// Accepted children are never counted.
#[btf_map]
static LISTEN_COUNT: PerCpuArray<i32, { LISTEN_SLOTS as usize }> = PerCpuArray::new();

/// `established_sock_count` deltas, summed over CPUs like [`LISTEN_COUNT`].
#[btf_map]
static COUNTERS: PerCpuArray<i32, { COUNTER_SLOTS as usize }> = PerCpuArray::new();

/// Addresses that userspace reserves for a cgroup or knows to be held on another host.
#[btf_map]
static RESERVED_BINDS: HashMap<BindKey, ReservedBinds, 4096> = HashMap::new();

/// Leading fields of the kernel's `struct socket`. The verifier checks each load against the kernel's own BTF, so a layout that moved is refused at load time.
#[repr(C)]
struct Socket {
    state: u32,
    kind: i16,
    flags: u64,
    file: *mut c_void,
    sk: *mut c_void,
}

/// `AF_UNIX` bind, listen and release events for the userspace `SockStorageTracker`.
#[btf_map]
static EVENTS: RingBuf<UnixEvent, 262144> = RingBuf::new();

/// `bpf_sk_storage_get` needs the map pointer; `SkStorage::as_ptr` is crate-private, and the static's
/// address is exactly what the loader relocates to the map.
#[inline(always)]
unsafe fn state_for<T>(sk: *mut T, create: bool) -> *mut SockState {
    let flags = if create {
        u64::from(BPF_SK_STORAGE_GET_F_CREATE)
    } else {
        0
    };
    bpf_sk_storage_get(
        addr_of!(SK_STATE).cast_mut().cast::<c_void>(),
        sk.cast::<c_void>(),
        null_mut(),
        flags,
    )
    .cast::<SockState>()
}

#[inline(always)]
fn listen_slot(proto: u8, port: u16) -> u32 {
    (u32::from(proto == PROTO_UDP) << 16) | u32::from(port)
}

#[inline(always)]
unsafe fn listen_add(proto: u8, port: u16, delta: i32) {
    if let Some(count) = LISTEN_COUNT.get_ptr_mut(listen_slot(proto, port)) {
        *count += delta;
    }
}

#[inline(always)]
unsafe fn established_add(delta: i32) {
    if let Some(count) = COUNTERS.get_ptr_mut(COUNTER_ESTABLISHED) {
        *count += delta;
    }
}

/// Registers `sk` as a listener on `(proto, port)` unless it already is one.
#[inline(always)]
unsafe fn register_listener(sk: *mut bpf_sock, proto: u8, port: u16) {
    let state = state_for(sk, true);
    if state.is_null() || (*state).is_registered_listener != 0 {
        return;
    }
    (*state).is_registered_listener = 1;
    (*state).proto = proto;
    (*state).port = port;
    listen_add(proto, port, 1);
}

/// Drops whatever `sk` contributed to the counters. Both the TCP `STATE_CB` close and
/// `INET_SOCK_RELEASE` call this, so the flags are cleared to make the second call a no-op.
#[inline(always)]
unsafe fn unregister(sk: *mut bpf_sock) {
    let state = state_for(sk, false);
    if state.is_null() {
        return;
    }
    if (*state).is_registered_listener != 0 {
        (*state).is_registered_listener = 0;
        listen_add((*state).proto, (*state).port, -1);
    }
    if (*state).established != 0 {
        (*state).established = 0;
        established_add(-1);
    }
}

#[sock_ops]
pub fn sb_sockops(ctx: SockOpsContext) -> u32 {
    unsafe {
        let sk = (*ctx.ops).__bindgen_anon_2.sk;
        if sk.is_null() {
            return 1;
        }
        match ctx.op() {
            BPF_SOCK_OPS_TCP_LISTEN_CB => {
                let _ = ctx.set_cb_flags((ctx.cb_flags() as i32) | BPF_SOCK_OPS_STATE_CB_FLAG);
                // `local_port` is host order for sock_ops.
                register_listener(sk, PROTO_TCP, ctx.local_port() as u16);
            }
            BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB | BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB => {
                let _ = ctx.set_cb_flags((ctx.cb_flags() as i32) | BPF_SOCK_OPS_STATE_CB_FLAG);
                let state = state_for(sk, true);
                if !state.is_null() && (*state).established == 0 {
                    (*state).established = 1;
                    established_add(1);
                }
            }
            BPF_SOCK_OPS_STATE_CB => {
                if ctx.arg(1) == TCP_CLOSE {
                    unregister(sk);
                }
            }
            _ => {}
        }
    }
    1
}

#[cgroup_sockopt(setsockopt)]
pub fn sb_setsockopt(ctx: SockoptContext) -> i32 {
    unsafe {
        let opt = &*ctx.sockopt;
        let sk = opt.__bindgen_anon_1.sk;
        let optval = opt.__bindgen_anon_2.optval as usize;
        let optval_end = opt.__bindgen_anon_3.optval_end as usize;
        if sk.is_null() || optval + 4 > optval_end {
            return 1;
        }
        let tracked = (opt.level == SOL_SOCKET
            && (opt.optname == SO_REUSEPORT || opt.optname == SO_REUSEADDR))
            || (opt.level == SOL_IPV6 && opt.optname == IPV6_V6ONLY);
        if !tracked {
            return 1;
        }
        let value = u8::from(*(optval as *const i32) != 0);
        let state = state_for(sk, true);
        if state.is_null() {
            return 1;
        }
        match (opt.level, opt.optname) {
            (SOL_SOCKET, SO_REUSEPORT) => (*state).so_reuseport = value,
            (SOL_SOCKET, SO_REUSEADDR) => (*state).so_reuseaddr = value,
            _ => (*state).ipv6_v6only = value,
        }
    }
    1
}

#[inline(always)]
unsafe fn udp_post_bind(ctx: &SockContext) -> i32 {
    let sock = ctx.sock;
    if (*sock).protocol == u32::from(PROTO_UDP) {
        register_listener(sock, PROTO_UDP, (*sock).src_port as u16);
    }
    1
}

#[cgroup_sock(post_bind4)]
pub fn sb_post_bind4(ctx: SockContext) -> i32 {
    unsafe { udp_post_bind(&ctx) }
}

#[cgroup_sock(post_bind6)]
pub fn sb_post_bind6(ctx: SockContext) -> i32 {
    unsafe { udp_post_bind(&ctx) }
}

#[cgroup_sock(sock_release)]
pub fn sb_sock_release(ctx: SockContext) -> i32 {
    unsafe { unregister(ctx.sock) };
    1
}

#[lsm(hook = "socket_bind")]
pub fn sb_socket_bind(ctx: LsmContext) -> i32 {
    unsafe {
        // Hooks run in a chain; a previous denial wins.
        let previous: i32 = ctx.arg(3);
        if previous != 0 {
            return previous;
        }
        let sock: *const Socket = ctx.arg(0);
        // A stream or datagram socket of another transport has its own ports, yet is held to the TCP or UDP reservations: telling them apart takes `sk_protocol`, whose offset varies between kernels.
        let proto = match (*sock).kind {
            SOCK_STREAM => PROTO_TCP,
            SOCK_DGRAM => PROTO_UDP,
            _ => return 0,
        };
        let sk = (*sock).sk;
        if sk.is_null() {
            return 0;
        }
        let address: *const u8 = ctx.arg(1);
        let address_len: i32 = ctx.arg(2);
        let Ok([family, port]) = bpf_probe_read_kernel(address.cast::<[u16; 2]>()) else {
            return 0;
        };
        let port = u16::from_be(port);
        if port == 0 {
            // The kernel picks a free port after this hook.
            return 0;
        }
        // Without an entry neither option was set in a tracked cgroup, so both have their default.
        let state = state_for(sk, false);
        let (v6only, so_reuseport) = if state.is_null() {
            (false, false)
        } else {
            ((*state).ipv6_v6only != 0, (*state).so_reuseport != 0)
        };
        let bound = if family == AF_INET6 as u16 && address_len >= SOCKADDR_IN6_LEN {
            match bpf_probe_read_kernel(address.add(SIN6_ADDR).cast::<[u64; 2]>()) {
                Ok(addr) => BoundAddr::v6(addr, v6only, so_reuseport),
                Err(_) => return 0,
            }
        } else if (family == AF_INET as u16 || family == AF_UNSPEC)
            && address_len >= SOCKADDR_IN_LEN
        {
            match bpf_probe_read_kernel(address.add(SIN_ADDR).cast::<u32>()) {
                // The kernel takes `AF_UNSPEC` for `AF_INET` only with the wildcard address.
                Ok(addr) if family == AF_UNSPEC && addr != 0 => return 0,
                Ok(addr) => BoundAddr::v4(addr, so_reuseport),
                Err(_) => return 0,
            }
        } else {
            return 0;
        };
        if let Some(reserved) = RESERVED_BINDS.get_ptr(&BindKey::new(proto, port)) {
            if (*reserved).blocks(bpf_get_current_cgroup_id(), &bound) {
                return -EADDRINUSE;
            }
        }
        0
    }
}

/// Queues the event `kind` of `sock`. `address` is the `struct sockaddr_un` and its length for a bind and null with length 0 for the others.
#[inline(always)]
unsafe fn emit_unix_event(kind: u32, sock: *const Socket, address: *const u8, address_len: i32) {
    let mut event = MaybeUninit::<UnixEvent>::uninit();
    let event = event.as_mut_ptr();
    (*event).kind = kind;
    (*event).sock_type = (*sock).kind as u32;
    (*event).sock = sock as u64;
    // Without a name this leaves the path empty, which is what the event means then.
    sun_path::read_sun_path(addr_of_mut!((*event).sun_path), address, address_len as u32);
    let _ = EVENTS.output(&*event, 0);
}

/// `unix_bind(struct socket *sock, struct sockaddr *uaddr, int addr_len)`; the return value follows the arguments.
#[fexit(function = "unix_bind")]
pub fn sb_unix_bind(ctx: FExitContext) -> i32 {
    unsafe {
        if ctx.arg::<i32>(3) == 0 {
            emit_unix_event(UNIX_EVENT_BOUND, ctx.arg(0), ctx.arg(1), ctx.arg(2));
        }
    }
    0
}

/// `unix_listen(struct socket *sock, int backlog)`. A stream or seqpacket socket refuses connections until this succeeds, so its bind alone does not make it ready.
#[fexit(function = "unix_listen")]
pub fn sb_unix_listen(ctx: FExitContext) -> i32 {
    unsafe {
        if ctx.arg::<i32>(2) == 0 {
            emit_unix_event(UNIX_EVENT_LISTENING, ctx.arg(0), null(), 0);
        }
    }
    0
}

/// `unix_release(struct socket *sock)`.
#[fentry(function = "unix_release")]
pub fn sb_unix_release(ctx: FEntryContext) -> i32 {
    unsafe { emit_unix_event(UNIX_EVENT_RELEASED, ctx.arg(0), null(), 0) };
    0
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[link_section = "license"]
#[used]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
