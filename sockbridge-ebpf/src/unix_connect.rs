#![no_std]
#![no_main]
//! `cgroup/connect_unix` program: redirects an `AF_UNIX` `connect(2)` (for example to a `waypipe` display socket) with `bpf_sock_addr_set_sun_path`.
//!
//! It is an object of its own because `aya` has no attach type for `BPF_CGROUP_UNIX_CONNECT` and refuses any object holding such a section; `sockbridge` links and loads this one itself.

use core::{ffi::c_void, mem::MaybeUninit, ptr::addr_of_mut};

use aya_ebpf::{
    bindings::bpf_sock_addr, btf_maps::HashMap, helpers::generated::bpf_get_current_cgroup_id,
    macros::btf_map,
};
use sockbridge_common::{SunPathBuf, UnixRewriteKey, SUN_PATH_LEN};

mod sun_path;

/// Return value that lets the `connect(2)` go on.
const ALLOW: i32 = 1;
/// Return value that makes the `connect(2)` fail with `EPERM`.
const DENY: i32 = 0;

/// `connect(2)` redirects.
#[btf_map]
static UNIX_REWRITE: HashMap<UnixRewriteKey, SunPathBuf, 1024> = HashMap::new();

/// Leading fields of the kernel's `struct bpf_sock_addr_kern`. The verifier checks each load against the kernel's own BTF, so a layout that moved is refused at load time.
#[repr(C)]
struct SockAddrKern {
    sk: *mut c_void,
    uaddr: *const u8,
    tmp_reg: u64,
    t_ctx: *mut c_void,
    uaddrlen: u32,
}

unsafe extern "C" {
    /// Kernel function: the `struct bpf_sock_addr_kern` behind the program context.
    fn bpf_cast_to_kern_ctx(ctx: *mut bpf_sock_addr) -> *mut SockAddrKern;
    /// Kernel function (6.7 and later): replaces the `AF_UNIX` destination of a `connect(2)`.
    fn bpf_sock_addr_set_sun_path(sa_kern: *mut SockAddrKern, path: *const u8, len: u32) -> i32;
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "cgroup/connect_unix")]
pub extern "C" fn sb_connect_unix(ctx: *mut bpf_sock_addr) -> i32 {
    unsafe {
        let sa_kern = bpf_cast_to_kern_ctx(ctx);
        let mut key = MaybeUninit::<UnixRewriteKey>::uninit();
        let key = key.as_mut_ptr();
        (*key).cgroup_id = bpf_get_current_cgroup_id();
        let name = addr_of_mut!((*key).sun_path);
        if !sun_path::read_sun_path(name, (*sa_kern).uaddr, (*sa_kern).uaddrlen) {
            return ALLOW;
        }
        let Some(target) = UNIX_REWRITE.get_ptr(&*key) else {
            return ALLOW;
        };
        let len = (*target).len;
        if len == 0 || len > SUN_PATH_LEN as u32 {
            return DENY;
        }
        // A redirect that cannot be applied must not reach whatever listens on the original name.
        if bpf_sock_addr_set_sun_path(sa_kern, (*target).path.as_ptr(), len) != 0 {
            return DENY;
        }
        ALLOW
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[used]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
