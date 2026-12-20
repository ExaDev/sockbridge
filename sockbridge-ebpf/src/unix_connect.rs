#![no_std]
#![no_main]
//! `cgroup/connect_unix` program: redirects an `AF_UNIX` `connect(2)` (for example a `waypipe`
//! display socket) with `bpf_sock_addr_set_sun_path`.
//!
//! It lives in its own object because the `aya` 0.16 loader rejects the `cgroup/connect_unix`
//! section (kernel attach type `BPF_CGROUP_UNIX_CONNECT`), so bundling it would make the whole
//! `sockbridge-ebpf` object unloadable.

use aya_ebpf::{
    bindings::bpf_sock_addr, btf_maps::HashMap, helpers::generated::bpf_get_current_cgroup_id,
    macros::btf_map,
};
use sockbridge_common::{SunPathBuf, SUN_PATH_LEN};

const AF_UNIX: u32 = 1;

/// `connect(2)` redirects: `cgroup id -> sun_path`.
#[btf_map]
static UNIX_REWRITE: HashMap<u64, SunPathBuf, 1024> = HashMap::new();

unsafe extern "C" {
    /// Kernel kfunc (6.7+): rewrites the `AF_UNIX` destination of a `connect(2)`.
    #[link_name = "bpf_sock_addr_set_sun_path"]
    fn bpf_sock_addr_set_sun_path(ctx: *mut bpf_sock_addr, path: *const u8, len: u32) -> i32;
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "cgroup/connect_unix")]
pub extern "C" fn sb_connect_unix(ctx: *mut bpf_sock_addr) -> i32 {
    unsafe {
        let addr = ctx;
        if (*addr).user_family != AF_UNIX {
            return 1;
        }
        if let Some(target) = UNIX_REWRITE.get_ptr(&bpf_get_current_cgroup_id()) {
            let len = (*target).len;
            if len > 0 && (len as usize) <= SUN_PATH_LEN {
                let _ = bpf_sock_addr_set_sun_path(addr, (*target).path.as_ptr(), len);
            }
        }
    }
    1
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[used]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
