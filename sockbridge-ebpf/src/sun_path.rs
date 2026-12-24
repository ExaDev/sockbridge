//! Reads the `AF_UNIX` name of a kernel socket address in the canonical form of [`SunPathBuf`].

use core::{
    ffi::c_void,
    ptr::{read_volatile, write_volatile},
};

use aya_ebpf::helpers::{
    bpf_probe_read_kernel,
    generated::{bpf_probe_read_kernel as read_kernel, bpf_probe_read_kernel_str as read_str},
};
use sockbridge_common::{SunPathBuf, SUN_PATH_LEN};

/// `offsetof(struct sockaddr_un, sun_path)`.
const SUN_PATH_OFFSET: u64 = 2;

/// Zeroes `buf` with inline stores. `SunPathBuf::EMPTY` would compile to a call of `memset`, a function that the loader of `sb_connect_unix` does not link.
#[inline(always)]
unsafe fn clear(buf: *mut SunPathBuf) {
    let words = buf.cast::<u32>();
    let mut index = 0;
    while index < size_of::<SunPathBuf>() / size_of::<u32>() {
        write_volatile(words.add(index), 0);
        index += 1;
    }
}

/// Fills `buf` from the `struct sockaddr_un` of `address_len` bytes at `address`. Returns false, with `buf` cleared, for an address without a name or one the kernel would refuse.
///
/// Bytes past `address_len` are leftovers of the kernel's stack, so neither branch reads them.
#[inline(always)]
pub unsafe fn read_sun_path(buf: *mut SunPathBuf, address: *const u8, address_len: u32) -> bool {
    clear(buf);
    if u64::from(address_len) <= SUN_PATH_OFFSET {
        return false;
    }
    // The volatile round trip stops LLVM from folding the two bounds into one comparison of another register, after which the verifier no longer knows that `len` is bounded.
    let mut slot = u64::from(address_len) - SUN_PATH_OFFSET;
    write_volatile(&mut slot, slot);
    let len = read_volatile(&slot);
    if len > SUN_PATH_LEN as u64 {
        return false;
    }
    let sun_path = address.add(SUN_PATH_OFFSET as usize);
    let Ok(first) = bpf_probe_read_kernel(sun_path) else {
        return false;
    };
    let copied = if first == 0 {
        if read_kernel(buf.cast::<c_void>(), len as u32, sun_path.cast::<c_void>()) != 0 {
            return false;
        }
        len as u32
    } else {
        // The size counts the NUL the helper appends. For a name that fills `path` that NUL lands in `len`, which is written below.
        let with_nul = read_str(
            buf.cast::<c_void>(),
            (len + 1) as u32,
            sun_path.cast::<c_void>(),
        );
        if with_nul <= 0 {
            return false;
        }
        with_nul as u32 - 1
    };
    (*buf).len = copied;
    true
}
