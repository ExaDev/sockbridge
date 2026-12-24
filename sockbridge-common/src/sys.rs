//! The two `bpf(2)` calls behind a `cgroup/connect_unix` program, which `aya` has no attach type for.

use std::ffi::CStr;
use std::io;
use std::os::fd::{AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd};
use std::string::String;
use std::vec::Vec;

/// `enum bpf_attach_type` value of `BPF_CGROUP_UNIX_CONNECT` (Linux 6.7 and later).
pub const BPF_CGROUP_UNIX_CONNECT: u32 = 49;

const BPF_PROG_LOAD: libc::c_int = 5;
const BPF_LINK_CREATE: libc::c_int = 28;
const BPF_PROG_TYPE_CGROUP_SOCK_ADDR: u32 = 18;
const VERIFIER_LOG_LEN: usize = 1 << 20;

/// One `struct bpf_insn` in the byte order of the BPF target.
pub type RawInsn = [u8; 8];

/// Leading fields of the `BPF_PROG_LOAD` member of `union bpf_attr`; the kernel zero-fills the rest.
#[repr(C)]
struct ProgLoadAttr {
    prog_type: u32,
    insn_cnt: u32,
    insns: u64,
    license: u64,
    log_level: u32,
    log_size: u32,
    log_buf: u64,
    kern_version: u32,
    prog_flags: u32,
    prog_name: [u8; 16],
    prog_ifindex: u32,
    expected_attach_type: u32,
}

/// Leading fields of the `BPF_LINK_CREATE` member of `union bpf_attr`.
#[repr(C)]
struct LinkCreateAttr {
    prog_fd: u32,
    target_fd: u32,
    attach_type: u32,
    flags: u32,
}

const _: () = {
    assert!(size_of::<ProgLoadAttr>() == 72);
    assert!(size_of::<LinkCreateAttr>() == 16);
};

/// A refused `BPF_PROG_LOAD`.
#[derive(Debug)]
pub struct ProgLoadError {
    /// What the system call returned.
    pub source: io::Error,
    /// What the verifier wrote; empty when it never ran.
    pub verifier_log: String,
}

/// # Safety
///
/// `T` is the `#[repr(C)]` prefix of the `union bpf_attr` member that `cmd` reads, without padding, and every address in `attr` stays valid for the length the kernel uses it with until the call returns.
unsafe fn bpf<T>(cmd: libc::c_int, attr: &mut T) -> io::Result<OwnedFd> {
    // SAFETY: the kernel reads `size_of::<T>()` bytes from a live reference, and the caller vouches for the addresses inside.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            cmd,
            std::ptr::from_mut(attr),
            size_of::<T>() as libc::c_uint,
        )
    };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: both commands used here return a new file descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(ret as libc::c_int) })
}

/// Loads `insns` as a `BPF_PROG_TYPE_CGROUP_SOCK_ADDR` program named `name` for `attach_type`.
///
/// # Errors
///
/// [`ProgLoadError`] when the kernel refuses the program, with the log of a second attempt that asks the verifier for one.
///
/// # Panics
///
/// Panics when `name` has more than 15 bytes, the limit of `BPF_OBJ_NAME_LEN`.
pub fn load_sock_addr_program(
    name: &str,
    insns: &[RawInsn],
    license: &CStr,
    attach_type: u32,
) -> Result<OwnedFd, ProgLoadError> {
    let mut prog_name = [0; 16];
    assert!(name.len() < prog_name.len(), "program name {name} too long");
    prog_name[..name.len()].copy_from_slice(name.as_bytes());
    let mut log = Vec::new();
    let load = |log: &mut Vec<u8>| {
        let mut attr = ProgLoadAttr {
            prog_type: BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            insn_cnt: insns.len() as u32,
            insns: insns.as_ptr() as u64,
            license: license.as_ptr() as u64,
            log_level: u32::from(!log.is_empty()),
            log_size: log.len() as u32,
            log_buf: if log.is_empty() {
                0
            } else {
                log.as_mut_ptr() as u64
            },
            kern_version: 0,
            prog_flags: 0,
            prog_name,
            prog_ifindex: 0,
            expected_attach_type: attach_type,
        };
        // SAFETY: the attribute matches `BPF_PROG_LOAD`, and the instructions, the licence and the log outlive the call at the lengths given.
        unsafe { bpf(BPF_PROG_LOAD, &mut attr) }
    };
    if let Ok(fd) = load(&mut log) {
        return Ok(fd);
    }
    log.resize(VERIFIER_LOG_LEN, 0);
    load(&mut log).map_err(|source| ProgLoadError {
        source,
        verifier_log: CStr::from_bytes_until_nul(&log)
            .map(|text| text.to_string_lossy().into_owned())
            .unwrap_or_default(),
    })
}

/// Attaches `program` to the cgroup directory open as `cgroup`. Closing the returned link detaches it.
///
/// # Errors
///
/// The error of `BPF_LINK_CREATE`, for example `EINVAL` when the program was loaded for another attach type.
pub fn attach_to_cgroup(
    program: BorrowedFd<'_>,
    cgroup: BorrowedFd<'_>,
    attach_type: u32,
) -> io::Result<OwnedFd> {
    let mut attr = LinkCreateAttr {
        prog_fd: program.as_raw_fd() as u32,
        target_fd: cgroup.as_raw_fd() as u32,
        attach_type,
        flags: 0,
    };
    // SAFETY: the attribute matches `BPF_LINK_CREATE` and holds no address.
    unsafe { bpf(BPF_LINK_CREATE, &mut attr) }
}
