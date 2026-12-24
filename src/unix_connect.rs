//! Links, loads and attaches the `cgroup/connect_unix` program, which `aya` cannot: it has no attach type for `BPF_CGROUP_UNIX_CONNECT`.

use std::ffi::CString;
use std::fs::File;
use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd, RawFd};

use aya::maps::{HashMap, Map, MapData, MapError};
use aya::{Btf, BtfError};
use aya_obj::btf::BtfKind;
use aya_obj::generated::bpf_map_type::BPF_MAP_TYPE_HASH;
use object::{Object as _, ObjectSection as _, ObjectSymbol as _, RelocationFlags};
use sockbridge_common::sys::{
    attach_to_cgroup, load_sock_addr_program, RawInsn, BPF_CGROUP_UNIX_CONNECT,
};
use sockbridge_common::{SunPathBuf, UnixRewriteKey};
use thiserror::Error;

const PROGRAM: &str = "sb_connect_unix";
const SECTION: &str = "cgroup/connect_unix";
const REWRITE_MAP: &str = "UNIX_REWRITE";
/// Capacity of [`REWRITE_MAP`], as declared by the program.
const REWRITE_MAX_ENTRIES: u32 = 1024;

const OP_LD_IMM64: u8 = 0x18;
const OP_CALL: u8 = 0x85;
/// `src_reg` of an `ld_imm64` whose immediate is a map file descriptor.
const PSEUDO_MAP_FD: u8 = 1;
/// `src_reg` of a call whose immediate is the BTF id of a kernel function.
const PSEUDO_KFUNC_CALL: u8 = 2;

/// Failure linking, loading or attaching the program.
#[derive(Debug, Error)]
pub enum UnixConnectError {
    #[error("parsing the object: {0}")]
    Object(#[from] object::Error),
    #[error("the object has no section {0}")]
    MissingSection(&'static str),
    #[error("cannot link instruction {insn} against symbol {symbol}")]
    Unlinkable { insn: usize, symbol: String },
    /// The running kernel predates the function, which came with Linux 6.7.
    #[error("the kernel has no function {0}")]
    MissingKernelFunction(String),
    #[error("kernel BTF: {0}")]
    Btf(BtfError),
    #[error("map {REWRITE_MAP}: {0}")]
    Map(#[from] MapError),
    #[error("loading {PROGRAM}: {source}\n{verifier_log}")]
    Load {
        source: std::io::Error,
        verifier_log: String,
    },
    #[error("attaching {PROGRAM}: {0}")]
    Attach(std::io::Error),
}

/// Program text whose map reference and kernel function calls are resolved.
struct Linked {
    insns: Vec<RawInsn>,
    license: CString,
}

/// Resolves every relocation of [`SECTION`]: [`REWRITE_MAP`] to `map_fd`, and each undefined symbol to the BTF id `kernel_function` gives for it. Any other reference is refused, so a program that starts to call a compiler intrinsic fails here instead of at the verifier.
fn link(
    object: &[u8],
    map_fd: RawFd,
    mut kernel_function: impl FnMut(&str) -> Result<u32, UnixConnectError>,
) -> Result<Linked, UnixConnectError> {
    let file = object::File::parse(object)?;
    let section = |name| {
        file.section_by_name(name)
            .ok_or(UnixConnectError::MissingSection(name))
    };
    let program = section(SECTION)?;
    let license = CString::from_vec_with_nul(section("license")?.data()?.to_vec())
        .map_err(|_| UnixConnectError::MissingSection("license"))?;
    let (chunks, _) = program.data()?.as_chunks::<8>();
    let mut insns: Vec<RawInsn> = chunks.to_vec();
    for (offset, relocation) in program.relocations() {
        let index = offset as usize / size_of::<RawInsn>();
        let symbol = match relocation.target() {
            object::RelocationTarget::Symbol(symbol) => Some(file.symbol_by_index(symbol)?),
            _ => None,
        };
        let name = match &symbol {
            Some(symbol) => symbol.name()?,
            None => "",
        };
        let undefined = symbol.as_ref().is_some_and(|s| s.is_undefined());
        let unlinkable = || UnixConnectError::Unlinkable {
            insn: index,
            symbol: name.to_owned(),
        };
        let insn = insns.get_mut(index).ok_or_else(unlinkable)?;
        let (source, immediate) = match (relocation.flags(), insn[0]) {
            (
                RelocationFlags::Elf {
                    r_type: object::elf::R_BPF_64_64,
                },
                OP_LD_IMM64,
            ) if name == REWRITE_MAP => (PSEUDO_MAP_FD, map_fd as u32),
            (
                RelocationFlags::Elf {
                    r_type: object::elf::R_BPF_64_32,
                },
                OP_CALL,
            ) if undefined => (PSEUDO_KFUNC_CALL, kernel_function(name)?),
            _ => return Err(unlinkable()),
        };
        // `dst_reg` is the low half of the second byte and `src_reg` the high half.
        insn[1] = (insn[1] & 0x0f) | (source << 4);
        insn[4..].copy_from_slice(&immediate.to_le_bytes());
    }
    Ok(Linked { insns, license })
}

/// The attached program and its redirects. Dropping it detaches the program.
pub(crate) struct UnixConnect {
    rewrites: HashMap<MapData, UnixRewriteKey, SunPathBuf>,
    _link: OwnedFd,
}

impl UnixConnect {
    /// Loads the program of `object` and attaches it to the cgroup directory open as `cgroup`.
    pub(crate) fn attach(
        object: &[u8],
        btf: &Btf,
        cgroup: &File,
    ) -> Result<Self, UnixConnectError> {
        let definition = aya_obj::Map::new_from_params(
            BPF_MAP_TYPE_HASH as u32,
            size_of::<UnixRewriteKey>() as u32,
            size_of::<SunPathBuf>() as u32,
            REWRITE_MAX_ENTRIES,
            0,
        );
        let map = MapData::create(definition, REWRITE_MAP, None)?;
        let linked = link(object, map.fd().as_fd().as_raw_fd(), |name| {
            btf.id_by_type_name_kind(name, BtfKind::Func)
                .map_err(|error| match error {
                    BtfError::UnknownBtfTypeName { type_name } => {
                        UnixConnectError::MissingKernelFunction(type_name)
                    }
                    other => UnixConnectError::Btf(other),
                })
        })?;
        let program = load_sock_addr_program(
            PROGRAM,
            &linked.insns,
            &linked.license,
            BPF_CGROUP_UNIX_CONNECT,
        )
        .map_err(|error| UnixConnectError::Load {
            source: error.source,
            verifier_log: error.verifier_log,
        })?;
        // The link keeps the program loaded.
        let link = attach_to_cgroup(program.as_fd(), cgroup.as_fd(), BPF_CGROUP_UNIX_CONNECT)
            .map_err(UnixConnectError::Attach)?;
        Ok(Self {
            rewrites: HashMap::try_from(Map::HashMap(map))?,
            _link: link,
        })
    }

    pub(crate) fn redirect(
        &mut self,
        from: &UnixRewriteKey,
        to: &SunPathBuf,
    ) -> Result<(), UnixConnectError> {
        Ok(self.rewrites.insert(from, to, 0)?)
    }

    pub(crate) fn remove(&mut self, from: &UnixRewriteKey) -> Result<(), UnixConnectError> {
        Ok(self.rewrites.remove(from)?)
    }
}

#[cfg(all(test, feature = "ebpf"))]
mod tests {
    use super::{link, UnixConnectError, OP_CALL, OP_LD_IMM64};
    use crate::bpf_loader::SOCKBRIDGE_UNIX_CONNECT_BYTES;

    #[test]
    fn every_reference_of_the_built_program_is_linked() {
        let mut called = Vec::new();
        let linked = link(SOCKBRIDGE_UNIX_CONNECT_BYTES, 7, |name| {
            called.push(name.to_owned());
            Ok(1000 + called.len() as u32)
        })
        .unwrap();
        assert_eq!(
            called,
            ["bpf_cast_to_kern_ctx", "bpf_sock_addr_set_sun_path"]
        );
        let immediate = |insn: &[u8; 8]| u32::from_le_bytes([insn[4], insn[5], insn[6], insn[7]]);
        let kernel_calls: Vec<u32> = linked
            .insns
            .iter()
            .filter(|insn| insn[0] == OP_CALL && insn[1] >> 4 == 2)
            .map(immediate)
            .collect();
        assert_eq!(kernel_calls, [1001, 1002]);
        let maps: Vec<u32> = linked
            .insns
            .iter()
            .filter(|insn| insn[0] == OP_LD_IMM64 && insn[1] >> 4 == 1)
            .map(immediate)
            .collect();
        assert_eq!(maps, [7]);
        assert_eq!(linked.license.as_bytes(), b"Dual MIT/GPL");
    }

    #[test]
    fn a_kernel_without_the_function_is_named_in_the_error() {
        let error = link(SOCKBRIDGE_UNIX_CONNECT_BYTES, 7, |name| {
            Err(UnixConnectError::MissingKernelFunction(name.to_owned()))
        });
        assert!(matches!(
            error,
            Err(UnixConnectError::MissingKernelFunction(name)) if name == "bpf_cast_to_kern_ctx"
        ));
    }
}
