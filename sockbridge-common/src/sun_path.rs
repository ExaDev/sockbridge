//! The one encoding of `sockaddr_un.sun_path` that the BPF programs and userspace compare byte for byte.

/// `sizeof(sockaddr_un.sun_path)`.
pub const SUN_PATH_LEN: usize = 108;

/// A `sun_path` in canonical form: a pathname stops before its terminating NUL, an abstract name starts with NUL and keeps its exact length, and every byte past `len` is zero.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SunPathBuf {
    /// Zero-padded `sun_path` bytes.
    pub path: [u8; SUN_PATH_LEN],
    /// Number of meaningful bytes in `path`.
    pub len: u32,
}

impl SunPathBuf {
    /// No name at all, as in an unbound socket.
    pub const EMPTY: Self = Self {
        path: [0; SUN_PATH_LEN],
        len: 0,
    };

    /// Canonical form of the `sun_path` bytes of a socket address. `None` when `bytes` is empty or longer than [`SUN_PATH_LEN`].
    pub fn new(bytes: &[u8]) -> Option<Self> {
        let name = match bytes {
            [] => return None,
            [0, ..] => bytes,
            _ => bytes.split(|byte| *byte == 0).next()?,
        };
        let mut buf = Self::EMPTY;
        buf.path.get_mut(..name.len())?.copy_from_slice(name);
        buf.len = name.len() as u32;
        Some(buf)
    }

    /// The meaningful bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.path[..self.len as usize]
    }
}

/// Key of the `UNIX_REWRITE` map: a name as one cgroup connects to it.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct UnixRewriteKey {
    /// Cgroup id of the connecting process.
    pub cgroup_id: u64,
    /// Name passed to `connect(2)`.
    pub sun_path: SunPathBuf,
}

const _: () = {
    assert!(size_of::<SunPathBuf>() == 112);
    assert!(size_of::<UnixRewriteKey>() == 120);
};

#[cfg(test)]
mod tests {
    use super::{SunPathBuf, SUN_PATH_LEN};

    #[test]
    fn a_pathname_is_the_same_with_and_without_its_terminator() {
        let bare = SunPathBuf::new(b"/tmp/x").unwrap();
        assert_eq!(SunPathBuf::new(b"/tmp/x\0"), Some(bare));
        assert_eq!(SunPathBuf::new(b"/tmp/x\0stale bytes"), Some(bare));
        assert_eq!(bare.as_bytes(), b"/tmp/x");
    }

    #[test]
    fn an_abstract_name_keeps_every_byte() {
        let name = SunPathBuf::new(b"\0a\0b\0").unwrap();
        assert_eq!(name.as_bytes(), b"\0a\0b\0");
        assert_ne!(Some(name), SunPathBuf::new(b"\0a\0b"));
    }

    #[test]
    fn names_outside_the_field_are_refused() {
        assert_eq!(SunPathBuf::new(b""), None);
        assert!(SunPathBuf::new(&[b'a'; SUN_PATH_LEN]).is_some());
        assert_eq!(SunPathBuf::new(&[b'a'; SUN_PATH_LEN + 1]), None);
    }
}
