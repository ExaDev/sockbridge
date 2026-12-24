//! When a `bind(2)` conflicts with one already held, as decided alike by the `sb_socket_bind` program and by userspace.

use core::net::IpAddr;

/// `sa_family` of an IPv4 socket on Linux.
pub const AF_INET: u8 = 2;
/// `sa_family` of an IPv6 socket on Linux.
pub const AF_INET6: u8 = 10;

/// Reservations one port of one protocol can hold.
pub const RESERVED_BINDS_PER_PORT: usize = 16;

/// [`ReservedBind::owner`] of a listener that no local cgroup holds, such as one on another host. No cgroup has this id.
pub const OWNER_ELSEWHERE: u64 = 0;

/// Address and options of a bound socket, without its port and protocol.
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct BoundAddr {
    /// Network-order address bytes as they lie in memory; an IPv4 address fills the first four.
    addr: [u64; 2],
    /// [`AF_INET`] or [`AF_INET6`]. An IPv4-mapped IPv6 address counts as IPv4, because it takes the IPv4 port.
    family: u8,
    v6only: u8,
    so_reuseport: u8,
    pad: [u8; 5],
}

impl BoundAddr {
    /// An IPv4 address given as its four network-order bytes read as one word.
    #[inline(always)]
    pub const fn v4(addr: u32, so_reuseport: bool) -> Self {
        Self {
            addr: [addr as u64, 0],
            family: AF_INET,
            v6only: 0,
            so_reuseport: so_reuseport as u8,
            pad: [0; 5],
        }
    }

    /// An IPv6 address given as its sixteen network-order bytes read as two words.
    #[inline(always)]
    pub const fn v6(addr: [u64; 2], v6only: bool, so_reuseport: bool) -> Self {
        let [_, _, _, _, b4, b5, b6, b7] = addr[1].to_ne_bytes();
        let [m0, m1, m2, m3, ..] = addr[1].to_ne_bytes();
        if addr[0] == 0 && u32::from_be_bytes([m0, m1, m2, m3]) == 0xffff {
            return Self::v4(u32::from_ne_bytes([b4, b5, b6, b7]), so_reuseport);
        }
        Self {
            addr,
            family: AF_INET6,
            v6only: v6only as u8,
            so_reuseport: so_reuseport as u8,
            pad: [0; 5],
        }
    }

    /// `v6only` has no meaning for an IPv4 address and is ignored there.
    pub const fn new(ip: IpAddr, v6only: bool, so_reuseport: bool) -> Self {
        match ip {
            IpAddr::V4(ip) => Self::v4(u32::from_ne_bytes(ip.octets()), so_reuseport),
            IpAddr::V6(ip) => {
                let [a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p] = ip.octets();
                let addr = [
                    u64::from_ne_bytes([a, b, c, d, e, f, g, h]),
                    u64::from_ne_bytes([i, j, k, l, m, n, o, p]),
                ];
                Self::v6(addr, v6only, so_reuseport)
            }
        }
    }

    #[inline(always)]
    const fn is_wildcard(&self) -> bool {
        self.addr[0] | self.addr[1] == 0
    }

    /// Whether a packet can match both addresses: they are equal, one is the wildcard of their common family, or one is a dual-stack `::` and the other IPv4.
    #[inline(always)]
    pub const fn overlaps(&self, other: &Self) -> bool {
        if self.family == other.family {
            let equal = (self.addr[0] ^ other.addr[0]) | (self.addr[1] ^ other.addr[1]) == 0;
            return equal || self.is_wildcard() || other.is_wildcard();
        }
        let v6 = if self.family == AF_INET6 { self } else { other };
        v6.is_wildcard() && v6.v6only == 0
    }

    /// Whether the two cannot be bound to one port at once: they overlap and do not both set `SO_REUSEPORT`.
    #[inline(always)]
    pub const fn conflicts_with(&self, other: &Self) -> bool {
        self.overlaps(other) && (self.so_reuseport == 0 || other.so_reuseport == 0)
    }
}

/// Key of the `RESERVED_BINDS` map.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BindKey {
    /// Host-order port.
    port: u16,
    /// [`crate::PROTO_TCP`] or [`crate::PROTO_UDP`].
    proto: u8,
    pad: u8,
}

impl BindKey {
    #[inline(always)]
    pub const fn new(proto: u8, port: u16) -> Self {
        Self {
            port,
            proto,
            pad: 0,
        }
    }
}

/// One address that only `owner` may bind.
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct ReservedBind {
    /// Id of the cgroup that may bind the address, or [`OWNER_ELSEWHERE`].
    pub owner: u64,
    pub bound: BoundAddr,
}

/// Value of the `RESERVED_BINDS` map: every reservation of one port and protocol.
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct ReservedBinds {
    len: u32,
    pad: u32,
    binds: [ReservedBind; RESERVED_BINDS_PER_PORT],
}

impl ReservedBinds {
    /// Whether a process in the cgroup `cgroup` must not bind `bound`.
    #[inline(always)]
    pub fn blocks(&self, cgroup: u64, bound: &BoundAddr) -> bool {
        let mut index = 0;
        while index < RESERVED_BINDS_PER_PORT && (index as u32) < self.len {
            let reserved = &self.binds[index];
            if reserved.owner != cgroup && reserved.bound.conflicts_with(bound) {
                return true;
            }
            index += 1;
        }
        false
    }

    pub fn as_slice(&self) -> &[ReservedBind] {
        &self.binds[..self.len as usize]
    }

    /// Adds `bind` unless it is there already. Returns false when [`RESERVED_BINDS_PER_PORT`] others are.
    pub fn insert(&mut self, bind: ReservedBind) -> bool {
        if self.as_slice().contains(&bind) {
            return true;
        }
        let Some(slot) = self.binds.get_mut(self.len as usize) else {
            return false;
        };
        *slot = bind;
        self.len += 1;
        true
    }

    /// Removes `bind`. Returns false when it is not there.
    pub fn remove(&mut self, bind: &ReservedBind) -> bool {
        let Some(index) = self.as_slice().iter().position(|held| held == bind) else {
            return false;
        };
        let last = self.len as usize - 1;
        self.binds[index] = self.binds[last];
        self.binds[last] = ReservedBind::default();
        self.len -= 1;
        true
    }
}

const _: () = {
    assert!(size_of::<BoundAddr>() == 24);
    assert!(size_of::<BindKey>() == 4);
    assert!(size_of::<ReservedBinds>() == 8 + 32 * RESERVED_BINDS_PER_PORT);
};

#[cfg(test)]
mod tests {
    use super::*;

    fn bound(ip: &str, v6only: bool, so_reuseport: bool) -> BoundAddr {
        BoundAddr::new(ip.parse().unwrap(), v6only, so_reuseport)
    }

    #[test]
    fn addresses_overlap_by_family_wildcard_and_v6only() {
        for (a, a_v6only, b, b_v6only, expected) in [
            ("127.0.0.1", false, "127.0.0.1", false, true),
            ("127.0.0.1", false, "127.0.0.2", false, false),
            ("127.0.0.1", false, "0.0.0.0", false, true),
            ("::1", false, "::1", true, true),
            ("::1", false, "2001:db8::1", false, false),
            ("::1", false, "::", true, true),
            ("::", true, "::", false, true),
            ("127.0.0.1", false, "::", false, true),
            ("0.0.0.0", false, "::", false, true),
            ("127.0.0.1", false, "::", true, false),
            ("0.0.0.0", false, "::", true, false),
            ("127.0.0.1", false, "::1", false, false),
            ("0.0.0.0", false, "::1", false, false),
            ("127.0.0.1", false, "::ffff:127.0.0.1", false, true),
            ("127.0.0.2", false, "::ffff:127.0.0.1", false, false),
            ("127.0.0.1", false, "::ffff:0.0.0.0", false, true),
            ("::", true, "::ffff:127.0.0.1", false, false),
            ("::1", false, "::ffff:0.0.0.0", false, false),
        ] {
            let (left, right) = (bound(a, a_v6only, false), bound(b, b_v6only, false));
            assert_eq!(left.overlaps(&right), expected, "{a} and {b}");
            assert_eq!(right.overlaps(&left), expected, "{b} and {a}");
        }
    }

    #[test]
    fn only_a_mutual_so_reuseport_shares_an_address() {
        for (a, b, expected) in [
            (false, false, true),
            (true, false, true),
            (false, true, true),
            (true, true, false),
        ] {
            let (left, right) = (bound("0.0.0.0", false, a), bound("127.0.0.1", false, b));
            assert_eq!(left.conflicts_with(&right), expected);
        }
    }

    #[test]
    fn a_reservation_blocks_everyone_but_its_owner() {
        let mut binds = ReservedBinds::default();
        let loopback = bound("127.0.0.1", false, false);
        let held = ReservedBind {
            owner: 7,
            bound: loopback,
        };
        assert!(binds.insert(held));
        assert!(!binds.blocks(7, &loopback));
        assert!(binds.blocks(8, &loopback));
        assert!(!binds.blocks(8, &bound("127.0.0.2", false, false)));

        let elsewhere = ReservedBind {
            owner: OWNER_ELSEWHERE,
            bound: loopback,
        };
        assert!(binds.insert(elsewhere));
        assert!(binds.blocks(7, &loopback));

        assert!(binds.remove(&elsewhere));
        assert!(!binds.blocks(7, &loopback));
        assert!(binds.remove(&held));
        assert!(!binds.remove(&held));
        assert_eq!(binds, ReservedBinds::default());
    }

    #[test]
    fn a_full_port_refuses_another_reservation() {
        let mut binds = ReservedBinds::default();
        let nth = |owner| ReservedBind {
            owner,
            bound: bound("127.0.0.1", false, true),
        };
        for owner in 1..=RESERVED_BINDS_PER_PORT as u64 {
            assert!(binds.insert(nth(owner)));
        }
        assert!(binds.insert(nth(1)), "it is held already");
        assert!(!binds.insert(nth(RESERVED_BINDS_PER_PORT as u64 + 1)));
        assert_eq!(binds.as_slice().len(), RESERVED_BINDS_PER_PORT);
    }
}
