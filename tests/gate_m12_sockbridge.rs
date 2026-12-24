//! Gate M12-1 (`ExaDev/sockbridge#4`) verification suite:
//! - Cross-OS bind / `-EADDRINUSE` 4-sentinel conflict matrix (model + real `socket2` OS sockets)
//! - `AF_UNIX` & `waypipe` cross-OS forwarding validation (Linux 108B & macOS 104B limits + live relay)
//! - Pure-Rust `aya-ebpf` ELF64 structural validation (`sockbridge-ebpf` & `sockbridge-unix-connect`)
//! - `#[ignore]` live Linux kernel BPF load/attach/enforcement test gated by `FABRIC_LIVE_BPF=1`

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use fabric_schema::identity::EntityId;
use fabric_traits::{EndpointTuple, FabricError, LoopbackScope};
use sockbridge::{BindConflictEnforcer, BindEnforcementMode, FourSocketSentinelBinding};

fn entity(b: u8) -> EntityId {
    EntityId([b; 32])
}

#[test]
fn gate_m12_four_sentinel_model_conflict_matrix() {
    assert!(FourSocketSentinelBinding::new(8080, true, false).is_err());
    assert!(FourSocketSentinelBinding::new(8080, false, true).is_err());
    assert!(FourSocketSentinelBinding::new(8080, true, true).is_err());

    let sentinel = FourSocketSentinelBinding::new(8080, false, false).unwrap();
    assert_eq!(
        sentinel.guarded_addrs(),
        [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        ]
    );

    let e1 = entity(0x01);
    let e2 = entity(0x02);
    for mode in [
        BindEnforcementMode::BpfLsmSocketBind,
        BindEnforcementMode::FourSocketSentinel,
    ] {
        let mut enf = BindConflictEnforcer::new(mode);
        let all4 = [
            (IpAddr::V4(Ipv4Addr::LOCALHOST), false),
            (IpAddr::V6(Ipv6Addr::LOCALHOST), true),
            (IpAddr::V4(Ipv4Addr::UNSPECIFIED), false),
            (IpAddr::V6(Ipv6Addr::UNSPECIFIED), false),
        ];

        // Dual-stack `::` (v6only=false) blocks every address in the 4-sentinel set.
        let base = enf
            .try_bind(
                e1,
                EndpointTuple::Ip {
                    ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                    port: 0,
                    protocol: "tcp".into(),
                    v6only: false,
                },
                false,
                LoopbackScope::MeshShared,
            )
            .unwrap();
        let port = match base {
            EndpointTuple::Ip { port, .. } => port,
            _ => unreachable!(),
        };
        assert_ne!(port, 0);

        for (ip, v6only) in all4 {
            let err = enf
                .try_bind(
                    e2,
                    EndpointTuple::Ip {
                        ip,
                        port,
                        protocol: "tcp".into(),
                        v6only,
                    },
                    false,
                    LoopbackScope::MeshShared,
                )
                .unwrap_err();
            assert!(
                matches!(err, FabricError::AddrInUse(_)),
                "expected AddrInUse for {ip}:{port} (v6only={v6only}) under {mode:?}, got {err:?}"
            );
        }

        enf.release_bind(e1, &base);

        // `::` with v6only=true allows independent `0.0.0.0` bind while blocking `::1`.
        let v6_only = EndpointTuple::Ip {
            ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            port: port + 1,
            protocol: "tcp".into(),
            v6only: true,
        };
        enf.try_bind(e1, v6_only, false, LoopbackScope::MeshShared)
            .unwrap();
        assert!(matches!(
            enf.try_bind(
                e2,
                EndpointTuple::Ip {
                    ip: IpAddr::V6(Ipv6Addr::LOCALHOST),
                    port: port + 1,
                    protocol: "tcp".into(),
                    v6only: true,
                },
                false,
                LoopbackScope::MeshShared,
            ),
            Err(FabricError::AddrInUse(_))
        ));
        enf.try_bind(
            e2,
            EndpointTuple::Ip {
                ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                port: port + 1,
                protocol: "tcp".into(),
                v6only: false,
            },
            false,
            LoopbackScope::MeshShared,
        )
        .unwrap();

        // UDP conflict on `0.0.0.0` blocks `127.0.0.1` on the same port.
        enf.try_bind(
            e1,
            EndpointTuple::Ip {
                ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                port: port + 2,
                protocol: "udp".into(),
                v6only: false,
            },
            false,
            LoopbackScope::MeshShared,
        )
        .unwrap();
        assert!(matches!(
            enf.try_bind(
                e2,
                EndpointTuple::Ip {
                    ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    port: port + 2,
                    protocol: "udp".into(),
                    v6only: false,
                },
                false,
                LoopbackScope::MeshShared,
            ),
            Err(FabricError::AddrInUse(_))
        ));
    }
}

/// Real sockets: `SO_REUSEPORT` and the standard library's `AF_UNIX` types do not exist on Windows, whose bind conflict rules also differ from the POSIX ones asserted here.
#[cfg(unix)]
mod unix_tests {
    use std::io::{ErrorKind, Read, Write};
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::thread;

    use fabric_schema::identity::{HostId, MemberId};
    use fabric_traits::{FabricError, LoopbackScope};
    use sockbridge::{
        BindEnforcementMode, LocalRouteTableSync, SockbridgeController, UnixBind, UnixSocketKind,
        WaypipeError, WaypipePlan, WaypipeRole,
    };
    use socket2::{Domain, Protocol, Socket, Type};

    use super::entity;

    /// Host ids are in the reverse order of the member ids, so that a mix-up of the two shows.
    fn host(b: u8) -> HostId {
        HostId([!b; 32])
    }

    fn bind_tcp_strict(addr: SocketAddr, v6only: Option<bool>) -> std::io::Result<Socket> {
        let domain = if addr.is_ipv6() {
            Domain::IPV6
        } else {
            Domain::IPV4
        };
        let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
        sock.set_reuse_address(false)?;
        sock.set_reuse_port(false)?;
        if let Some(only_v6) = v6only {
            sock.set_only_v6(only_v6)?;
        }
        sock.bind(&addr.into())?;
        sock.listen(16)?;
        Ok(sock)
    }

    fn bind_udp_strict(addr: SocketAddr, v6only: Option<bool>) -> std::io::Result<Socket> {
        let domain = if addr.is_ipv6() {
            Domain::IPV6
        } else {
            Domain::IPV4
        };
        let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        sock.set_reuse_address(false)?;
        sock.set_reuse_port(false)?;
        if let Some(only_v6) = v6only {
            sock.set_only_v6(only_v6)?;
        }
        sock.bind(&addr.into())?;
        Ok(sock)
    }

    fn ipv6_unavailable(err: &std::io::Error) -> bool {
        matches!(
            err.kind(),
            ErrorKind::AddrNotAvailable | ErrorKind::Unsupported
        ) || matches!(err.raw_os_error(), Some(97 | 47 | 99 | 49))
    }

    #[test]
    fn gate_m12_real_os_four_sentinel_tcp_udp_conflict_matrix() {
        // 1. Ephemeral port=0 on 127.0.0.1 blocks duplicate 127.0.0.1 and 0.0.0.0 binds.
        let s_v4 = bind_tcp_strict(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), None).unwrap();
        let p_v4 = s_v4.local_addr().unwrap().as_socket().unwrap().port();
        assert_ne!(p_v4, 0);
        assert_eq!(
            bind_tcp_strict(SocketAddr::from((Ipv4Addr::LOCALHOST, p_v4)), None)
                .unwrap_err()
                .kind(),
            ErrorKind::AddrInUse
        );
        assert_eq!(
            bind_tcp_strict(SocketAddr::from((Ipv4Addr::UNSPECIFIED, p_v4)), None)
                .unwrap_err()
                .kind(),
            ErrorKind::AddrInUse
        );
        drop(s_v4);

        // 2. Wildcard 0.0.0.0 blocks 127.0.0.1.
        let s_any4 = bind_tcp_strict(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)), None).unwrap();
        let p_any4 = s_any4.local_addr().unwrap().as_socket().unwrap().port();
        assert_eq!(
            bind_tcp_strict(SocketAddr::from((Ipv4Addr::LOCALHOST, p_any4)), None)
                .unwrap_err()
                .kind(),
            ErrorKind::AddrInUse
        );
        drop(s_any4);

        // 3. Real OS UDP conflict matrix on 0.0.0.0 vs 127.0.0.1.
        let u_any4 = bind_udp_strict(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)), None).unwrap();
        let p_udp = u_any4.local_addr().unwrap().as_socket().unwrap().port();
        assert_eq!(
            bind_udp_strict(SocketAddr::from((Ipv4Addr::LOCALHOST, p_udp)), None)
                .unwrap_err()
                .kind(),
            ErrorKind::AddrInUse
        );
        drop(u_any4);

        // 4. IPv6 ::1, dual-stack :: (v6only=0), and v6only=1 isolation against 0.0.0.0.
        let s_lo6 = match bind_tcp_strict(SocketAddr::from((Ipv6Addr::LOCALHOST, 0)), Some(true)) {
            Ok(s) => s,
            Err(err) if ipv6_unavailable(&err) => {
                eprintln!("skipping IPv6 OS sentinel assertions (IPv6 unavailable: {err})");
                return;
            }
            Err(err) => panic!("unexpected ::1 bind failure: {err}"),
        };
        let p_lo6 = s_lo6.local_addr().unwrap().as_socket().unwrap().port();
        assert_eq!(
            bind_tcp_strict(SocketAddr::from((Ipv6Addr::LOCALHOST, p_lo6)), Some(true))
                .unwrap_err()
                .kind(),
            ErrorKind::AddrInUse
        );
        assert_eq!(
            bind_tcp_strict(SocketAddr::from((Ipv6Addr::UNSPECIFIED, p_lo6)), Some(true))
                .unwrap_err()
                .kind(),
            ErrorKind::AddrInUse
        );
        drop(s_lo6);

        // Dual-stack `::` with v6only=0 blocks 127.0.0.1, 0.0.0.0, and ::1.
        let s_dual =
            bind_tcp_strict(SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)), Some(false)).unwrap();
        let p_dual = s_dual.local_addr().unwrap().as_socket().unwrap().port();
        for (addr, v6only) in [
            (SocketAddr::from((Ipv4Addr::LOCALHOST, p_dual)), None),
            (SocketAddr::from((Ipv4Addr::UNSPECIFIED, p_dual)), None),
            (SocketAddr::from((Ipv6Addr::LOCALHOST, p_dual)), Some(true)),
        ] {
            assert_eq!(
                bind_tcp_strict(addr, v6only).unwrap_err().kind(),
                ErrorKind::AddrInUse,
                "expected AddrInUse for {addr} against dual-stack [::]:{p_dual} (v6only=0)"
            );
        }
        drop(s_dual);

        // `::` with v6only=1 blocks `::1` while permitting an independent `0.0.0.0` bind.
        let s_v6 =
            bind_tcp_strict(SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)), Some(true)).unwrap();
        let p_v6 = s_v6.local_addr().unwrap().as_socket().unwrap().port();
        assert_eq!(
            bind_tcp_strict(SocketAddr::from((Ipv6Addr::LOCALHOST, p_v6)), Some(true))
                .unwrap_err()
                .kind(),
            ErrorKind::AddrInUse
        );
        let _s_v4_coexist =
            bind_tcp_strict(SocketAddr::from((Ipv4Addr::UNSPECIFIED, p_v6)), None).unwrap();
    }

    #[tokio::test]
    async fn gate_m12_waypipe_plan_validation_and_live_af_unix_relay() {
        // Reject empty, NUL, self-redirect, Linux >= 108B, macOS host >= 104B, macOS abstract.
        assert!(matches!(
            WaypipePlan::new(WaypipeRole::Client, "", "/run/wp.sock", false),
            Err(WaypipeError::EmptyPath { field: "guest" })
        ));
        assert!(matches!(
            WaypipePlan::new(WaypipeRole::Client, "/tmp/w\0bad", "/run/wp.sock", false),
            Err(WaypipeError::InteriorNul { field: "guest" })
        ));
        assert!(matches!(
            WaypipePlan::new(WaypipeRole::Client, "/tmp/w", "/tmp/w", false),
            Err(WaypipeError::SelfRedirect(_))
        ));
        let long_linux = format!("/{}", "a".repeat(107));
        assert!(matches!(
            WaypipePlan::new(WaypipeRole::Client, "/tmp/w", long_linux, false),
            Err(WaypipeError::PathTooLong {
                field: "bridge",
                len: 108,
                max: 107
            })
        ));
        let long_macos = format!("/{}", "m".repeat(103));
        let base_plan =
            WaypipePlan::new(WaypipeRole::Server, "/tmp/wayland-0", "/run/wp.sock", false)
                .unwrap()
                .with_disable_gpu(true);
        assert!(matches!(
            base_plan.clone().with_host_socket(long_macos.clone(), true),
            Err(WaypipeError::PathTooLong {
                field: "host",
                len: 104,
                max: 103
            })
        ));
        // Same 104-byte path is valid on a Linux host (limit 107 pathname chars).
        assert!(base_plan
            .clone()
            .with_host_socket(long_macos, false)
            .is_ok());
        assert!(matches!(
            base_plan.clone().with_host_socket("\0fabric-display", true),
            Err(WaypipeError::UnsupportedAbstractOnHost(_))
        ));

        // Valid Linux abstract-namespace encoding matches sockbridge-common::SunPathBuf.
        let abs_plan =
            WaypipePlan::new(WaypipeRole::Client, "wayland-guest", "fabric-wp-0", true).unwrap();
        let bpf_abs = abs_plan.to_bpf_sun_path_buf().unwrap();
        assert_eq!(bpf_abs.path[0], 0);
        assert_eq!(&bpf_abs.path[1..bpf_abs.len as usize], b"fabric-wp-0");

        // Valid macOS-host plan + controller registration + argv check.
        let tmp = tempfile::tempdir().unwrap();
        let host_sock = tmp.path().join("host.sock");
        let bridge_sock = tmp.path().join("bridge.sock");
        let plan = WaypipePlan::new(
            WaypipeRole::Client,
            "/tmp/wayland-0",
            bridge_sock.to_str().unwrap(),
            false,
        )
        .unwrap()
        .with_host_socket(host_sock.to_str().unwrap(), cfg!(target_os = "macos"))
        .unwrap()
        .with_disable_gpu(true);

        let bpf_buf = plan.to_bpf_sun_path_buf().unwrap();
        assert_eq!(
            &bpf_buf.path[..bpf_buf.len as usize],
            bridge_sock.to_str().unwrap().as_bytes()
        );
        assert_eq!(
            plan.waypipe_args(),
            vec![
                "--socket".to_string(),
                bridge_sock.to_str().unwrap().to_string(),
                "--no-gpu".to_string(),
                "client".to_string(),
            ]
        );

        let ctrl = SockbridgeController::new(
            host(7),
            MemberId([7; 32]),
            LocalRouteTableSync::default(),
            BindEnforcementMode::FourSocketSentinel,
        );
        assert_eq!(
            plan.bind_and_register(&ctrl, 77, entity(0x42), LoopbackScope::MeshShared)
                .await
                .unwrap(),
            0,
            "a bound stream socket refuses connections until it listens"
        );
        assert_eq!(ctrl.listen_unix_socket(77).await.unwrap(), 1);
        let rewritten = ctrl.rewrite_unix_connect_path("/tmp/wayland-0");
        assert_eq!(rewritten, bridge_sock.to_str().unwrap());

        // Duplicate AF_UNIX bind on the same path fails with AddrInUse.
        assert!(matches!(
            ctrl.bind_unix_socket(
                UnixBind {
                    sock_cookie: 78,
                    entity_id: entity(0x43),
                    sun_path: "/tmp/wayland-0",
                    abstract_ns: false,
                    kind: UnixSocketKind::Stream,
                    scope: LoopbackScope::MeshShared,
                },
                None,
            )
            .await,
            Err(FabricError::AddrInUse(_))
        ));

        // Real AF_UNIX bidirectional relay from rewritten bridge path to host display socket.
        let host_listener = UnixListener::bind(&host_sock).unwrap();
        let bridge_listener = UnixListener::bind(&rewritten).unwrap();

        let host_thread = thread::spawn(move || {
            let (mut conn, _) = host_listener.accept().unwrap();
            let mut buf = [0u8; 64];
            let n = conn.read(&mut buf).unwrap();
            conn.write_all(&buf[..n]).unwrap();
        });

        let relay_target = host_sock.clone();
        let relay_thread = thread::spawn(move || {
            let (mut client, _) = bridge_listener.accept().unwrap();
            let mut upstream = UnixStream::connect(relay_target).unwrap();
            let mut buf = [0u8; 64];
            let n = client.read(&mut buf).unwrap();
            upstream.write_all(&buf[..n]).unwrap();
            let m = upstream.read(&mut buf).unwrap();
            client.write_all(&buf[..m]).unwrap();
        });

        let mut guest = UnixStream::connect(&rewritten).unwrap();
        guest.write_all(b"waypipe-wl-display-ping").unwrap();
        let mut reply = [0u8; 64];
        let got = guest.read(&mut reply).unwrap();
        assert_eq!(&reply[..got], b"waypipe-wl-display-ping");

        relay_thread.join().unwrap();
        host_thread.join().unwrap();
    }
}

#[cfg(all(feature = "ebpf", target_os = "linux"))]
mod ebpf_tests {
    use std::collections::BTreeMap;
    use std::ffi::CStr;
    use std::fs;
    use std::io::ErrorKind;
    use std::net::{Ipv4Addr, SocketAddr, TcpListener};
    use std::os::linux::net::SocketAddrExt as _;
    use std::os::unix::net::{SocketAddr as UnixSocketAddr, UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output};
    use std::time::{SystemTime, UNIX_EPOCH};

    use fabric_traits::EndpointTuple;
    use sockbridge::bpf_loader::{
        bpf_lsm_active, BindOwner, BpfLoaderError, BpfObjects, SockbridgeBpf, UnixBpfEvent,
        SOCKBRIDGE_EBPF_BYTES, SOCKBRIDGE_UNIX_CONNECT_BYTES,
    };
    use sockbridge::{
        BindEnforcementMode, LoopbackBridge, PeerDialer, RouteError, UnixSocketKind, WaypipePlan,
        WaypipeRole,
    };

    struct ParsedElf {
        e_type: u16,
        e_machine: u16,
        sections: Vec<(String, Vec<u8>)>,
        symbols: Vec<String>,
    }

    fn read_u16_le(bytes: &[u8], off: usize) -> u16 {
        u16::from_le_bytes([bytes[off], bytes[off + 1]])
    }

    fn read_u32_le(bytes: &[u8], off: usize) -> u32 {
        u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
    }

    fn read_u64_le(bytes: &[u8], off: usize) -> u64 {
        u64::from_le_bytes([
            bytes[off],
            bytes[off + 1],
            bytes[off + 2],
            bytes[off + 3],
            bytes[off + 4],
            bytes[off + 5],
            bytes[off + 6],
            bytes[off + 7],
        ])
    }

    fn cstr_at(table: &[u8], off: usize) -> String {
        CStr::from_bytes_until_nul(&table[off..])
            .unwrap()
            .to_string_lossy()
            .into_owned()
    }

    fn parse_bpf_elf(bytes: &[u8]) -> ParsedElf {
        assert!(bytes.len() >= 64, "ELF shorter than 64-byte header");
        assert_eq!(&bytes[0..4], b"\x7fELF", "bad ELF magic");
        assert_eq!(bytes[4], 2, "expected ELFCLASS64");
        assert_eq!(bytes[5], 1, "expected ELFDATA2LSB");

        let e_type = read_u16_le(bytes, 16);
        let e_machine = read_u16_le(bytes, 18);
        let e_shoff = read_u64_le(bytes, 40) as usize;
        let e_shentsize = read_u16_le(bytes, 58) as usize;
        let e_shnum = read_u16_le(bytes, 60) as usize;
        let e_shstrndx = read_u16_le(bytes, 62) as usize;
        assert!(e_shentsize >= 64, "unexpected section header size");

        let sh_slice = |idx: usize| -> &[u8] {
            let start = e_shoff + idx * e_shentsize;
            &bytes[start..start + e_shentsize]
        };
        let shstr_hdr = sh_slice(e_shstrndx);
        let shstr_off = read_u64_le(shstr_hdr, 24) as usize;
        let shstr_sz = read_u64_le(shstr_hdr, 32) as usize;
        let shstrtab = &bytes[shstr_off..shstr_off + shstr_sz];

        let mut sections = Vec::with_capacity(e_shnum);
        let mut symtab_info = None;
        for idx in 0..e_shnum {
            let hdr = sh_slice(idx);
            let name_off = read_u32_le(hdr, 0) as usize;
            let sh_type = read_u32_le(hdr, 4);
            let off = read_u64_le(hdr, 24) as usize;
            let size = read_u64_le(hdr, 32) as usize;
            let link = read_u32_le(hdr, 40) as usize;
            let entsize = read_u64_le(hdr, 56) as usize;
            let name = cstr_at(shstrtab, name_off);
            let data = if sh_type == 8 || size == 0 {
                Vec::new()
            } else {
                bytes[off..off + size].to_vec()
            };
            if sh_type == 2 {
                // SHT_SYMTAB
                symtab_info = Some((off, size, link, entsize));
            }
            sections.push((name, data));
        }

        let mut symbols = Vec::new();
        if let Some((sym_off, sym_sz, str_idx, entsize)) = symtab_info {
            let str_data = &sections[str_idx].1;
            let count = sym_sz / entsize;
            for i in 0..count {
                let st_name = read_u32_le(bytes, sym_off + i * entsize) as usize;
                let sym = cstr_at(str_data, st_name);
                if !sym.is_empty() {
                    symbols.push(sym);
                }
            }
        }

        ParsedElf {
            e_type,
            e_machine,
            sections,
            symbols,
        }
    }

    fn has_section(elf: &ParsedElf, name: &str) -> bool {
        elf.sections.iter().any(|(n, _)| n == name)
    }

    fn section_data<'a>(elf: &'a ParsedElf, name: &str) -> &'a [u8] {
        elf.sections
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, d)| d.as_slice())
            .unwrap_or_else(|| panic!("missing section {name}"))
    }

    #[test]
    fn gate_m12_bpf_elf_structural_validation() {
        let main_elf = parse_bpf_elf(SOCKBRIDGE_EBPF_BYTES);
        assert_eq!(main_elf.e_type, 1, "expected ET_REL");
        assert_eq!(main_elf.e_machine, 247, "expected EM_BPF");
        assert_eq!(section_data(&main_elf, "license"), b"Dual MIT/GPL\0");
        assert!(has_section(&main_elf, ".BTF"), "missing .BTF section");
        assert!(
            has_section(&main_elf, ".maps") || has_section(&main_elf, "maps"),
            "missing BPF maps section; got {:?}",
            main_elf.sections.iter().map(|(n, _)| n).collect::<Vec<_>>()
        );
        for sec in [
            "sockops",
            "cgroup/setsockopt",
            "cgroup/post_bind4",
            "cgroup/post_bind6",
            "cgroup/sock_release",
            "lsm/socket_bind",
            "fexit/unix_bind",
            "fexit/unix_listen",
            "fentry/unix_release",
        ] {
            assert!(
                has_section(&main_elf, sec),
                "sockbridge-ebpf missing section {sec}; got {:?}",
                main_elf.sections.iter().map(|(n, _)| n).collect::<Vec<_>>()
            );
        }
        for sym in [
            "sb_sockops",
            "sb_setsockopt",
            "sb_post_bind4",
            "sb_post_bind6",
            "sb_sock_release",
            "sb_socket_bind",
            "sb_unix_bind",
            "sb_unix_listen",
            "sb_unix_release",
            "SK_STATE",
            "LISTEN_COUNT",
            "COUNTERS",
            "RESERVED_BINDS",
            "EVENTS",
        ] {
            assert!(
                main_elf.symbols.iter().any(|s| s == sym),
                "sockbridge-ebpf missing symbol {sym}"
            );
        }

        let unix_elf = parse_bpf_elf(SOCKBRIDGE_UNIX_CONNECT_BYTES);
        assert_eq!(unix_elf.e_type, 1, "expected ET_REL");
        assert_eq!(unix_elf.e_machine, 247, "expected EM_BPF");
        assert_eq!(section_data(&unix_elf, "license"), b"Dual MIT/GPL\0");
        assert!(has_section(&unix_elf, ".BTF"), "missing .BTF section");
        assert!(
            has_section(&unix_elf, ".maps") || has_section(&unix_elf, "maps"),
            "missing BPF maps section"
        );
        assert!(
            has_section(&unix_elf, "cgroup/connect_unix"),
            "sockbridge-unix-connect missing cgroup/connect_unix; got {:?}",
            unix_elf.sections.iter().map(|(n, _)| n).collect::<Vec<_>>()
        );
        for sym in [
            "sb_connect_unix",
            "UNIX_REWRITE",
            "bpf_cast_to_kern_ctx",
            "bpf_sock_addr_set_sun_path",
        ] {
            assert!(
                unix_elf.symbols.iter().any(|s| s == sym),
                "sockbridge-unix-connect missing symbol {sym}"
            );
        }
    }

    struct TempCgroup(PathBuf);

    impl TempCgroup {
        fn create() -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = PathBuf::from(format!(
                "/sys/fs/cgroup/sockbridge-m12-{}-{nanos}",
                std::process::id()
            ));
            fs::create_dir(&path)
                .unwrap_or_else(|e| panic!("failed to create temp cgroup {}: {e}", path.display()));
            Self(path)
        }
    }

    /// Names the socket that [`connect_to_the_named_socket`] connects to; a leading `@` stands for the NUL of an abstract name.
    const CONNECT_TO: &str = "SOCKBRIDGE_TEST_CONNECT_TO";

    fn socket_addr(name: &str) -> UnixSocketAddr {
        match name.strip_prefix('@') {
            Some(name) => UnixSocketAddr::from_abstract_name(name),
            None => UnixSocketAddr::from_pathname(name),
        }
        .unwrap()
    }

    /// Runs in the process that [`connects_from`] starts, never on its own.
    #[test]
    #[ignore = "helper process of the live test"]
    fn connect_to_the_named_socket() {
        if let Ok(name) = std::env::var(CONNECT_TO) {
            UnixStream::connect_addr(&socket_addr(&name)).unwrap();
        }
    }

    /// Runs the ignored test `helper` of this binary in a process that sits in `cgroup`, with `variable` set to `value`.
    fn run_in_cgroup(cgroup: &Path, helper: &str, variable: &str, value: &str) -> Output {
        run_in_cgroup_through(&[], cgroup, helper, variable, value)
    }

    /// As [`run_in_cgroup`], with the command that runs this binary prefixed with `launcher`.
    fn run_in_cgroup_through(
        launcher: &[&str],
        cgroup: &Path,
        helper: &str,
        variable: &str,
        value: &str,
    ) -> Output {
        let output = Command::new("sh")
            .args(["-c", "echo $$ > \"$0\" && exec \"$@\""])
            .arg(cgroup.join("cgroup.procs"))
            .args(launcher)
            .arg(std::env::current_exe().unwrap())
            .args(["--ignored", "--nocapture", "--exact"])
            .arg(format!("ebpf_tests::{helper}"))
            .env(variable, value)
            .output()
            .unwrap();
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("running 1 test"),
            "{helper} did not run: {output:?}"
        );
        output
    }

    /// Whether a process sitting in `cgroup` can connect to the `AF_UNIX` socket `name`.
    fn connects_from(cgroup: &Path, name: &str) -> bool {
        run_in_cgroup(cgroup, "connect_to_the_named_socket", CONNECT_TO, name)
            .status
            .success()
    }

    /// Describes the socket that [`bind_the_described_socket`] binds: protocol, address with port, `IPV6_V6ONLY` and `SO_REUSEPORT`, separated by spaces.
    const BIND: &str = "SOCKBRIDGE_TEST_BIND";
    const BIND_RESULT: &str = "bind result: ";

    /// Runs in the process that [`binds_from`] starts, never on its own.
    #[test]
    #[ignore = "helper process of the live test"]
    fn bind_the_described_socket() {
        let Ok(described) = std::env::var(BIND) else {
            return;
        };
        let fields: Vec<&str> = described.split(' ').collect();
        let [protocol, addr, v6only, reuseport] = fields[..] else {
            panic!("malformed {described}");
        };
        let addr: SocketAddr = addr.parse().unwrap();
        let kind = match protocol {
            "tcp" => socket2::Type::STREAM,
            _ => socket2::Type::DGRAM,
        };
        let socket = socket2::Socket::new(socket2::Domain::for_address(addr), kind, None).unwrap();
        if addr.is_ipv6() {
            socket.set_only_v6(v6only == "true").unwrap();
        }
        socket.set_reuse_port(reuseport == "true").unwrap();
        match socket.bind(&addr.into()) {
            Ok(()) => println!("{BIND_RESULT}bound"),
            Err(error) => println!("{BIND_RESULT}{:?}", error.kind()),
        }
    }

    /// Whether a process sitting in `cgroup` can bind the socket. Any failure other than `EADDRINUSE` panics.
    fn binds_from(
        cgroup: &Path,
        protocol: &str,
        addr: SocketAddr,
        v6only: bool,
        reuseport: bool,
    ) -> bool {
        let described = format!("{protocol} {addr} {v6only} {reuseport}");
        bind_result(&run_in_cgroup(
            cgroup,
            "bind_the_described_socket",
            BIND,
            &described,
        ))
    }

    /// Reads what [`bind_the_described_socket`] printed: whether it could bind. Any failure other than `EADDRINUSE` panics.
    fn bind_result(output: &Output) -> bool {
        let stdout = String::from_utf8_lossy(&output.stdout);
        // The test harness prints the name of the test on the same line first.
        let result = stdout
            .lines()
            .find_map(|line| Some(line.split_once(BIND_RESULT)?.1));
        match result {
            Some("bound") => true,
            Some("AddrInUse") => false,
            _ => panic!("binding: {output:?}"),
        }
    }

    /// `sb_socket_bind` refuses exactly the binds that conflict with a reservation of somebody else.
    fn check_bind_reservations(bpf: &mut SockbridgeBpf, cgroup: &TempCgroup, enforced: bool) {
        let owner = cgroup.0.join("owner");
        let other = cgroup.0.join("other");
        fs::create_dir(&owner).unwrap();
        fs::create_dir(&other).unwrap();
        let free = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        let port = free.local_addr().unwrap().port();
        drop(free);

        // Reserved address, `IPV6_V6ONLY` and `SO_REUSEPORT`; the same for the attempted bind; whether they conflict.
        for (held, held_v6only, held_reuse, attempt, v6only, reuse, conflict) in [
            ("127.0.0.1", false, false, "127.0.0.1", false, false, true),
            ("127.0.0.1", false, false, "127.0.0.2", false, false, false),
            ("127.0.0.1", false, false, "0.0.0.0", false, false, true),
            ("127.0.0.1", false, false, "::1", false, false, false),
            ("127.0.0.1", false, false, "::", false, false, true),
            ("127.0.0.1", false, false, "::", true, false, false),
            (
                "127.0.0.1",
                false,
                false,
                "::ffff:127.0.0.1",
                false,
                false,
                true,
            ),
            ("::1", false, false, "::1", false, false, true),
            ("::1", false, false, "::", true, false, true),
            ("::1", false, false, "0.0.0.0", false, false, false),
            ("::", false, false, "127.0.0.1", false, false, true),
            ("::", true, false, "127.0.0.1", false, false, false),
            ("::", true, false, "::1", false, false, true),
            ("127.0.0.1", false, true, "127.0.0.1", false, true, false),
            ("127.0.0.1", false, true, "127.0.0.1", false, false, true),
            ("127.0.0.1", false, false, "127.0.0.1", false, true, true),
        ] {
            let reserved = EndpointTuple::Ip {
                ip: held.parse().unwrap(),
                port,
                protocol: "tcp".into(),
                v6only: held_v6only,
            };
            let addr = SocketAddr::new(attempt.parse().unwrap(), port);
            let case = format!(
                "{held} ({held_v6only}, {held_reuse}) against {attempt} ({v6only}, {reuse})"
            );
            let mut check = |by: BindOwner<'_>, allowed_to_owner: bool| {
                bpf.reserve_bind(by, &reserved, held_reuse).unwrap();
                assert_eq!(
                    binds_from(&other, "tcp", addr, v6only, reuse),
                    !(conflict && enforced),
                    "{case}, reserved by {by:?}"
                );
                assert_eq!(
                    binds_from(&owner, "tcp", addr, v6only, reuse),
                    allowed_to_owner || !(conflict && enforced),
                    "{case}, reserved by {by:?}, from the owner"
                );
                assert!(
                    binds_from(&other, "udp", addr, v6only, reuse),
                    "{case}: a TCP reservation leaves UDP alone"
                );
                bpf.release_bind(by, &reserved, held_reuse).unwrap();
                assert!(
                    binds_from(&other, "tcp", addr, v6only, reuse),
                    "{case}: released"
                );
            };
            check(BindOwner::Cgroup(&owner), true);
            check(BindOwner::Elsewhere, false);
        }

        fs::remove_dir(&owner).unwrap();
        fs::remove_dir(&other).unwrap();
        eprintln!("live bind reservations verified with enforcement {enforced}");
    }

    /// `AF_UNIX` names are redirected per name and per cgroup, for pathname and abstract sockets.
    fn check_unix_redirects(bpf: &mut SockbridgeBpf, cgroup: &TempCgroup) {
        let dir = tempfile::tempdir().unwrap();
        let path = |name: &str| dir.path().join(name).to_str().unwrap().to_owned();
        let unique = format!("sockbridge-test-{}", std::process::id());
        for (guest, bridge, other, abstract_ns) in [
            (path("guest"), path("bridge"), path("other"), false),
            (
                format!("{unique}-guest"),
                format!("{unique}-bridge"),
                format!("{unique}-other"),
                true,
            ),
        ] {
            let plan = WaypipePlan::new(WaypipeRole::Client, &guest, &bridge, abstract_ns).unwrap();
            let named = |name: &str| {
                if abstract_ns {
                    format!("@{name}")
                } else {
                    name.to_owned()
                }
            };
            let listen = |name: &str| UnixListener::bind_addr(&socket_addr(&named(name))).unwrap();
            let bridge_listener = listen(&bridge);
            let other_listener = listen(&other);
            for listener in [&bridge_listener, &other_listener] {
                listener.set_nonblocking(true).unwrap();
            }
            let guest = named(&guest);

            assert!(
                !connects_from(&cgroup.0, &guest),
                "nothing is redirected yet"
            );
            bpf.redirect_unix_connect(&cgroup.0, &plan).unwrap();
            assert!(connects_from(&cgroup.0, &guest), "{guest} is redirected");
            bridge_listener
                .accept()
                .expect("the bridge must receive the redirected connection");

            assert!(connects_from(&cgroup.0, &named(&other)));
            other_listener
                .accept()
                .expect("another name must keep its own listener");
            assert_eq!(
                bridge_listener.accept().unwrap_err().kind(),
                ErrorKind::WouldBlock
            );

            let nested = cgroup.0.join("nested");
            fs::create_dir(&nested).unwrap();
            let nested_connects = connects_from(&nested, &guest);
            fs::remove_dir(&nested).unwrap();
            assert!(!nested_connects, "another cgroup must not be redirected");

            bpf.remove_unix_redirect(&cgroup.0, &plan).unwrap();
            assert!(!connects_from(&cgroup.0, &guest), "the redirect is removed");
        }
        eprintln!("live AF_UNIX redirect verified for pathname and abstract names");
    }

    impl Drop for TempCgroup {
        fn drop(&mut self) {
            let _ = fs::remove_dir(&self.0);
        }
    }

    #[test]
    #[ignore = "requires Linux root/CAP_BPF+CAP_NET_ADMIN and FABRIC_LIVE_BPF=1"]
    fn gate_m12_live_linux_bpf_load_attach_and_enforcement() {
        if std::env::var("FABRIC_LIVE_BPF").as_deref() != Ok("1") {
            eprintln!("skipping live BPF test: set FABRIC_LIVE_BPF=1");
            return;
        }

        let lsm_list = fs::read_to_string("/sys/kernel/security/lsm")
            .unwrap_or_else(|e| format!("<unreadable: {e}>"));
        let btf_present = PathBuf::from("/sys/kernel/btf/vmlinux").exists();
        let lsm_active = bpf_lsm_active();
        eprintln!(
            "live BPF environment: lsm={:?}, bpf_lsm_active={lsm_active}, btf_vmlinux={btf_present}",
            lsm_list.trim()
        );
        assert!(btf_present, "/sys/kernel/btf/vmlinux is required");

        let cgroup = TempCgroup::create();
        let mut bpf = match SockbridgeBpf::load_and_attach(BpfObjects::embedded(), &cgroup.0) {
            Ok(attached) => {
                assert!(lsm_active);
                assert_eq!(
                    attached.enforcement_mode(),
                    BindEnforcementMode::BpfLsmSocketBind
                );
                attached
            }
            Err(BpfLoaderError::BpfLsmInactive) => {
                assert!(!lsm_active);
                let attached =
                    SockbridgeBpf::load_and_attach_with_fallback(BpfObjects::embedded(), &cgroup.0)
                        .expect("attaching without the BPF LSM failed");
                assert_eq!(
                    attached.enforcement_mode(),
                    BindEnforcementMode::FourSocketSentinel
                );
                attached
            }
            Err(error) => panic!("loading and attaching: {error}"),
        };

        check_bind_reservations(&mut bpf, &cgroup, lsm_active);
        assert_eq!(bpf.established_sock_count().unwrap(), 0);

        assert!(
            bpf.unix_connect_attached(),
            "cgroup/connect_unix needs Linux 6.7 or later"
        );
        check_unix_redirects(&mut bpf, &cgroup);

        check_unix_events(&mut bpf);
        check_bridge_reservations(bpf, &cgroup, lsm_active);
    }

    /// Dialer of a bridge whose routes are never used.
    struct Unreachable;

    impl PeerDialer for Unreachable {
        type Peer = ();
        type Stream = UnixStream;

        fn dial(&self, (): &(), _: SocketAddr) -> std::io::Result<UnixStream> {
            Err(ErrorKind::HostUnreachable.into())
        }
    }

    /// The guest bridge keeps its addresses from processes in another network namespace, where only the BPF program stands in their way.
    fn check_bridge_reservations(bpf: SockbridgeBpf, cgroup: &TempCgroup, enforced: bool) {
        let own = fs::read_to_string("/proc/self/cgroup").unwrap();
        let own = Path::new("/sys/fs/cgroup").join(own.trim_end().strip_prefix("0::/").unwrap());
        let mode = bpf.enforcement_mode();
        let mut bridge = LoopbackBridge::with_dataplane(Unreachable, bpf, own.clone());
        let free = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        let addr = free.local_addr().unwrap();
        drop(free);
        let binds_in_other_namespace = || {
            let wildcard = SocketAddr::from((Ipv4Addr::UNSPECIFIED, addr.port()));
            let described = format!("tcp {wildcard} false false");
            let unshare = ["unshare", "--net"];
            let helper = "bind_the_described_socket";
            bind_result(&run_in_cgroup_through(
                &unshare, &cgroup.0, helper, BIND, &described,
            ))
        };

        assert!(binds_in_other_namespace());
        let errors = bridge.set_routes(BTreeMap::from([(addr, ())]));
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(bridge.status().routes, [addr]);
        assert_eq!(bridge.status().enforcement, Some(mode));
        assert_eq!(binds_in_other_namespace(), !enforced);

        // A reservation that is gone cannot be released, which leaves the route as it was for another attempt.
        let endpoint = EndpointTuple::Ip {
            ip: addr.ip(),
            port: addr.port(),
            protocol: "tcp".into(),
            v6only: false,
        };
        let programs = bridge.dataplane().unwrap();
        programs
            .release_bind(BindOwner::Cgroup(&own), &endpoint, false)
            .unwrap();
        let errors = bridge.set_routes(BTreeMap::new());
        assert!(
            matches!(errors[..], [RouteError { addr: failed, .. }] if failed == addr),
            "{errors:?}"
        );
        assert_eq!(bridge.status().routes, [addr]);
        let programs = bridge.dataplane().unwrap();
        programs
            .reserve_bind(BindOwner::Cgroup(&own), &endpoint, false)
            .unwrap();
        let errors = bridge.set_routes(BTreeMap::new());
        assert!(errors.is_empty(), "{errors:?}");
        assert!(binds_in_other_namespace());
        assert_eq!(
            bridge
                .dataplane()
                .unwrap()
                .established_sock_count()
                .unwrap(),
            0
        );
        eprintln!("live guest bridge reservations verified with enforcement {enforced}");
    }

    /// Every bind, successful `listen(2)` and release of an `AF_UNIX` socket is reported in order, with the kind of the socket and its exact name.
    fn check_unix_events(bpf: &mut SockbridgeBpf) {
        let dir = tempfile::tempdir().unwrap();
        bpf.drain_unix_events().unwrap();
        for (kind, ty) in [
            (UnixSocketKind::Stream, socket2::Type::STREAM),
            (UnixSocketKind::SeqPacket, socket2::Type::SEQPACKET),
            (UnixSocketKind::Datagram, socket2::Type::DGRAM),
        ] {
            let path = dir.path().join(format!("{kind:?}"));
            let path = path.to_str().unwrap();
            let name = format!("sockbridge-events-{}-{kind:?}", std::process::id());
            for (addr, sun_path) in [
                (
                    socket2::SockAddr::unix(path).unwrap(),
                    path.as_bytes().to_vec(),
                ),
                (
                    socket2::SockAddr::unix(format!("\0{name}")).unwrap(),
                    format!("\0{name}").into_bytes(),
                ),
            ] {
                let socket = socket2::Socket::new(socket2::Domain::UNIX, ty, None).unwrap();
                socket.bind(&addr).unwrap();
                let bound = bpf.drain_unix_events().unwrap();
                let sock = bound
                    .iter()
                    .find_map(|event| match event {
                        UnixBpfEvent::Bound {
                            sock,
                            kind: seen,
                            sun_path: name,
                        } if *name == sun_path => {
                            assert_eq!(*seen, kind);
                            Some(*sock)
                        }
                        _ => None,
                    })
                    .unwrap_or_else(|| panic!("no bind of {addr:?} in {bound:?}"));
                let listening = UnixBpfEvent::Listening { sock };
                assert!(!bound.contains(&listening), "bound is not listening");

                assert_eq!(
                    socket.listen(1).is_ok(),
                    kind != UnixSocketKind::Datagram,
                    "datagram sockets do not listen"
                );
                let listened = bpf.drain_unix_events().unwrap();
                assert_eq!(
                    listened.contains(&listening),
                    kind != UnixSocketKind::Datagram,
                    "{kind:?}: {listened:?}"
                );
                drop(socket);
                let released = bpf.drain_unix_events().unwrap();
                assert!(released.contains(&UnixBpfEvent::Released { sock }));
            }
        }
        eprintln!("live AF_UNIX bind, listen and release events verified");
    }
}
