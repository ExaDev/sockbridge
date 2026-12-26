//! Bind conflict enforcement (`lsm/socket_bind` primary vs 4-socket sentinels) covering:
//! - Dual-stack IPv6 `::` (`IPV6_V6ONLY = 0` blocks `0.0.0.0`/`127.0.0.1` vs `v6only = 1` separation)
//! - Ephemeral `port = 0` allocation
//! - `SO_REUSEPORT`, which two binds of one address share only when both set it
//! - `LoopbackScope::{Isolated, MeshShared}` enforcement

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use fabric_schema::identity::EntityId;
use fabric_traits::{EndpointTuple, FabricError, FabricResult, LoopbackScope};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Enforcement backend used for cross-container/local port conflict exclusion (`-EADDRINUSE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BindEnforcementMode {
    /// Primary: `BPF_PROG_TYPE_LSM` `lsm/socket_bind` (`CONFIG_BPF_LSM=y`, `lsm=...,bpf`).
    BpfLsmSocketBind,
    /// Fallback when BPF LSM is unavailable: 4 sentinels (`SO_REUSEADDR=0, SO_REUSEPORT=0`)
    /// held across `127.0.0.1`, `::1`, `0.0.0.0`, and `::`.
    FourSocketSentinel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SentinelConfigError {
    #[error("4-socket sentinel requires SO_REUSEADDR=0 and SO_REUSEPORT=0")]
    SentinelSocketOptionUnsafe,
}

/// Active sentinel quadruple validating `SO_REUSEADDR=0, SO_REUSEPORT=0` per reserved port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FourSocketSentinelBinding {
    pub port: u16,
    pub so_reuseaddr: bool,
    pub so_reuseport: bool,
}

impl FourSocketSentinelBinding {
    pub fn new(
        port: u16,
        so_reuseaddr: bool,
        so_reuseport: bool,
    ) -> Result<Self, SentinelConfigError> {
        if so_reuseaddr || so_reuseport {
            return Err(SentinelConfigError::SentinelSocketOptionUnsafe);
        }
        Ok(Self {
            port,
            so_reuseaddr,
            so_reuseport,
        })
    }

    pub const fn guarded_addrs(&self) -> [IpAddr; 4] {
        [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        ]
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ActiveBind {
    entity_id: EntityId,
    tuple: EndpointTuple,
    so_reuseport: bool,
    scope: LoopbackScope,
}

/// Enforces `lsm/socket_bind` / 4-sentinel `-EADDRINUSE` exclusion, dual-stack `::` `v6only`,
/// ephemeral `port=0` assignment, and `LoopbackScope` boundaries.
#[derive(Debug)]
pub struct BindConflictEnforcer {
    mode: BindEnforcementMode,
    next_ephemeral_port: u16,
    binds: Vec<ActiveBind>,
    /// Listeners in [`LoopbackScope::MeshShared`] on other hosts, with their `SO_REUSEPORT`.
    replicated: Vec<(EndpointTuple, bool)>,
    sentinels: BTreeMap<(String, u16), FourSocketSentinelBinding>,
}

impl BindConflictEnforcer {
    pub fn new(mode: BindEnforcementMode) -> Self {
        Self {
            mode,
            next_ephemeral_port: 32768,
            binds: Vec::new(),
            replicated: Vec::new(),
            sentinels: BTreeMap::new(),
        }
    }

    pub const fn mode(&self) -> BindEnforcementMode {
        self.mode
    }

    /// Evaluate and reserve a local or mesh-shared socket bind, allocating `port = 0` when requested.
    pub fn try_bind(
        &mut self,
        entity_id: EntityId,
        tuple: EndpointTuple,
        so_reuseport: bool,
        scope: LoopbackScope,
    ) -> FabricResult<EndpointTuple> {
        let resolved = match tuple {
            EndpointTuple::Ip {
                ip,
                port,
                protocol,
                v6only,
            } => {
                let actual_port = if port == 0 {
                    self.allocate_port()?
                } else {
                    port
                };
                EndpointTuple::Ip {
                    ip,
                    port: actual_port,
                    protocol,
                    v6only,
                }
            }
            unix @ EndpointTuple::Unix { .. } => unix,
        };

        for existing in &self.binds {
            // Isolated containers do not collide with foreign entities unless both share host mesh!
            let same_scope_domain = match (existing.scope, scope) {
                (LoopbackScope::Isolated, LoopbackScope::Isolated) => {
                    existing.entity_id == entity_id
                }
                (LoopbackScope::MeshShared, LoopbackScope::MeshShared) => true,
                _ => existing.entity_id == entity_id,
            };
            if !same_scope_domain {
                continue;
            }

            if endpoints_conflict(
                (&existing.tuple, existing.so_reuseport),
                (&resolved, so_reuseport),
            ) {
                return Err(FabricError::AddrInUse(format!(
                    "-EADDRINUSE ({:?}): {:?} conflicts with {:?}",
                    self.mode, resolved, existing.tuple
                )));
            }
        }

        if scope == LoopbackScope::MeshShared {
            if let Some((held, _)) = self.replicated.iter().find(|(endpoint, reuseport)| {
                endpoints_conflict((endpoint, *reuseport), (&resolved, so_reuseport))
            }) {
                return Err(FabricError::AddrInUse(format!(
                    "-EADDRINUSE ({:?}): {resolved:?} conflicts with {held:?} on another host",
                    self.mode
                )));
            }
        }

        self.hold(entity_id, resolved.clone(), so_reuseport, scope)?;
        Ok(resolved)
    }

    /// Records a bind that the kernel has already accepted, without asking whether it conflicts.
    pub(crate) fn hold(
        &mut self,
        entity_id: EntityId,
        tuple: EndpointTuple,
        so_reuseport: bool,
        scope: LoopbackScope,
    ) -> FabricResult<()> {
        if self.mode == BindEnforcementMode::FourSocketSentinel {
            if let EndpointTuple::Ip { port, protocol, .. } = &tuple {
                let sentinel = FourSocketSentinelBinding::new(*port, false, false)
                    .map_err(|e| FabricError::InvalidState(e.to_string()))?;
                self.sentinels.insert((protocol.clone(), *port), sentinel);
            }
        }

        self.binds.push(ActiveBind {
            entity_id,
            tuple,
            so_reuseport,
            scope,
        });
        Ok(())
    }

    /// Replaces the listeners known to be held on other hosts, which later binds in [`LoopbackScope::MeshShared`] must not conflict with. Binds that are held already stay.
    pub fn set_replicated(&mut self, listeners: Vec<(EndpointTuple, bool)>) {
        self.replicated = listeners;
    }

    pub fn release_bind(&mut self, entity_id: EntityId, tuple: &EndpointTuple) {
        self.binds
            .retain(|b| !(b.entity_id == entity_id && &b.tuple == tuple));
    }

    fn allocate_port(&mut self) -> FabricResult<u16> {
        for _ in 0..20_000 {
            let candidate = self.next_ephemeral_port;
            self.next_ephemeral_port = if self.next_ephemeral_port >= 60_999 {
                32768
            } else {
                self.next_ephemeral_port + 1
            };
            let held = self.binds.iter().map(|bind| &bind.tuple);
            let replicated = self.replicated.iter().map(|(endpoint, _)| endpoint);
            let occupied = held.chain(replicated).any(|endpoint| match endpoint {
                EndpointTuple::Ip { port, .. } => *port == candidate,
                EndpointTuple::Unix { .. } => false,
            });
            if !occupied {
                return Ok(candidate);
            }
        }
        Err(FabricError::AddrInUse(
            "ephemeral port space exhausted".into(),
        ))
    }

    pub fn active_sentinel_addrs(&self, protocol: &str, port: u16) -> Option<[IpAddr; 4]> {
        self.sentinels
            .get(&(protocol.to_string(), port))
            .map(FourSocketSentinelBinding::guarded_addrs)
    }
}

/// Whether two endpoints cannot be bound at once: they overlap and do not both set `SO_REUSEPORT`, which means nothing on an `AF_UNIX` socket.
fn endpoints_conflict(
    (a, a_reuseport): (&EndpointTuple, bool),
    (b, b_reuseport): (&EndpointTuple, bool),
) -> bool {
    let shared = a_reuseport && b_reuseport && matches!(a, EndpointTuple::Ip { .. });
    !shared && a.overlaps(b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sockbridge_common::BoundAddr;

    /// The kernel refuses a bind by [`BoundAddr::conflicts_with`], and the replicas of a session settle one by [`EndpointTuple::overlaps`].
    #[test]
    fn userspace_and_the_kernel_agree_on_which_binds_conflict() {
        let addrs = [
            "0.0.0.0",
            "127.0.0.1",
            "127.0.0.2",
            "::",
            "::1",
            "::2",
            "::ffff:0.0.0.0",
            "::ffff:127.0.0.1",
        ];
        let binds: Vec<(IpAddr, bool, bool)> = addrs
            .iter()
            .flat_map(|addr| {
                [false, true].into_iter().flat_map(move |v6only| {
                    [false, true].map(|reuseport| (addr.parse().unwrap(), v6only, reuseport))
                })
            })
            .collect();
        for a in &binds {
            for b in &binds {
                let kernel =
                    BoundAddr::new(a.0, a.1, a.2).conflicts_with(&BoundAddr::new(b.0, b.1, b.2));
                let [first, second] = [a, b].map(|(ip, v6only, _)| EndpointTuple::Ip {
                    ip: *ip,
                    port: 80,
                    protocol: "tcp".into(),
                    v6only: *v6only,
                });
                assert_eq!(
                    endpoints_conflict((&first, a.2), (&second, b.2)),
                    kernel,
                    "{a:?} {b:?}"
                );
            }
        }
    }
}
