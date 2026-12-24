//! Causal LWW-Element-Set CRDT of the session's listeners, and the listener that each address converges on when several hosts bound it.

use std::collections::BTreeMap;

use crate::conflict::endpoints_conflict;
use crate::ebpf_model::SockStorageTracker;
use fabric_schema::identity::{EntityId, HostId, MemberId};
use fabric_traits::{EndpointTuple, ListenerState, LoopbackScope};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrdtClock {
    pub seq: u64,
    pub host_id: HostId,
}

impl Ord for CrdtClock {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.seq
            .cmp(&other.seq)
            .then_with(|| self.host_id.cmp(&other.host_id))
    }
}

impl PartialOrd for CrdtClock {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// One listener as the member that holds it last described it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrdtListenerRecord {
    pub clock: CrdtClock,
    /// Member on whose host the socket is bound.
    pub member_id: MemberId,
    pub so_reuseport: bool,
    pub state: ListenerState,
    pub tombstone: bool,
}

impl CrdtListenerRecord {
    fn key(&self) -> ListenerKey {
        (
            self.state.entity_id,
            SockStorageTracker::endpoint_key(&self.state.endpoint),
            self.member_id,
        )
    }

    pub(crate) fn is_live(&self) -> bool {
        !self.tombstone && self.state.listen_refcount > 0
    }

    fn conflicts_with(&self, other: &Self) -> bool {
        endpoints_conflict(
            (&self.state.endpoint, self.so_reuseport),
            (&other.state.endpoint, other.so_reuseport),
        )
    }
}

/// Only the member in the key writes the record, so members that bind one address keep a record each.
type ListenerKey = (EntityId, String, MemberId);

/// Two hosts bound one address before their replicas converged.
///
/// `winner` keeps the session-wide route. `loser` stays bound but no connection is routed to it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindConflict {
    pub winner: BoundListener,
    pub loser: BoundListener,
}

/// Names a listener of the session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundListener {
    pub member_id: MemberId,
    pub host_id: HostId,
    pub entity_id: EntityId,
    pub endpoint: EndpointTuple,
}

impl From<&CrdtListenerRecord> for BoundListener {
    fn from(record: &CrdtListenerRecord) -> Self {
        Self {
            member_id: record.member_id,
            host_id: record.clock.host_id,
            entity_id: record.state.entity_id,
            endpoint: record.state.endpoint.clone(),
        }
    }
}

/// Outcome of comparing every live listener of a replica. Equal replicas give equal outcomes.
#[derive(Debug, Default)]
pub(crate) struct Convergence<'a> {
    pub(crate) routed: Vec<&'a CrdtListenerRecord>,
    /// Losers with the listener each one lost to.
    pub(crate) unrouted: Vec<(&'a CrdtListenerRecord, &'a CrdtListenerRecord)>,
}

/// Convergent, commutative, associative, idempotent `EndpointCrdt` map.
#[derive(Debug, Default, Clone)]
pub struct EndpointCrdt {
    entries: BTreeMap<ListenerKey, CrdtListenerRecord>,
}

impl EndpointCrdt {
    /// Takes `record` unless a record of the same listener is as new or newer.
    pub fn apply(&mut self, record: CrdtListenerRecord) {
        let key = record.key();
        if self
            .entries
            .get(&key)
            .is_none_or(|existing| existing.clock < record.clock)
        {
            self.entries.insert(key, record);
        }
    }

    /// Commutatively & idempotently merge remote replica state.
    pub fn merge(&mut self, remote: &Self) {
        for record in remote.entries.values() {
            self.apply(record.clone());
        }
    }

    /// Highest sequence number in the replica, which the next local write must exceed.
    pub(crate) fn latest_seq(&self) -> u64 {
        self.entries
            .values()
            .map(|record| record.clock.seq)
            .max()
            .unwrap_or(0)
    }

    pub(crate) fn live(&self) -> impl Iterator<Item = &CrdtListenerRecord> {
        self.entries.values().filter(|record| record.is_live())
    }

    /// Query active (non-tombstoned, `listen_refcount > 0`) endpoints for `entity_id`.
    pub fn live_endpoints(&self, entity_id: EntityId) -> Vec<ListenerState> {
        self.live()
            .filter(|record| record.state.entity_id == entity_id)
            .map(|record| record.state.clone())
            .collect()
    }

    /// Gives each contested address to its listener with the lowest `member_id`.
    ///
    /// A listener loses only to one that itself has the route: when `127.0.0.1` beats `0.0.0.0`, a third listener on `127.0.0.2` is routed, although `0.0.0.0` has a lower `member_id` than it. Listeners in [`LoopbackScope::Isolated`] are private to their entity, so they never contest an address.
    pub(crate) fn converge(&self) -> Convergence<'_> {
        let mut live: Vec<_> = self.live().collect();
        // The map order, which the stable sort keeps within a member, is the same in every replica.
        live.sort_by_key(|record| record.member_id);
        let mut outcome = Convergence::default();
        for record in live {
            let winner = match record.state.loopback_scope {
                LoopbackScope::Isolated => None,
                LoopbackScope::MeshShared => outcome.routed.iter().copied().find(|routed| {
                    routed.state.loopback_scope == LoopbackScope::MeshShared
                        && routed.conflicts_with(record)
                }),
            };
            match winner {
                Some(winner) => outcome.unrouted.push((record, winner)),
                None => outcome.routed.push(record),
            }
        }
        outcome
    }

    /// Every listener that lost its address to one on another host, with that one.
    pub fn bind_conflicts(&self) -> Vec<BindConflict> {
        self.converge()
            .unrouted
            .into_iter()
            .map(|(loser, winner)| BindConflict {
                winner: winner.into(),
                loser: loser.into(),
            })
            .collect()
    }

    /// Listeners that receive the session's connections, in ascending order of `member_id`.
    pub fn routed_listeners(&self) -> Vec<BoundListener> {
        self.converge()
            .routed
            .into_iter()
            .map(BoundListener::from)
            .collect()
    }

    /// Deterministic BLAKE3 state digest verifying replica convergence after partition heals.
    pub fn convergence_digest(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"fabric/sockbridge_crdt/v2");
        for ((eid, ep_key, member_id), rec) in &self.entries {
            h.update(&eid.0);
            h.update(ep_key.as_bytes());
            h.update(&member_id.0);
            h.update(&rec.clock.seq.to_le_bytes());
            h.update(&rec.clock.host_id.0);
            h.update(&[u8::from(rec.tombstone), u8::from(rec.so_reuseport)]);
            h.update(&rec.state.listen_refcount.to_le_bytes());
        }
        *h.finalize().as_bytes()
    }
}
