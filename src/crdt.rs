//! Causal LWW-Element-Set CRDT synchronizing `ListenerState` endpoints across partitions.

use std::collections::BTreeMap;

use crate::ebpf_model::SockStorageTracker;
use fabric_schema::identity::{EntityId, HostId};
use fabric_traits::ListenerState;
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrdtListenerRecord {
    pub clock: CrdtClock,
    pub state: ListenerState,
    pub tombstone: bool,
}

/// Convergent, commutative, associative, idempotent `EndpointCrdt` map.
#[derive(Debug, Default, Clone)]
pub struct EndpointCrdt {
    entries: BTreeMap<(EntityId, String), CrdtListenerRecord>,
}

impl EndpointCrdt {
    pub fn apply_local(
        &mut self,
        host_id: HostId,
        seq: u64,
        state: ListenerState,
        tombstone: bool,
    ) {
        let ep_key = SockStorageTracker::endpoint_key(&state.endpoint);
        let key = (state.entity_id, ep_key);
        let incoming = CrdtListenerRecord {
            clock: CrdtClock { seq, host_id },
            state,
            tombstone,
        };
        match self.entries.get_mut(&key) {
            Some(existing) if existing.clock >= incoming.clock => {}
            Some(existing) => *existing = incoming,
            None => {
                self.entries.insert(key, incoming);
            }
        }
    }

    /// Commutatively & idempotently merge remote replica state.
    pub fn merge(&mut self, remote: &Self) {
        for (key, rec) in &remote.entries {
            match self.entries.get_mut(key) {
                Some(existing) if existing.clock >= rec.clock => {}
                Some(existing) => *existing = rec.clone(),
                None => {
                    self.entries.insert(key.clone(), rec.clone());
                }
            }
        }
    }

    /// Query active (non-tombstoned, `listen_refcount > 0`) endpoints for `entity_id`.
    pub fn live_endpoints(&self, entity_id: EntityId) -> Vec<ListenerState> {
        self.entries
            .iter()
            .filter_map(|((eid, _), rec)| {
                if *eid == entity_id && !rec.tombstone && rec.state.listen_refcount > 0 {
                    Some(rec.state.clone())
                } else {
                    None
                }
            })
            .collect()
    }

    /// Deterministic BLAKE3 state digest verifying replica convergence after partition heals.
    pub fn convergence_digest(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"fabric/sockbridge_crdt/v1");
        for ((eid, ep_key), rec) in &self.entries {
            h.update(&eid.0);
            h.update(ep_key.as_bytes());
            h.update(&rec.clock.seq.to_le_bytes());
            h.update(&rec.clock.host_id.0);
            h.update(&[u8::from(rec.tombstone)]);
            h.update(&rec.state.listen_refcount.to_le_bytes());
        }
        *h.finalize().as_bytes()
    }
}
