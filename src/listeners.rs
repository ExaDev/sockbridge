//! The listeners of a session as this host knows them: its own, as its sockets are now, and the replica that it shares with the other hosts.

use std::collections::BTreeMap;

use fabric_schema::identity::{EntityId, HostId, MemberId};
use fabric_schema::route::{ListenerRecord, ListenerReplica};
use fabric_schema::SchemaError;
use fabric_traits::{EndpointTuple, LoopbackScope};
use serde::{Deserialize, Serialize};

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

impl From<&ListenerRecord> for BoundListener {
    fn from(record: &ListenerRecord) -> Self {
        Self {
            member_id: record.member_id,
            host_id: record.host_id,
            entity_id: record.entity_id,
            endpoint: record.endpoint.clone(),
        }
    }
}

/// Sockets of this host that listen on one endpoint for one entity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct OwnListener {
    pub(crate) so_reuseport: bool,
    pub(crate) loopback_scope: LoopbackScope,
    pub(crate) listen_refcount: u32,
}

#[derive(Debug)]
pub(crate) struct SessionListeners {
    host_id: HostId,
    member_id: MemberId,
    own: BTreeMap<(EntityId, EndpointTuple), OwnListener>,
    replica: ListenerReplica,
    /// What the route table held when it last answered.
    confirmed: ListenerReplica,
}

impl SessionListeners {
    pub(crate) fn new(host_id: HostId, member_id: MemberId) -> Self {
        Self {
            host_id,
            member_id,
            own: BTreeMap::new(),
            replica: ListenerReplica::default(),
            confirmed: ListenerReplica::default(),
        }
    }

    pub(crate) const fn replica(&self) -> &ListenerReplica {
        &self.replica
    }

    /// Takes the state of the sockets of this host on `endpoint`, of which none listens any more when the count is 0.
    pub(crate) fn set_own(
        &mut self,
        entity_id: EntityId,
        endpoint: EndpointTuple,
        own: OwnListener,
    ) -> Result<(), SchemaError> {
        if own.listen_refcount == 0 {
            self.own.remove(&(entity_id, endpoint));
        } else {
            self.own.insert((entity_id, endpoint), own);
        }
        self.describe_own()
    }

    /// Makes the replica say of this member what its sockets say. A record that it left in another replica before it started again, and one that a peer withdrew while the socket still listens, are superseded.
    fn describe_own(&mut self) -> Result<(), SchemaError> {
        let held: BTreeMap<_, _> = self
            .replica
            .records()
            .filter(|record| record.member_id == self.member_id)
            .map(|record| ((record.entity_id, record.endpoint.clone()), record))
            .collect();
        let mut changed = Vec::new();
        for (key, own) in &self.own {
            let record = |seq| ListenerRecord {
                entity_id: key.0,
                endpoint: key.1.clone(),
                member_id: self.member_id,
                host_id: self.host_id,
                seq,
                so_reuseport: own.so_reuseport,
                loopback_scope: own.loopback_scope,
                listen_refcount: own.listen_refcount,
            };
            match held.get(key) {
                None => changed.push(record(1)),
                Some(held) if **held != record(held.seq) => {
                    changed.push(record(held.seq.saturating_add(1)));
                }
                Some(_) => {}
            }
        }
        for (key, held) in held {
            if held.is_live() && !self.own.contains_key(&key) {
                changed.push(ListenerRecord {
                    host_id: self.host_id,
                    seq: held.seq.saturating_add(1),
                    ..held.clone().withdrawn()
                });
            }
        }
        self.replica.join(changed)
    }

    /// Records that the route table did not have when it last answered.
    pub(crate) fn unconfirmed(&self) -> Vec<ListenerRecord> {
        let confirmed: BTreeMap<_, _> = self
            .confirmed
            .records()
            .map(|record| {
                (
                    (record.member_id, record.entity_id, &record.endpoint),
                    record,
                )
            })
            .collect();
        self.replica
            .records()
            .filter(|record| {
                confirmed.get(&(record.member_id, record.entity_id, &record.endpoint))
                    != Some(record)
            })
            .cloned()
            .collect()
    }

    /// Joins the whole replica of the route table. A failure takes nothing.
    pub(crate) fn join_answer(&mut self, answer: Vec<ListenerRecord>) -> Result<(), SchemaError> {
        let mut confirmed = ListenerReplica::default();
        confirmed.join(answer.clone())?;
        self.replica.join(answer)?;
        self.confirmed = confirmed;
        self.describe_own()
    }

    /// Withdraws a listener whose first packet was rejected.
    pub(crate) fn withdraw(&mut self, listener: &BoundListener) -> Result<(), SchemaError> {
        let rejected = self
            .replica
            .records()
            .filter(|record| BoundListener::from(*record) == *listener)
            .map(|record| record.clone().withdrawn())
            .collect();
        self.replica.join(rejected)?;
        self.describe_own()
    }

    /// Shared listeners of the other members, each with its `SO_REUSEPORT`.
    pub(crate) fn elsewhere(&self) -> Vec<(EndpointTuple, bool)> {
        self.replica
            .records()
            .filter(|record| {
                record.is_live()
                    && record.member_id != self.member_id
                    && record.loopback_scope == LoopbackScope::MeshShared
            })
            .map(|record| (record.endpoint.clone(), record.so_reuseport))
            .collect()
    }

    /// Every listener that lost its address, with the one that has the route, by ascending `member_id` of the loser.
    pub(crate) fn conflicts(&self) -> Vec<BindConflict> {
        self.replica
            .routes()
            .conflicts
            .into_iter()
            .map(|conflict| BindConflict {
                winner: conflict.winner.into(),
                loser: conflict.loser.into(),
            })
            .collect()
    }
}
