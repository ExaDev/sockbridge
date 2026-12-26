//! What `sockbridge` reports through the OpenTelemetry API. Without a provider installed by the embedding process every call is a no-op.

use opentelemetry::trace::{Span as _, Status, Tracer as _};
use opentelemetry::{global, KeyValue};

use crate::ebpf_model::SockStorageTracker;
use crate::listeners::{BindConflict, BoundListener};

const SCOPE: &str = "sockbridge";

/// Counter of listeners that lost their address to another host.
pub const BIND_CONFLICTS_METRIC: &str = "fabric.sockbridge.bind_conflicts";
/// Span that describes one such loss.
pub const BIND_CONFLICT_SPAN: &str = "sockbridge.bind_conflict";

/// Counts `conflict` and describes it in a span; the identities stay off the counter, whose attributes would otherwise grow with every session.
pub(crate) fn report_bind_conflict(conflict: &BindConflict) {
    global::meter(SCOPE)
        .u64_counter(BIND_CONFLICTS_METRIC)
        .with_description("Listeners that lost their address to a listener on another host")
        .build()
        .add(1, &[]);
    let mut span = global::tracer(SCOPE).start(BIND_CONFLICT_SPAN);
    span.set_attributes(
        listener_attributes("winner", &conflict.winner)
            .into_iter()
            .chain(listener_attributes("loser", &conflict.loser)),
    );
    span.set_status(Status::error("address bound on two hosts"));
    span.end();
}

fn listener_attributes(role: &str, listener: &BoundListener) -> [KeyValue; 4] {
    let key = |name: &str| format!("fabric.bind_conflict.{role}.{name}");
    [
        KeyValue::new(key("member_id"), hex(&listener.member_id.0)),
        KeyValue::new(key("host_id"), hex(&listener.host_id.0)),
        KeyValue::new(key("entity_id"), hex(&listener.entity_id.0)),
        KeyValue::new(
            key("endpoint"),
            SockStorageTracker::endpoint_key(&listener.endpoint),
        ),
    ]
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
