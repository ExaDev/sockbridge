//! A bind conflict reaches the OpenTelemetry providers of the process. They are global, so this binary holds one test.

use fabric_schema::identity::{EntityId, HostId, MemberId};
use fabric_traits::{EndpointTuple, LoopbackScope};
use opentelemetry::{global, KeyValue};
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData};
use opentelemetry_sdk::metrics::{InMemoryMetricExporter, PeriodicReader, SdkMeterProvider};
use opentelemetry_sdk::trace::{InMemorySpanExporter, SdkTracerProvider};
use sockbridge::{
    BindEnforcementMode, LocalRouteTableSync, SockbridgeController, BIND_CONFLICTS_METRIC,
    BIND_CONFLICT_SPAN,
};

#[tokio::test]
async fn a_conflict_is_counted_and_described_once() {
    let metrics = InMemoryMetricExporter::default();
    let meters = SdkMeterProvider::builder()
        .with_reader(PeriodicReader::builder(metrics.clone()).build())
        .build();
    let spans = InMemorySpanExporter::default();
    let tracers = SdkTracerProvider::builder()
        .with_simple_exporter(spans.clone())
        .build();
    global::set_meter_provider(meters.clone());
    global::set_tracer_provider(tracers);

    let endpoint = EndpointTuple::Ip {
        ip: "127.0.0.1".parse().unwrap(),
        port: 8080,
        protocol: "tcp".into(),
        v6only: false,
    };
    let routes = LocalRouteTableSync::default();
    let hosts = [1, 2].map(|id| {
        SockbridgeController::new(
            [5; 16],
            // In the reverse order of the member ids, so that a mix-up of the two shows.
            HostId([!id; 32]),
            MemberId([id; 32]),
            routes.clone(),
            BindEnforcementMode::BpfLsmSocketBind,
        )
    });
    for (host, entity) in hosts.iter().zip([0xA1, 0xB2]) {
        host.bind_and_listen_tcp(
            1,
            EntityId([entity; 32]),
            endpoint.clone(),
            false,
            LoopbackScope::MeshShared,
        )
        .unwrap();
    }
    let [low, high] = &hosts;
    // The second exchange finds nothing new.
    high.replicate().await.unwrap();
    for _ in 0..2 {
        low.replicate().await.unwrap();
    }

    let finished = spans.get_finished_spans().unwrap();
    let [span] = &finished[..] else {
        panic!("expected one span, got {finished:?}");
    };
    assert_eq!(span.name, BIND_CONFLICT_SPAN);
    for (role, member, host, entity) in [("winner", "01", "fe", "a1"), ("loser", "02", "fd", "b2")]
    {
        for (name, value) in [
            ("member_id", member.repeat(32)),
            ("host_id", host.repeat(32)),
            ("entity_id", entity.repeat(32)),
            ("endpoint", "tcp://127.0.0.1:8080?v6only=false".into()),
        ] {
            let attribute = KeyValue::new(format!("fabric.bind_conflict.{role}.{name}"), value);
            assert!(span.attributes.contains(&attribute), "{attribute:?}");
        }
    }

    meters.force_flush().unwrap();
    let exported = metrics.get_finished_metrics().unwrap();
    let counts: Vec<u64> = exported
        .iter()
        .flat_map(|resource| resource.scope_metrics())
        .flat_map(|scope| scope.metrics())
        .filter(|metric| metric.name() == BIND_CONFLICTS_METRIC)
        .flat_map(|metric| match metric.data() {
            AggregatedMetrics::U64(MetricData::Sum(sum)) => sum
                .data_points()
                .map(|point| point.value())
                .collect::<Vec<_>>(),
            other => panic!("the counter is exported as {other:?}"),
        })
        .collect();
    assert_eq!(counts, [1]);
}
