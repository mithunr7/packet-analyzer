"""Tests for canonical bidirectional flow tracking and statistics."""

from __future__ import annotations

from processing.flow_tracker import FlowTracker, make_canonical_flow_key
from processing.packet_parser import ParsedPacket


def _pkt(
    ts: float,
    src_ip: str,
    src_port: int,
    dst_ip: str,
    dst_port: int,
    length: int = 200,
    proto: str = "UDP",
    app_protos: tuple[str, ...] = (),
    sni: str | None = None,
) -> ParsedPacket:
    return ParsedPacket(
        timestamp=ts,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        transport_protocol=proto,
        packet_length=length,
        ip_version=6 if ":" in src_ip else 4,
        detected_app_protocols=app_protos,
        tls_sni=sni,
    )


def test_canonical_flow_key_is_symmetric() -> None:
    k1 = make_canonical_flow_key("192.168.1.10", 50000, "198.51.100.5", 443, "UDP")
    k2 = make_canonical_flow_key("198.51.100.5", 443, "192.168.1.10", 50000, "udp")
    assert k1 == k2

    # IPv6 shorthand vs expanded form should normalize to the same canonical key.
    kv1 = make_canonical_flow_key("2001:0db8::0001", 50000, "2001:db8::2", 3478, "UDP")
    kv2 = make_canonical_flow_key("2001:db8::2", 3478, "2001:db8::1", 50000, "UDP")
    assert kv1 == kv2


def test_bidirectional_flow_grouping_and_statistics() -> None:
    tracker = FlowTracker(inactivity_timeout=30.0, local_ips={"192.168.1.10"})

    # Alternate forward (local->remote) and reverse (remote->local) packets spaced by 20ms.
    for i in range(10):
        ts = 1000.0 + i * 0.02
        if i % 2 == 0:
            pkt = _pkt(ts, "192.168.1.10", 50000, "198.51.100.20", 50001, length=200)
        else:
            pkt = _pkt(ts, "198.51.100.20", 50001, "192.168.1.10", 50000, length=300)
        tracker.process_packet(pkt)

    assert len(tracker.active_flows) == 1
    flow = next(iter(tracker.active_flows.values()))
    assert flow.total_packets == 10
    assert flow.forward_packets == 5
    assert flow.reverse_packets == 5
    assert flow.forward_bytes == 1000
    assert flow.reverse_bytes == 1500
    assert flow.total_bytes == 2500
    assert round(flow.avg_packet_size, 2) == 250.0
    assert round(flow.duration_seconds, 3) == 0.18
    assert round(flow.avg_inter_arrival_ms, 2) == 20.0
    assert flow.packets_per_second > 50.0
    assert flow.packet_size_distribution["200-399"] == 10
    assert flow.bidirectionality_ratio == 1.0
    assert flow.traffic_direction == "bidirectional"


def test_flow_expiration_inactivity_and_max_duration() -> None:
    tracker = FlowTracker(inactivity_timeout=10.0, max_flow_duration=60.0)
    tracker.process_packet(_pkt(100.0, "10.0.0.1", 1111, "10.0.0.2", 2222))

    # Different flow at t=112 should expire the first flow (idle 12s >= 10s).
    _, expired = tracker.process_packet(_pkt(112.0, "10.0.0.1", 3333, "10.0.0.3", 4444))
    assert len(expired) == 1
    assert expired[0].endpoint_b_ip == "10.0.0.2"
    assert len(tracker.active_flows) == 1

    # Explicit flush drains remaining active flows.
    flushed = tracker.flush_all()
    assert len(flushed) == 1
    assert tracker.expired_flow_count == 2


def test_dns_correlation_attached_to_subsequent_flow() -> None:
    tracker = FlowTracker(inactivity_timeout=60.0, local_ips={"192.168.1.10"})
    dns_resp = ParsedPacket(
        timestamp=10.0,
        src_ip="8.8.8.8",
        dst_ip="192.168.1.10",
        src_port=53,
        dst_port=55555,
        transport_protocol="UDP",
        packet_length=110,
        ip_version=4,
        detected_app_protocols=("DNS",),
        dns_is_response=True,
        dns_query_names=("voice.signal.org",),
        dns_resolved_ips=("203.0.113.77",),
    )
    tracker.process_packet(dns_resp)

    media_pkt = _pkt(12.0, "192.168.1.10", 51000, "203.0.113.77", 3478, app_protos=("STUN",))
    flow, _ = tracker.process_packet(media_pkt)
    assert "voice.signal.org" in flow.dns_domains
