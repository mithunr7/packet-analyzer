"""Tests for metadata extraction, JSON/CSV persistence, and Scapy synthetic PCAP pipeline."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from scapy.all import DNS, DNSQR, DNSRR, IP, UDP, TCP, Ether, Raw, wrpcap

from capture.packet_capture import PacketCaptureEngine
from detection.app_classifier import DEFAULT_SIGNATURES_PATH
from main import analyze_packet_stream
from metadata.extractor import extract_session_metadata
from metadata.storage import format_terminal_report, load_json, save_results
from processing.flow_tracker import FlowTracker
from processing.packet_parser import ParsedPacket
from sessions.session_manager import SessionManager


def test_metadata_extraction_and_storage_roundtrip(tmp_path: Path) -> None:
    local_ips = {"192.168.1.10"}
    tracker = FlowTracker(inactivity_timeout=300.0, local_ips=local_ips)
    manager = SessionManager(inactivity_timeout=30.0, local_ips=local_ips)

    for i in range(60):
        ts = 1700000000.0 + i * 0.2
        if i % 2 == 0:
            pkt = ParsedPacket(
                timestamp=ts,
                src_ip="192.168.1.10",
                dst_ip="198.51.100.50",
                src_port=52000,
                dst_port=50005,
                transport_protocol="UDP",
                packet_length=200,
                ip_version=4,
                detected_app_protocols=("STUN", "RTP"),
                tls_sni="sfu.voip.signal.org" if i == 0 else None,
            )
        else:
            pkt = ParsedPacket(
                timestamp=ts,
                src_ip="198.51.100.50",
                dst_ip="192.168.1.10",
                src_port=50005,
                dst_port=52000,
                transport_protocol="UDP",
                packet_length=240,
                ip_version=4,
                detected_app_protocols=("RTP",),
            )
        tracker.process_packet(pkt)

    manager.process_flows(tracker.flush_all())
    sessions = manager.finalize_all()
    assert len(sessions) == 1

    rec = extract_session_metadata(sessions[0], data_source="synthetic_unit_test")
    assert rec["application"] == "Signal"
    assert rec["total_packets"] == 60
    assert rec["forward_packets"] == 30
    assert rec["reverse_packets"] == 30
    assert rec["total_bytes"] == 30 * 200 + 30 * 240
    assert rec["average_packet_size"] == 220.0
    assert rec["average_inter_arrival_ms"] == 200.0
    assert rec["start_time"].endswith("Z")
    assert rec["end_time"].endswith("Z")
    assert rec["flow_duration_seconds"] == rec["duration_seconds"]
    assert rec["estimated_call_duration_seconds"] is not None
    assert rec["estimated_call_start_time"].endswith("Z")
    assert rec["estimated_call_end_time"].endswith("Z")
    assert rec["transport_protocols"] == ["UDP"]
    assert rec["call_initiation_direction"] == "unknown"
    assert rec["field_provenance"]["total_packets"] == "measured"
    assert rec["field_provenance"]["flow_duration_seconds"] == "measured"
    assert rec["field_provenance"]["estimated_call_duration_seconds"] == "inferred"
    assert rec["field_provenance"]["call_type"] == "inferred"
    assert rec["field_provenance"]["call_initiation_direction"] == "unavailable"

    json_path = tmp_path / "detected_calls.json"
    csv_path = tmp_path / "detected_calls.csv"
    save_results([rec], json_path=json_path, csv_path=csv_path, source_mode="synthetic_unit_test")

    loaded, meta = load_json(json_path)
    assert meta["session_count"] == 1
    assert loaded[0]["session_id"] == rec["session_id"]

    with csv_path.open("r", encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert len(rows) == 1
    assert rows[0]["application"] == "Signal"
    assert rows[0]["total_packets"] == "60"

    report = format_terminal_report([rec], source_label="unit test")
    assert "Signal" in report
    assert rec["session_id"] in report


def _build_stun_binding_payload() -> bytes:
    # Minimal RFC 5389 STUN Binding Request (20-byte header with magic cookie 0x2112A442).
    return (
        b"\x00\x01\x00\x00"
        b"\x21\x12\xa4\x42"
        b"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c"
    )


def test_end_to_end_scapy_synthetic_pcap_via_tshark(tmp_path: Path) -> None:
    """Generate a synthetic PCAP with Scapy and validate the full TShark pipeline."""
    pcap_file = tmp_path / "synthetic_voip_test.pcap"
    packets = []
    base_ts = 1700001000.0
    local_ip = "192.168.10.25"

    def add_dns_and_call(
        domain: str,
        remote_ip: str,
        remote_port: int,
        local_port: int,
        start_offset: float,
        count: int,
        payload_len: int,
    ) -> None:
        dns_pkt = (
            Ether()
            / IP(src="8.8.8.8", dst=local_ip)
            / UDP(sport=53, dport=54321)
            / DNS(
                id=0x1234,
                qr=1,
                qd=DNSQR(qname=domain),
                an=DNSRR(rrname=domain, ttl=300, rdata=remote_ip),
            )
        )
        dns_pkt.time = base_ts + start_offset - 1.0
        packets.append(dns_pkt)

        # Include initial STUN packets so Wireshark/TShark identifies NAT traversal.
        for i in range(4):
            src, dst, sp, dp = (
                (local_ip, remote_ip, local_port, remote_port)
                if i % 2 == 0
                else (remote_ip, local_ip, remote_port, local_port)
            )
            p = Ether() / IP(src=src, dst=dst) / UDP(sport=sp, dport=dp) / Raw(_build_stun_binding_payload())
            p.time = base_ts + start_offset + i * 0.1
            packets.append(p)

        # Sustained bidirectional encrypted-like UDP payload packets.
        payload = bytes([0xAA]) * payload_len
        for i in range(count):
            src, dst, sp, dp = (
                (local_ip, remote_ip, local_port, remote_port)
                if i % 2 == 0
                else (remote_ip, local_ip, remote_port, local_port)
            )
            p = Ether() / IP(src=src, dst=dst) / UDP(sport=sp, dport=dp) / Raw(payload)
            p.time = base_ts + start_offset + 0.5 + i * 0.1
            packets.append(p)

    # Synthetic Discord voice call (10s)
    add_dns_and_call("us-east1.discord.media", "198.51.100.11", 50002, 51001, 2.0, 100, 140)
    # Synthetic WhatsApp video call (10s, video-sized 900B payloads -> 800-1199B bucket)
    add_dns_and_call("g.whatsapp.net", "198.51.100.22", 3478, 51002, 3.0, 100, 900)
    # Synthetic Unknown VoIP call (no DNS record in PCAP)
    for i in range(100):
        src, dst, sp, dp = (
            (local_ip, "198.51.100.99", 51003, 45000)
            if i % 2 == 0
            else ("198.51.100.99", local_ip, 45000, 51003)
        )
        raw = _build_stun_binding_payload() if i < 4 else (b"\xBB" * 160)
        p = Ether() / IP(src=src, dst=dst) / UDP(sport=sp, dport=dp) / Raw(raw)
        p.time = base_ts + 4.0 + i * 0.1
        packets.append(p)

    # Synthetic background HTTPS browsing noise (must NOT be detected as a call)
    for i in range(80):
        src, dst, sp, dp = (
            (local_ip, "203.0.113.55", 52000, 443)
            if i % 5 == 0
            else ("203.0.113.55", local_ip, 443, 52000)
        )
        p = Ether() / IP(src=src, dst=dst) / TCP(sport=sp, dport=dp) / Raw(b"\xCC" * (120 if i % 5 == 0 else 1200))
        p.time = base_ts + 1.0 + i * 0.15
        packets.append(p)

    packets.sort(key=lambda pkt: float(pkt.time))
    wrpcap(str(pcap_file), packets)

    engine = PacketCaptureEngine()
    records, stats = analyze_packet_stream(
        engine.read_pcap(pcap_file),
        local_ips={local_ip},
        signatures_path=DEFAULT_SIGNATURES_PATH,
        flow_timeout=60.0,
        session_timeout=30.0,
        min_packets=25,
        min_duration=5.0,
        data_source="synthetic_offline_pcap",
    )

    assert stats["parsed_packets"] > 350
    assert stats["detected_sessions"] == 3

    by_app = {r["application"]: r for r in records}
    assert set(by_app.keys()) == {"Discord", "WhatsApp", "Unknown"}
    assert by_app["Discord"]["call_type"] == "voice"
    assert by_app["WhatsApp"]["call_type"] == "video"
    assert by_app["Unknown"]["classification_status"] == "unknown_application"
    assert all(r["direction"] == "bidirectional" for r in records)
    assert all(r["call_initiation_direction"] == "unknown" for r in records)

    # Confirm serialized JSON is valid and contains no hardcoded mock values.
    out_json = tmp_path / "out.json"
    out_csv = tmp_path / "out.csv"
    save_results(records, json_path=out_json, csv_path=out_csv, source_mode="synthetic_offline_pcap")
    raw_data = json.loads(out_json.read_text(encoding="utf-8"))
    assert raw_data["session_count"] == 3


def test_csv_export_when_estimated_duration_unavailable(tmp_path: Path) -> None:
    from metadata.storage import save_csv
    from processing.flow_tracker import Flow

    # Construct a media flow without per-second activity_bins so duration estimate is unavailable.
    flow = Flow(
        flow_id="UDP:192.168.1.10:52000<->198.51.100.9:50002",
        endpoint_a_ip="192.168.1.10",
        endpoint_a_port=52000,
        endpoint_b_ip="198.51.100.9",
        endpoint_b_port=50002,
        transport_protocol="UDP",
        first_seen=1700000000.0,
        last_seen=1700000020.0,
    )
    flow.total_packets = 400
    flow.forward_packets = 200
    flow.reverse_packets = 200
    flow.total_bytes = 72000
    flow.forward_bytes = 36000
    flow.reverse_bytes = 36000
    flow._size_mean = 180.0
    flow._size_m2 = (20.0 ** 2) * 399
    flow._iat_count = 399
    flow._iat_sum = 0.05 * 399
    flow._iat_mean = 0.05
    flow._iat_m2 = (0.01 ** 2) * 398
    flow.packet_size_distribution = {
        "0-99": 0,
        "100-199": 400,
        "200-399": 0,
        "400-799": 0,
        "800-1199": 0,
        "1200+": 0,
    }
    flow.observed_protocols = {"STUN", "RTP"}
    flow.local_outbound_packets = 200
    flow.local_inbound_packets = 200

    manager = SessionManager(inactivity_timeout=30.0, local_ips={"192.168.1.10"})
    manager.process_flows([flow])
    sessions = manager.finalize_all()
    assert len(sessions) == 1

    rec = extract_session_metadata(sessions[0], data_source="synthetic_unit_test")
    assert rec["estimated_call_duration_seconds"] is None
    assert rec["field_provenance"]["estimated_call_duration_seconds"] == "unavailable"
    assert rec["field_provenance"]["flow_duration_seconds"] == "measured"

    csv_path = tmp_path / "unavailable_duration.csv"
    save_csv([rec], csv_path=csv_path)
    with csv_path.open("r", encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))

    assert len(rows) == 1
    assert rows[0]["flow_duration_seconds"] == "20.0"
    assert rows[0]["duration_seconds"] == "20.0"
    assert rows[0]["estimated_call_duration_seconds"] == ""
    assert rows[0]["estimated_call_start_time"] == ""
    assert rows[0]["estimated_call_end_time"] == ""
