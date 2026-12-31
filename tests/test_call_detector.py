"""Tests for call session detection, false-positive suppression, expiration, and concurrency."""

from __future__ import annotations

from detection.app_classifier import STATUS_UNKNOWN
from processing.flow_tracker import FlowTracker
from processing.packet_parser import ParsedPacket
from sessions.session_manager import SessionManager


def _add_flow_packets(
    tracker: FlowTracker,
    *,
    start: float,
    count: int,
    interval: float,
    remote_ip: str,
    remote_port: int,
    local_port: int,
    fwd_size: int = 180,
    rev_size: int = 180,
    fwd_ratio: int = 2,  # every Nth packet is reverse when >= 2; -1 means all forward
    transport: str = "UDP",
    app_protos: tuple[str, ...] = ("RTP",),
    sni: str | None = None,
    local_ip: str = "192.168.1.10",
    dns_domains: tuple[str, ...] = (),
):
    last_flow = None
    for i in range(count):
        ts = start + i * interval
        if fwd_ratio == -1:
            is_fwd = True
        elif fwd_ratio == 0:
            is_fwd = False
        else:
            # Put the first packet (i=0) in forward direction so SNI attaches on packet 0.
            is_fwd = (i % fwd_ratio) != (fwd_ratio - 1)

        if is_fwd:
            pkt = ParsedPacket(
                timestamp=ts,
                src_ip=local_ip,
                dst_ip=remote_ip,
                src_port=local_port,
                dst_port=remote_port,
                transport_protocol=transport,
                packet_length=fwd_size,
                ip_version=4,
                detected_app_protocols=app_protos,
                tls_sni=sni if i == 0 else None,
            )
        else:
            pkt = ParsedPacket(
                timestamp=ts,
                src_ip=remote_ip,
                dst_ip=local_ip,
                src_port=remote_port,
                dst_port=local_port,
                transport_protocol=transport,
                packet_length=rev_size,
                ip_version=4,
                detected_app_protocols=app_protos,
            )
        last_flow, _ = tracker.process_packet(pkt)
    if dns_domains and last_flow is not None:
        last_flow.dns_domains.update(dns_domains)
    return last_flow


def test_call_session_creation_and_false_positive_rejection() -> None:
    local_ips = {"192.168.1.10"}
    tracker = FlowTracker(inactivity_timeout=300.0, local_ips=local_ips)
    manager = SessionManager(inactivity_timeout=30.0, local_ips=local_ips)

    # 1. Valid voice call (Discord)
    _add_flow_packets(
        tracker,
        start=100.0,
        count=200,
        interval=0.05,
        remote_ip="198.51.100.1",
        remote_port=50002,
        local_port=51000,
        fwd_size=180,
        rev_size=190,
        app_protos=("STUN", "RTP"),
        sni="us-east1.discord.media",
    )

    # 2. Ordinary HTTPS browsing (TCP 443) — must NOT create a call!
    _add_flow_packets(
        tracker,
        start=100.0,
        count=150,
        interval=0.1,
        remote_ip="203.0.113.10",
        remote_port=443,
        local_port=52000,
        fwd_size=120,
        rev_size=1200,
        transport="TCP",
        app_protos=("TLS",),
        sni="example.com",
    )

    # 3. WhatsApp TCP/443 background chat signaling alone — must NOT create a call!
    _add_flow_packets(
        tracker,
        start=100.0,
        count=60,
        interval=0.5,
        remote_ip="203.0.113.20",
        remote_port=443,
        local_port=53000,
        fwd_size=150,
        rev_size=220,
        transport="TCP",
        app_protos=("TLS",),
        sni="web.whatsapp.com",
    )

    # 4. Asymmetric QUIC/443 video streaming download — must NOT create a call!
    _add_flow_packets(
        tracker,
        start=100.0,
        count=250,
        interval=0.04,
        remote_ip="203.0.113.30",
        remote_port=443,
        local_port=54000,
        fwd_size=80,
        rev_size=1350,
        fwd_ratio=10,  # 90% inbound large packets
        transport="UDP",
        app_protos=("QUIC",),
    )

    # 5. Short generic UDP burst — must NOT create a call!
    _add_flow_packets(
        tracker,
        start=100.0,
        count=12,
        interval=0.1,
        remote_ip="203.0.113.40",
        remote_port=12345,
        local_port=55000,
        app_protos=(),
    )

    # 6. DNS lookups — must NOT create a call!
    _add_flow_packets(
        tracker,
        start=100.0,
        count=40,
        interval=0.2,
        remote_ip="8.8.8.8",
        remote_port=53,
        local_port=56000,
        fwd_size=75,
        rev_size=120,
        app_protos=("DNS",),
    )

    manager.process_flows(tracker.flush_all())
    sessions = manager.finalize_all()

    assert len(sessions) == 1
    assert sessions[0].application == "Discord"
    assert sessions[0].call_type == "voice"
    assert sessions[0].direction == "bidirectional"
    assert sessions[0].call_initiation_direction == "unknown"


def test_session_expiration_splits_separate_calls() -> None:
    local_ips = {"192.168.1.10"}
    tracker = FlowTracker(inactivity_timeout=300.0, local_ips=local_ips)
    manager = SessionManager(inactivity_timeout=30.0, correlation_window=30.0, local_ips=local_ips)

    # First call: t=100..110
    _add_flow_packets(
        tracker,
        start=100.0,
        count=100,
        interval=0.1,
        remote_ip="198.51.100.5",
        remote_port=50000,
        local_port=51000,
        sni="meet.google.com",
    )
    # Second call to same host/app 90s later: t=200..210
    _add_flow_packets(
        tracker,
        start=200.0,
        count=100,
        interval=0.1,
        remote_ip="198.51.100.5",
        remote_port=50002,
        local_port=51002,
        sni="meet.google.com",
    )

    manager.process_flows(tracker.flush_all())
    sessions = manager.finalize_all()
    assert len(sessions) == 2
    assert sessions[0].session_id != sessions[1].session_id
    assert sessions[0].start_time < sessions[1].start_time


def test_multiple_concurrent_sessions_stay_separate() -> None:
    local_ips = {"192.168.1.10"}
    tracker = FlowTracker(inactivity_timeout=300.0, local_ips=local_ips)
    manager = SessionManager(inactivity_timeout=30.0, local_ips=local_ips)

    # Concurrent Discord voice call
    _add_flow_packets(
        tracker,
        start=500.0,
        count=120,
        interval=0.1,
        remote_ip="198.51.100.1",
        remote_port=50001,
        local_port=60001,
        fwd_size=160,
        rev_size=160,
        app_protos=("STUN", "RTP"),
        sni="us-west1.discord.media",
    )
    # Concurrent WhatsApp video call
    _add_flow_packets(
        tracker,
        start=502.0,
        count=120,
        interval=0.1,
        remote_ip="198.51.100.2",
        remote_port=3478,
        local_port=60002,
        fwd_size=900,
        rev_size=950,
        app_protos=("STUN", "DTLS"),
        sni="g.whatsapp.net",
    )
    # Concurrent Unknown VoIP call (no domain indicator)
    _add_flow_packets(
        tracker,
        start=504.0,
        count=120,
        interval=0.1,
        remote_ip="198.51.100.3",
        remote_port=45000,
        local_port=60003,
        fwd_size=200,
        rev_size=200,
        app_protos=("STUN", "RTP"),
    )

    manager.process_flows(tracker.flush_all())
    sessions = manager.finalize_all()
    assert len(sessions) == 3

    by_app = {s.application: s for s in sessions}
    assert set(by_app.keys()) == {"Discord", "WhatsApp", "Unknown"}
    assert by_app["Discord"].call_type == "voice"
    assert by_app["WhatsApp"].call_type == "video"
    assert by_app["Unknown"].classification_status == STATUS_UNKNOWN


def test_direction_classification_inbound_and_outbound_dominant() -> None:
    local_ips = {"192.168.1.10"}
    tracker = FlowTracker(inactivity_timeout=300.0, local_ips=local_ips)
    manager = SessionManager(inactivity_timeout=30.0, local_ips=local_ips)

    # Outbound-dominant (80% outbound, 20% inbound)
    _add_flow_packets(
        tracker,
        start=10.0,
        count=100,
        interval=0.1,
        remote_ip="198.51.100.90",
        remote_port=50000,
        local_port=55000,
        fwd_ratio=5,  # 1 in 5 reverse -> 80% outbound
        app_protos=("STUN", "RTP"),
    )
    # Inbound-dominant (20% outbound from local, 80% inbound from remote)
    for i in range(100):
        ts = 100.0 + i * 0.1
        is_outbound = (i % 5) == 0
        src_ip, dst_ip, sp, dp = (
            ("192.168.1.10", "198.51.100.91", 55001, 50000)
            if is_outbound
            else ("198.51.100.91", "192.168.1.10", 50000, 55001)
        )
        tracker.process_packet(
            ParsedPacket(
                timestamp=ts,
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=sp,
                dst_port=dp,
                transport_protocol="UDP",
                packet_length=180,
                ip_version=4,
                detected_app_protocols=("STUN", "RTP"),
            )
        )
    manager.process_flows(tracker.flush_all())
    sessions = manager.finalize_all()
    assert len(sessions) == 2
    assert sessions[0].direction == "outbound_dominant"
    assert sessions[0].call_initiation_direction == "unknown"
    assert sessions[1].direction == "inbound_dominant"
    assert sessions[1].call_initiation_direction == "unknown"


def _make_flow_with_distribution(
    *,
    flow_id: str,
    local_ip: str,
    remote_ip: str,
    remote_port: int,
    local_port: int,
    duration: float,
    fwd_packets: int,
    rev_packets: int,
    avg_size: float,
    size_std: float,
    avg_iat_ms: float,
    iat_std_ms: float,
    distribution: dict[str, int],
    protocols: set[str],
    sni: str | None = None,
    transport: str = "UDP",
    start_time: float = 1000.0,
):
    from processing.flow_tracker import Flow

    total = fwd_packets + rev_packets
    flow = Flow(
        flow_id=flow_id,
        endpoint_a_ip=local_ip,
        endpoint_a_port=local_port,
        endpoint_b_ip=remote_ip,
        endpoint_b_port=remote_port,
        transport_protocol=transport,
        first_seen=start_time,
        last_seen=start_time + duration,
    )
    flow.total_packets = total
    flow.forward_packets = fwd_packets
    flow.reverse_packets = rev_packets
    flow.total_bytes = int(total * avg_size)
    flow.forward_bytes = int(fwd_packets * avg_size)
    flow.reverse_bytes = flow.total_bytes - flow.forward_bytes
    flow._size_mean = avg_size
    if total > 1:
        flow._size_m2 = (size_std ** 2) * (total - 1)
        flow._iat_count = total - 1
        flow._iat_sum = (avg_iat_ms / 1000.0) * flow._iat_count
        flow._iat_mean = avg_iat_ms / 1000.0
        flow._iat_m2 = ((iat_std_ms / 1000.0) ** 2) * max(1, flow._iat_count - 1)
    flow.packet_size_distribution = dict(distribution)
    flow.observed_protocols = set(protocols)
    if sni:
        flow.tls_snis.add(sni)
    flow.local_outbound_packets = fwd_packets
    flow.local_inbound_packets = rev_packets
    return flow


def test_ordinary_whatsapp_youtube_and_quic_rejected() -> None:
    from detection.app_classifier import ApplicationClassifier
    from detection.call_detector import CALL_STATUS_NOT_A_CALL, CallDetector

    local_ip = "2001:db8::10"
    clf = ApplicationClassifier()
    det = CallDetector()

    # 1. Ordinary WhatsApp Web TCP/443 chat
    wa_tcp = _make_flow_with_distribution(
        flow_id="TCP:wa-web",
        local_ip=local_ip,
        remote_ip="2001:db8::167",
        remote_port=443,
        local_port=63826,
        duration=96.0,
        fwd_packets=130,
        rev_packets=173,
        avg_size=271.6,
        size_std=533.0,
        avg_iat_ms=318.9,
        iat_std_ms=1865.5,
        distribution={"0-99": 136, "100-199": 75, "200-399": 59, "400-799": 11, "800-1199": 3, "1200+": 19},
        protocols={"TLS"},
        sni="web.whatsapp.com",
        transport="TCP",
    )
    c1 = clf.classify_flow(wa_tcp)
    d1 = det.evaluate_flow(wa_tcp, c1)
    assert c1.application == "WhatsApp"
    assert c1.app_confidence >= 0.65
    assert d1.is_call_candidate is False
    assert d1.call_status == CALL_STATUS_NOT_A_CALL

    # 2. Ordinary WhatsApp Web HTTP/3 QUIC (MTU-chunked bimodal transfer)
    wa_quic_web = _make_flow_with_distribution(
        flow_id="UDP:wa-quic-web",
        local_ip=local_ip,
        remote_ip="2001:db8::167",
        remote_port=443,
        local_port=52268,
        duration=17.2,
        fwd_packets=144,
        rev_packets=329,
        avg_size=816.2,
        size_std=560.4,
        avg_iat_ms=36.5,
        iat_std_ms=245.0,
        distribution={"0-99": 77, "100-199": 84, "200-399": 18, "400-799": 15, "800-1199": 18, "1200+": 261},
        protocols={"QUIC", "TLS"},
        sni="web.whatsapp.com",
    )
    c2 = clf.classify_flow(wa_quic_web)
    d2 = det.evaluate_flow(wa_quic_web, c2)
    assert c2.application == "WhatsApp"
    assert d2.is_call_candidate is False
    assert d2.traffic_category == "quic_web_or_streaming"

    # 3. WhatsApp static asset QUIC download
    wa_static = _make_flow_with_distribution(
        flow_id="UDP:wa-static",
        local_ip=local_ip,
        remote_ip="2001:db8::167",
        remote_port=443,
        local_port=51542,
        duration=76.9,
        fwd_packets=384,
        rev_packets=2426,
        avg_size=1110.0,
        size_std=431.3,
        avg_iat_ms=27.4,
        iat_std_ms=660.1,
        distribution={"0-99": 306, "100-199": 114, "200-399": 9, "400-799": 20, "800-1199": 4, "1200+": 2357},
        protocols={"QUIC", "TLS"},
        sni="static.whatsapp.net",
    )
    c3 = clf.classify_flow(wa_static)
    d3 = det.evaluate_flow(wa_static, c3)
    assert c3.application == "WhatsApp"
    assert d3.is_call_candidate is False
    assert d3.traffic_category == "quic_web_or_streaming"

    # 4. YouTube QUIC streaming (balanced ACKs + bimodal MTU chunks + bursty timing)
    youtube = _make_flow_with_distribution(
        flow_id="UDP:youtube",
        local_ip=local_ip,
        remote_ip="2001:4860::443",
        remote_port=443,
        local_port=52783,
        duration=12.8,
        fwd_packets=61,
        rev_packets=66,
        avg_size=380.4,
        size_std=472.1,
        avg_iat_ms=101.3,
        iat_std_ms=752.2,
        distribution={"0-99": 69, "100-199": 18, "200-399": 8, "400-799": 4, "800-1199": 6, "1200+": 22},
        protocols={"QUIC", "TLS"},
        sni="www.youtube.com",
    )
    c4 = clf.classify_flow(youtube)
    d4 = det.evaluate_flow(youtube, c4)
    assert c4.application == "Unknown"
    assert d4.is_call_candidate is False
    assert d4.traffic_category == "quic_web_or_streaming"

    # 5. Unrelated sparse bursty QUIC browsing flow (no SNI)
    other_quic = _make_flow_with_distribution(
        flow_id="UDP:other-quic",
        local_ip=local_ip,
        remote_ip="203.0.113.88",
        remote_port=443,
        local_port=55555,
        duration=20.0,
        fwd_packets=55,
        rev_packets=60,
        avg_size=320.0,
        size_std=290.0,
        avg_iat_ms=175.0,
        iat_std_ms=900.0,
        distribution={"0-99": 45, "100-199": 25, "200-399": 20, "400-799": 10, "800-1199": 5, "1200+": 10},
        protocols={"QUIC"},
    )
    c5 = clf.classify_flow(other_quic)
    d5 = det.evaluate_flow(other_quic, c5)
    assert c5.application == "Unknown"
    assert d5.is_call_candidate is False


def test_whatsapp_voice_and_video_call_like_quic_flows() -> None:
    from detection.call_detector import CALL_STATUS_POSSIBLE_QUIC, CALL_TYPE_STATUS_INFERRED
    from metadata.extractor import extract_session_metadata

    local_ip = "2001:db8::10"
    relay_ip = "2001:db8:cafe::4df0"
    web_ip = "2001:db8:face::167"

    voice_flow = _make_flow_with_distribution(
        flow_id="UDP:wa-voice",
        local_ip=local_ip,
        remote_ip=relay_ip,
        remote_port=443,
        local_port=61503,
        duration=53.5,
        fwd_packets=401,
        rev_packets=365,
        avg_size=172.9,
        size_std=134.4,
        avg_iat_ms=69.9,
        iat_std_ms=530.9,
        distribution={"0-99": 125, "100-199": 463, "200-399": 131, "400-799": 42, "800-1199": 0, "1200+": 5},
        protocols={"QUIC", "TLS"},
        sni="wt.example.whatsapp.net",
        start_time=1000.0,
    )
    video_flow = _make_flow_with_distribution(
        flow_id="UDP:wa-video",
        local_ip=local_ip,
        remote_ip=relay_ip,
        remote_port=443,
        local_port=62634,
        duration=36.7,
        fwd_packets=4465,
        rev_packets=3170,
        avg_size=900.7,
        size_std=390.3,
        avg_iat_ms=4.8,
        iat_std_ms=78.7,
        distribution={"0-99": 531, "100-199": 857, "200-399": 104, "400-799": 148, "800-1199": 5990, "1200+": 5},
        protocols={"QUIC", "TLS"},
        sni="wt.example.whatsapp.net",
        start_time=1020.0,
    )
    # Unrelated WhatsApp web TCP signaling on a DIFFERENT IP — must NOT pollute call session.
    unrelated_web = _make_flow_with_distribution(
        flow_id="TCP:wa-unrelated-web",
        local_ip=local_ip,
        remote_ip=web_ip,
        remote_port=443,
        local_port=63826,
        duration=80.0,
        fwd_packets=100,
        rev_packets=120,
        avg_size=300.0,
        size_std=500.0,
        avg_iat_ms=360.0,
        iat_std_ms=1500.0,
        distribution={"0-99": 100, "100-199": 50, "200-399": 30, "400-799": 15, "800-1199": 5, "1200+": 20},
        protocols={"TLS"},
        sni="web.whatsapp.com",
        transport="TCP",
        start_time=995.0,
    )

    manager = SessionManager(inactivity_timeout=30.0, local_ips={local_ip})
    manager.process_flows([unrelated_web, voice_flow, video_flow])
    sessions = manager.finalize_all()
    assert len(sessions) == 1

    session = sessions[0]
    assert session.application == "WhatsApp"
    assert session.call_status == CALL_STATUS_POSSIBLE_QUIC
    assert session.call_type == "voice_or_video"
    assert session.call_type_status == CALL_TYPE_STATUS_INFERRED
    assert len(session.media_flows) == 2
    assert len(session.signaling_flows) == 0  # Unrelated web IP was NOT merged!

    rec = extract_session_metadata(session, data_source="synthetic_unit_test")
    report = rec["evidence_report"]
    assert report["application_identification"]["application"] == "WhatsApp"
    assert report["call_detection"]["call_status"] == CALL_STATUS_POSSIBLE_QUIC
    assert {f["inferred_call_type"] for f in report["flow_breakdown"]} == {"voice", "video"}
    assert any("NOT confirmed" in lim for lim in report["limitations"])
    assert rec["field_provenance"]["call_status"] == "inferred"
    assert rec["field_provenance"]["total_packets"] == "measured"
    assert rec["field_provenance"]["call_initiation_direction"] == "unavailable"


def test_live_updates_do_not_duplicate_behavioural_evidence() -> None:
    local_ips = {"192.168.1.10"}
    tracker = FlowTracker(inactivity_timeout=300.0, local_ips=local_ips)
    manager = SessionManager(inactivity_timeout=30.0, local_ips=local_ips)

    for i in range(1, 501):
        ts = 1000.0 + i * 0.05
        is_fwd = (i % 2) == 1
        pkt = ParsedPacket(
            timestamp=ts,
            src_ip="192.168.1.10" if is_fwd else "198.51.100.7",
            dst_ip="198.51.100.7" if is_fwd else "192.168.1.10",
            src_port=52000 if is_fwd else 50002,
            dst_port=50002 if is_fwd else 52000,
            transport_protocol="UDP",
            packet_length=180,
            ip_version=4,
            detected_app_protocols=("STUN", "RTP"),
            tls_sni="us-east1.discord.media" if i == 1 else None,
        )
        flow, _ = tracker.process_packet(pkt)
        if i == 25 or i % 50 == 0:
            manager.process_flow(flow)

    sessions = manager.finalize_all()
    assert len(sessions) == 1
    behav_keys = [e.key for e in sessions[0].evidence if e.category == "behavioural"]
    assert len(behav_keys) == len(set(behav_keys))
    assert len(sessions[0].evidence) <= 15


def test_session_correlation_safe_without_local_ips() -> None:
    # Even when local_ips is empty, two flows from the same client to different remote IPs must stay separate.
    client = "192.168.1.50"
    f1 = _make_flow_with_distribution(
        flow_id="UDP:call-1",
        local_ip=client,
        remote_ip="198.51.100.1",
        remote_port=50001,
        local_port=60001,
        duration=15.0,
        fwd_packets=150,
        rev_packets=150,
        avg_size=180.0,
        size_std=40.0,
        avg_iat_ms=50.0,
        iat_std_ms=10.0,
        distribution={"0-99": 20, "100-199": 240, "200-399": 40, "400-799": 0, "800-1199": 0, "1200+": 0},
        protocols={"STUN", "RTP"},
    )
    f2 = _make_flow_with_distribution(
        flow_id="UDP:call-2",
        local_ip=client,
        remote_ip="198.51.100.2",
        remote_port=50002,
        local_port=60002,
        duration=15.0,
        fwd_packets=150,
        rev_packets=150,
        avg_size=180.0,
        size_std=40.0,
        avg_iat_ms=50.0,
        iat_std_ms=10.0,
        distribution={"0-99": 20, "100-199": 240, "200-399": 40, "400-799": 0, "800-1199": 0, "1200+": 0},
        protocols={"STUN", "RTP"},
    )
    manager = SessionManager(inactivity_timeout=30.0, local_ips=set())
    manager.process_flows([f1, f2])
    assert len(manager.finalize_all()) == 2


def _emit_packets(
    tracker: FlowTracker,
    *,
    timestamps: list[float],
    local_ip: str,
    remote_ip: str,
    local_port: int,
    remote_port: int,
    packet_len: int,
    protocols: tuple[str, ...] = ("QUIC", "TLS"),
    sni: str | None = None,
    transport: str = "UDP",
    alternating_ratio: int = 2,
) -> None:
    for idx, ts in enumerate(timestamps):
        is_fwd = (idx % alternating_ratio) != (alternating_ratio - 1)
        pkt = ParsedPacket(
            timestamp=ts,
            src_ip=local_ip if is_fwd else remote_ip,
            dst_ip=remote_ip if is_fwd else local_ip,
            src_port=local_port if is_fwd else remote_port,
            dst_port=remote_port if is_fwd else local_port,
            transport_protocol=transport,
            packet_length=packet_len,
            ip_version=6 if ":" in local_ip else 4,
            detected_app_protocols=protocols,
            tls_sni=sni if idx == 0 else None,
        )
        tracker.process_packet(pkt)


def _uniform_range(start: float, end: float, pps: float) -> list[float]:
    count = max(1, int((end - start) * pps))
    step = 1.0 / pps
    return [start + i * step for i in range(count)]


def test_duration_baseline_browsing_and_youtube_zero_sessions() -> None:
    local_ip = "2001:db8::10"
    tracker = FlowTracker(inactivity_timeout=120.0, local_ips={local_ip})
    # 30s HTTPS browsing
    _emit_packets(
        tracker,
        timestamps=_uniform_range(0.0, 30.0, 4.0),
        local_ip=local_ip,
        remote_ip="203.0.113.10",
        local_port=52000,
        remote_port=443,
        packet_len=650,
        protocols=("TLS",),
        sni="example.com",
        transport="TCP",
    )
    # 30s YouTube asymmetric QUIC streaming
    _emit_packets(
        tracker,
        timestamps=_uniform_range(0.0, 30.0, 10.0),
        local_ip=local_ip,
        remote_ip="2001:4860::443",
        local_port=52783,
        remote_port=443,
        packet_len=1300,
        protocols=("QUIC", "TLS"),
        sni="www.youtube.com",
        alternating_ratio=10,
    )
    manager = SessionManager(inactivity_timeout=30.0, local_ips={local_ip})
    manager.process_flows(tracker.flush_all())
    assert manager.finalize_all() == []


def test_duration_voice_profile_setup_and_lingering_trimmed() -> None:
    # Synthetic timeline modeled on the voice-like reference profile:
    # ~51.88s flow containing setup before ~41s media and lingering packets after.
    from detection.call_detector import CALL_STATUS_POSSIBLE_QUIC
    from metadata.extractor import extract_session_metadata

    local_ip = "2001:db8::10"
    base = 1700002000.0
    setup_ts = [base + 0.0, base + 0.2, base + 1.5, base + 3.0, base + 4.8]
    media_ts = _uniform_range(base + 6.0, base + 47.0, 33.0)  # ~41s active voice-like media
    lingering_ts = [base + 48.5, base + 50.2, base + 51.88]

    tracker = FlowTracker(inactivity_timeout=120.0, local_ips={local_ip})
    _emit_packets(
        tracker,
        timestamps=setup_ts + media_ts + lingering_ts,
        local_ip=local_ip,
        remote_ip="2001:db8:cafe::4df0",
        local_port=61503,
        remote_port=443,
        packet_len=166,
        protocols=("QUIC", "TLS"),
        sni="wt.example.whatsapp.net",
    )
    manager = SessionManager(inactivity_timeout=30.0, local_ips={local_ip})
    manager.process_flows(tracker.flush_all())
    sessions = manager.finalize_all()
    assert len(sessions) == 1

    rec = extract_session_metadata(sessions[0], data_source="synthetic_unit_test")
    assert rec["application"] == "WhatsApp"
    assert rec["call_type"] == "voice"
    assert rec["call_status"] == CALL_STATUS_POSSIBLE_QUIC
    assert rec["call_type_status"] == "inferred_from_metadata"
    assert abs(rec["flow_duration_seconds"] - 51.88) < 0.1
    assert rec["duration_seconds"] == rec["flow_duration_seconds"]
    assert rec["estimated_call_duration_seconds"] is not None
    assert 40.0 <= rec["estimated_call_duration_seconds"] <= 41.5
    assert rec["estimated_call_duration_seconds"] < rec["flow_duration_seconds"] - 9.0
    assert rec["field_provenance"]["flow_duration_seconds"] == "measured"
    assert rec["field_provenance"]["start_time"] == "measured"
    assert rec["field_provenance"]["end_time"] == "measured"
    assert rec["field_provenance"]["estimated_call_duration_seconds"] == "inferred"
    assert rec["field_provenance"]["estimated_call_start_time"] == "inferred"
    assert rec["field_provenance"]["estimated_call_end_time"] == "inferred"


def test_duration_video_profile_setup_burst_and_lingering_trimmed() -> None:
    # Synthetic timeline modeled on the video-like reference profile:
    # ~41.44s flow with a brief isolated setup burst, ~36s media, and lingering teardown.
    from detection.call_detector import CALL_STATUS_POSSIBLE_QUIC
    from metadata.extractor import extract_session_metadata

    local_ip = "2001:db8::10"
    base = 1700003000.0
    setup_burst_ts = [base + i * 0.02 for i in range(12)]  # 0.22s handshake burst (>5 pps, <2s)
    media_ts = _uniform_range(base + 4.0, base + 40.0, 200.0)  # 36s video-like media
    lingering_ts = [base + 41.44]

    tracker = FlowTracker(inactivity_timeout=120.0, local_ips={local_ip})
    _emit_packets(
        tracker,
        timestamps=setup_burst_ts + media_ts + lingering_ts,
        local_ip=local_ip,
        remote_ip="2001:db8:cafe::4df0",
        local_port=62634,
        remote_port=443,
        packet_len=850,
        protocols=("QUIC", "TLS"),
        sni="wt.example.whatsapp.net",
    )
    manager = SessionManager(inactivity_timeout=30.0, local_ips={local_ip})
    manager.process_flows(tracker.flush_all())
    sessions = manager.finalize_all()
    assert len(sessions) == 1

    rec = extract_session_metadata(sessions[0], data_source="synthetic_unit_test")
    assert rec["application"] == "WhatsApp"
    assert rec["call_type"] == "video"
    assert rec["call_status"] == CALL_STATUS_POSSIBLE_QUIC
    assert abs(rec["flow_duration_seconds"] - 41.44) < 0.1
    assert rec["estimated_call_duration_seconds"] is not None
    assert 35.5 <= rec["estimated_call_duration_seconds"] <= 36.5
    assert rec["duration_estimation_method"] == "single_active_media_segment"


def test_duration_short_pause_bridged_without_splitting_session() -> None:
    from metadata.extractor import extract_session_metadata

    local_ip = "192.168.1.10"
    base = 1700004000.0
    part1 = _uniform_range(base + 0.0, base + 15.0, 20.0)
    # 2.0s pause (<= default media_inactivity_gap of 3.0s)
    part2 = _uniform_range(base + 17.0, base + 32.0, 20.0)

    tracker = FlowTracker(inactivity_timeout=120.0, local_ips={local_ip})
    _emit_packets(
        tracker,
        timestamps=part1 + part2,
        local_ip=local_ip,
        remote_ip="198.51.100.7",
        local_port=51000,
        remote_port=50002,
        packet_len=180,
        protocols=("STUN", "RTP"),
        sni="us-east1.discord.media",
    )
    manager = SessionManager(
        inactivity_timeout=30.0,
        media_inactivity_gap=3.0,
        local_ips={local_ip},
    )
    manager.process_flows(tracker.flush_all())
    sessions = manager.finalize_all()
    assert len(sessions) == 1

    rec = extract_session_metadata(sessions[0], data_source="synthetic_unit_test")
    assert len(rec["media_activity_periods"]) == 1
    assert rec["duration_estimation_method"] == "single_active_media_segment"
    assert 31.5 <= rec["estimated_call_duration_seconds"] <= 32.2


def test_duration_multiple_distinct_media_periods() -> None:
    from metadata.extractor import extract_session_metadata

    local_ip = "192.168.1.10"
    base = 1700005000.0
    part1 = _uniform_range(base + 2.0, base + 14.0, 20.0)   # 12s
    # 8.0s silent gap (> media_inactivity_gap=3.0s)
    part2 = _uniform_range(base + 22.0, base + 40.0, 20.0)  # 18s

    tracker = FlowTracker(inactivity_timeout=120.0, local_ips={local_ip})
    _emit_packets(
        tracker,
        timestamps=[base] + part1 + part2 + [base + 44.0],
        local_ip=local_ip,
        remote_ip="198.51.100.8",
        local_port=51001,
        remote_port=50002,
        packet_len=180,
        protocols=("STUN", "RTP"),
        sni="us-west1.discord.media",
    )
    manager = SessionManager(
        inactivity_timeout=30.0,
        media_inactivity_gap=3.0,
        local_ips={local_ip},
    )
    manager.process_flows(tracker.flush_all())
    sessions = manager.finalize_all()
    assert len(sessions) == 1

    rec = extract_session_metadata(sessions[0], data_source="synthetic_unit_test")
    assert abs(rec["flow_duration_seconds"] - 44.0) < 0.1
    assert len(rec["media_activity_periods"]) == 2
    assert rec["duration_estimation_method"] == "sum_of_active_media_segments"
    # Active time is ~12s + ~18s = ~30s (excluding setup, 8s gap, and trailing packet).
    assert 29.0 <= rec["estimated_call_duration_seconds"] <= 30.5


def test_duration_unavailable_when_timestamps_missing_or_insufficient() -> None:
    from metadata.extractor import extract_session_metadata
    from sessions.session_manager import estimate_media_activity_duration

    # Flow constructed without per-packet timestamp bins (simulating missing timestamps)
    no_bins_flow = _make_flow_with_distribution(
        flow_id="UDP:no-bins",
        local_ip="192.168.1.10",
        remote_ip="198.51.100.9",
        remote_port=50002,
        local_port=52000,
        duration=20.0,
        fwd_packets=200,
        rev_packets=200,
        avg_size=180.0,
        size_std=20.0,
        avg_iat_ms=50.0,
        iat_std_ms=10.0,
        distribution={"0-99": 0, "100-199": 400, "200-399": 0, "400-799": 0, "800-1199": 0, "1200+": 0},
        protocols={"STUN", "RTP"},
    )
    est = estimate_media_activity_duration([no_bins_flow])
    assert est.available is False
    assert est.estimated_duration_seconds is None

    manager = SessionManager(inactivity_timeout=30.0, local_ips={"192.168.1.10"})
    manager.process_flows([no_bins_flow])
    sessions = manager.finalize_all()
    assert len(sessions) == 1

    rec = extract_session_metadata(sessions[0], data_source="synthetic_unit_test")
    assert rec["flow_duration_seconds"] == 20.0
    assert rec["estimated_call_duration_seconds"] is None
    assert rec["estimated_call_start_time"] is None
    assert rec["estimated_call_end_time"] is None
    assert rec["field_provenance"]["flow_duration_seconds"] == "measured"
    assert rec["field_provenance"]["estimated_call_duration_seconds"] == "unavailable"
    assert rec["field_provenance"]["estimated_call_start_time"] == "unavailable"
    assert rec["field_provenance"]["estimated_call_end_time"] == "unavailable"
    assert rec["field_provenance"]["call_initiation_direction"] == "unavailable"

    # Sparse activity below min_active_pps also reports unavailable instead of inventing a duration.
    sparse_tracker = FlowTracker(inactivity_timeout=120.0, local_ips={"192.168.1.10"})
    _emit_packets(
        sparse_tracker,
        timestamps=_uniform_range(100.0, 120.0, 2.0),  # 2 pps < default 5 pps
        local_ip="192.168.1.10",
        remote_ip="198.51.100.12",
        local_port=52001,
        remote_port=50002,
        packet_len=180,
        protocols=("STUN", "RTP"),
    )
    sparse_flow = sparse_tracker.flush_all()[0]
    sparse_est = estimate_media_activity_duration([sparse_flow], min_active_pps=5.0)
    assert sparse_est.available is False
    assert sparse_est.estimated_duration_seconds is None


def test_adaptive_threshold_preserves_voice_43_to_46_pps() -> None:
    from sessions.session_manager import estimate_media_activity_duration

    local_ip = "2001:db8::10"
    base = 1700006000.0
    setup_ts = [base + 0.0, base + 2.0, base + 4.0, base + 6.0]  # <5 pps sparse setup
    media_ts = _uniform_range(base + 8.0, base + 43.6, 44.0)      # ~35.6s at ~44 pps
    trail_ts = [base + 45.0, base + 46.8]                          # <5 pps sparse trail

    tracker = FlowTracker(inactivity_timeout=120.0, local_ips={local_ip})
    _emit_packets(
        tracker,
        timestamps=setup_ts + media_ts + trail_ts,
        local_ip=local_ip,
        remote_ip="2001:db8:cafe::4df0",
        local_port=64639,
        remote_port=443,
        packet_len=175,
        protocols=("QUIC", "TLS"),
        sni="wt.example.whatsapp.net",
    )
    flow = tracker.flush_all()[0]
    est = estimate_media_activity_duration([flow], min_active_pps=5.0, max_pause_gap_seconds=3.0)
    assert est.available is True
    assert len(est.periods) == 1
    assert est.method == "single_active_media_segment"
    # 0.10 * 44 = 4.4 <= 5.0, so effective threshold remains 5.0 pps (unchanged voice estimate).
    assert "floor 5.0 pps" in est.reason
    assert ">= 5.0 pps" in est.reason
    assert 35.4 <= est.estimated_duration_seconds <= 35.8


def test_adaptive_threshold_excludes_video_setup_burst_gap_above_3s() -> None:
    from sessions.session_manager import estimate_media_activity_duration

    local_ip = "2001:db8::10"
    base = 1700007000.0
    # Synthetic Video V2-like setup burst: ~2.4s at ~17.5 pps, 3.29s gap (>3.0s), then 35s @ 300 pps.
    setup_burst = _uniform_range(base + 0.0, base + 2.4, 17.5)
    media_ts = _uniform_range(base + 5.69, base + 40.69, 300.0)
    trail_ts = [base + 42.0, base + 45.0, base + 53.0]

    tracker = FlowTracker(inactivity_timeout=120.0, local_ips={local_ip})
    _emit_packets(
        tracker,
        timestamps=setup_burst + media_ts + trail_ts,
        local_ip=local_ip,
        remote_ip="2001:db8:cafe::4df0",
        local_port=54104,
        remote_port=443,
        packet_len=850,
        protocols=("QUIC", "TLS"),
        sni="wt.example.whatsapp.net",
    )
    flow = tracker.flush_all()[0]
    est = estimate_media_activity_duration([flow], min_active_pps=5.0, max_pause_gap_seconds=3.0)
    assert est.available is True
    assert len(est.periods) == 1
    assert est.method == "single_active_media_segment"
    assert est.estimated_start_time >= base + 5.5
    assert 34.8 <= est.estimated_duration_seconds <= 35.3


def test_adaptive_threshold_excludes_video_setup_burst_gap_below_3s() -> None:
    from sessions.session_manager import estimate_media_activity_duration

    local_ip = "2001:db8::10"
    base = 1700008000.0
    # Synthetic setup burst (~2.4s @ 17.5 pps) with a SHORT 2.0s gap (<3.0s) before 38s @ 300 pps.
    # Previously the flat 5.0 pps floor allowed bridging into one ~42.4s segment.
    setup_burst = _uniform_range(base + 0.0, base + 2.4, 17.5)
    media_ts = _uniform_range(base + 4.4, base + 42.4, 300.0)
    trail_ts = [base + 44.0, base + 48.0, base + 50.8]

    tracker = FlowTracker(inactivity_timeout=120.0, local_ips={local_ip})
    _emit_packets(
        tracker,
        timestamps=setup_burst + media_ts + trail_ts,
        local_ip=local_ip,
        remote_ip="2001:db8:cafe::4df0",
        local_port=60093,
        remote_port=443,
        packet_len=820,
        protocols=("QUIC", "TLS"),
        sni="wt.example.whatsapp.net",
    )
    flow = tracker.flush_all()[0]
    est = estimate_media_activity_duration([flow], min_active_pps=5.0, max_pause_gap_seconds=3.0)
    assert est.available is True
    assert len(est.periods) == 1
    assert est.method == "single_active_media_segment"
    # Setup burst must be filtered before gap bridging, keeping start near base + 4.4s.
    assert est.estimated_start_time >= base + 4.3
    assert 37.8 <= est.estimated_duration_seconds <= 38.3


def test_adaptive_threshold_handles_insufficient_bins_safely() -> None:
    from sessions.session_manager import estimate_media_activity_duration

    assert estimate_media_activity_duration([]).available is False

    # Single active 1s bin (< min_segment_duration_seconds=2.0s) stays safely unavailable.
    tracker = FlowTracker(inactivity_timeout=120.0, local_ips={"192.168.1.10"})
    _emit_packets(
        tracker,
        timestamps=[100.0 + i * 0.05 for i in range(15)],
        local_ip="192.168.1.10",
        remote_ip="198.51.100.15",
        local_port=52002,
        remote_port=50002,
        packet_len=180,
        protocols=("STUN", "RTP"),
    )
    flow = tracker.flush_all()[0]
    est = estimate_media_activity_duration([flow], min_active_pps=5.0, min_segment_duration_seconds=2.0)
    assert est.available is False
    assert est.estimated_duration_seconds is None


def test_voice_with_14_to_15_pps_setup_burst_documented_limitation() -> None:
    # Reproduces the Voice V4 pattern: ~2.5s setup burst at ~14.5 pps, 4.5s gap, then 37s @ 40 pps.
    # Because 0.10 * ~40 = 4.0 <= floor 5.0 pps, effective_min_pps clamps at 5.0 pps and
    # the 14.5 pps pre-call setup burst is currently still retained as a separate period.
    from sessions.session_manager import estimate_media_activity_duration

    local_ip = "2001:db8::10"
    base = 1700009000.0
    setup_burst = _uniform_range(base + 0.0, base + 2.5, 14.5)
    media_ts = _uniform_range(base + 7.0, base + 44.0, 40.0)
    trail_ts = [base + 46.0, base + 48.0]

    tracker = FlowTracker(inactivity_timeout=120.0, local_ips={local_ip})
    _emit_packets(
        tracker,
        timestamps=setup_burst + media_ts + trail_ts,
        local_ip=local_ip,
        remote_ip="2001:db8:cafe::4df0",
        local_port=59001,
        remote_port=443,
        packet_len=180,
        protocols=("QUIC", "TLS"),
        sni="wt.example.whatsapp.net",
    )
    flow = tracker.flush_all()[0]
    est = estimate_media_activity_duration([flow], min_active_pps=5.0, max_pause_gap_seconds=3.0)
    assert est.available is True
    assert "floor 5.0 pps" in est.reason
    assert len(est.periods) == 2
    assert est.method == "sum_of_active_media_segments"
    # Estimated sum (~2.43s + ~36.98s = ~39.4s) exceeds the 37s media period due to setup burst.
    assert est.estimated_duration_seconds > 38.5


def test_voice_to_video_transition_within_one_session() -> None:
    # Mixed session: 15s voice at 25 pps immediately followed by 25s video at 300 pps.
    # Because video bins form the majority, median_pps is ~300 pps -> effective_min_pps ~30 pps,
    # documenting the known risk that lower-rate voice seconds (<30 pps) are trimmed.
    from sessions.session_manager import estimate_media_activity_duration

    local_ip = "2001:db8::10"
    base = 1700010000.0
    voice_ts = _uniform_range(base + 0.0, base + 15.0, 25.0)
    video_ts = _uniform_range(base + 15.0, base + 40.0, 300.0)

    tracker = FlowTracker(inactivity_timeout=120.0, local_ips={local_ip})
    _emit_packets(
        tracker,
        timestamps=voice_ts + video_ts,
        local_ip=local_ip,
        remote_ip="2001:db8:cafe::4df0",
        local_port=59002,
        remote_port=443,
        packet_len=500,
        protocols=("QUIC", "TLS"),
        sni="wt.example.whatsapp.net",
    )
    flow = tracker.flush_all()[0]
    est = estimate_media_activity_duration([flow], min_active_pps=5.0, max_pause_gap_seconds=3.0)
    assert est.available is True
    assert len(est.periods) == 1
    assert ">= 30.0 pps" in est.reason
    # Video portion (~25s) dominates the estimate; 25 pps voice bins fall below 30.0 pps.
    assert 24.5 <= est.estimated_duration_seconds <= 26.0


def test_setup_burst_dominating_majority_of_active_bins() -> None:
    # Edge case: 12s setup burst @ 17.5 pps (>50% of active bins), 2.0s gap, then 10s video @ 300 pps.
    # median_pps reflects the setup burst (~18 pps), so effective_min_pps drops to floor 5.0 pps
    # and bridges setup + gap + video into one segment (known single-pass median edge case).
    from sessions.session_manager import estimate_media_activity_duration

    local_ip = "2001:db8::10"
    base = 1700011000.0
    long_setup = _uniform_range(base + 0.0, base + 12.0, 17.5)
    video_ts = _uniform_range(base + 14.0, base + 24.0, 300.0)

    tracker = FlowTracker(inactivity_timeout=120.0, local_ips={local_ip})
    _emit_packets(
        tracker,
        timestamps=long_setup + video_ts,
        local_ip=local_ip,
        remote_ip="2001:db8:cafe::4df0",
        local_port=59003,
        remote_port=443,
        packet_len=800,
        protocols=("QUIC", "TLS"),
        sni="wt.example.whatsapp.net",
    )
    flow = tracker.flush_all()[0]
    est = estimate_media_activity_duration([flow], min_active_pps=5.0, max_pause_gap_seconds=3.0)
    assert est.available is True
    assert "floor 5.0 pps" in est.reason
    assert len(est.periods) == 1
    assert est.estimated_duration_seconds >= 23.5


def test_overlapping_activity_bins_multiple_flows_no_double_counting() -> None:
    from sessions.session_manager import estimate_media_activity_duration

    local_ip = "192.168.1.10"
    base = 1700012000.0
    t1 = FlowTracker(inactivity_timeout=120.0, local_ips={local_ip})
    t2 = FlowTracker(inactivity_timeout=120.0, local_ips={local_ip})

    # Two overlapping 20s flows (e.g., concurrent voice + video streams to the same relay).
    _emit_packets(
        t1,
        timestamps=_uniform_range(base + 0.0, base + 20.0, 30.0),  # 600 pkts
        local_ip=local_ip,
        remote_ip="198.51.100.7",
        local_port=51001,
        remote_port=50002,
        packet_len=180,
        protocols=("STUN", "RTP"),
    )
    _emit_packets(
        t2,
        timestamps=_uniform_range(base + 0.0, base + 20.0, 50.0),  # 1000 pkts
        local_ip=local_ip,
        remote_ip="198.51.100.7",
        local_port=51002,
        remote_port=50004,
        packet_len=900,
        protocols=("STUN", "RTP"),
    )
    flow1 = t1.flush_all()[0]
    flow2 = t2.flush_all()[0]
    est = estimate_media_activity_duration([flow1, flow2], min_active_pps=5.0, max_pause_gap_seconds=3.0)
    assert est.available is True
    assert len(est.periods) == 1
    assert 19.5 <= est.estimated_duration_seconds <= 20.2
    assert est.periods[0].packet_count == flow1.total_packets + flow2.total_packets


def test_non_finite_timestamps_ignored_in_activity_bins() -> None:
    from sessions.session_manager import estimate_media_activity_duration

    local_ip = "192.168.1.10"
    tracker = FlowTracker(inactivity_timeout=120.0, local_ips={local_ip})
    for bad_ts in (float("nan"), float("inf"), float("-inf")):
        tracker.process_packet(
            ParsedPacket(
                timestamp=bad_ts,
                src_ip=local_ip,
                dst_ip="198.51.100.8",
                src_port=52010,
                dst_port=50002,
                transport_protocol="UDP",
                packet_length=180,
                ip_version=4,
                detected_app_protocols=("STUN", "RTP"),
            )
        )
    flow = tracker.flush_all()[0]
    assert flow.activity_bins == {}
    est = estimate_media_activity_duration([flow])
    assert est.available is False
    assert est.estimated_duration_seconds is None


def test_high_rate_video_quic_320_to_400_pps_accepted() -> None:
    from detection.app_classifier import ApplicationClassifier
    from detection.call_detector import CALL_STATUS_POSSIBLE_QUIC, CallDetector

    local_ip = "2001:db8::10"
    clf = ApplicationClassifier()
    det = CallDetector()

    # 360 pps paced video-like QUIC flow (14,400 pkts / 40s), high 800-1199B share, <1% 1200+B.
    video_flow = _make_flow_with_distribution(
        flow_id="UDP:wa-video-360pps",
        local_ip=local_ip,
        remote_ip="2001:db8:cafe::4df0",
        remote_port=443,
        local_port=61234,
        duration=40.0,
        fwd_packets=7600,
        rev_packets=6800,
        avg_size=850.0,
        size_std=380.0,
        avg_iat_ms=2.78,
        iat_std_ms=28.0,
        distribution={"0-99": 1200, "100-199": 1400, "200-399": 900, "400-799": 300, "800-1199": 10500, "1200+": 100},
        protocols={"QUIC", "TLS"},
        sni="wt.example.whatsapp.net",
    )
    c = clf.classify_flow(video_flow)
    d = det.evaluate_flow(video_flow, c)
    assert c.application == "WhatsApp"
    assert c.real_time_media_score >= 0.60
    assert d.is_call_candidate is True
    assert d.call_status == CALL_STATUS_POSSIBLE_QUIC
    assert d.call_type == "video"


def test_high_rate_youtube_and_bulk_udp_remain_rejected() -> None:
    from detection.app_classifier import ApplicationClassifier
    from detection.call_detector import CALL_STATUS_NOT_A_CALL, CallDetector

    local_ip = "2001:db8::10"
    clf = ApplicationClassifier()
    det = CallDetector()

    # 1. High-rate YouTube/HTTP3 bulk streaming (380 pps, MTU-chunked, asymmetric).
    yt_bulk = _make_flow_with_distribution(
        flow_id="UDP:yt-380pps",
        local_ip=local_ip,
        remote_ip="2001:4860::443",
        remote_port=443,
        local_port=55100,
        duration=40.0,
        fwd_packets=2200,
        rev_packets=13000,
        avg_size=1180.0,
        size_std=420.0,
        avg_iat_ms=2.63,
        iat_std_ms=15.0,
        distribution={"0-99": 2200, "100-199": 200, "200-399": 100, "400-799": 200, "800-1199": 500, "1200+": 12000},
        protocols={"QUIC", "TLS"},
        sni="www.youtube.com",
    )
    c1 = clf.classify_flow(yt_bulk)
    d1 = det.evaluate_flow(yt_bulk, c1)
    assert d1.is_call_candidate is False
    assert d1.call_status == CALL_STATUS_NOT_A_CALL

    # 2. Generic high-rate large-packet UDP burst (>500 pps, 1200+B heavy) remains penalized & rejected.
    udp_burst = _make_flow_with_distribution(
        flow_id="UDP:generic-600pps",
        local_ip=local_ip,
        remote_ip="203.0.113.77",
        remote_port=9000,
        local_port=55200,
        duration=20.0,
        fwd_packets=6000,
        rev_packets=6000,
        avg_size=1220.0,
        size_std=200.0,
        avg_iat_ms=1.67,
        iat_std_ms=12.0,
        distribution={"0-99": 200, "100-199": 100, "200-399": 100, "400-799": 200, "800-1199": 1400, "1200+": 10000},
        protocols=set(),
    )
    c2 = clf.classify_flow(udp_burst)
    d2 = det.evaluate_flow(udp_burst, c2)
    assert d2.is_call_candidate is False
    assert d2.call_status == CALL_STATUS_NOT_A_CALL

    # 3. High-rate 360 pps generic MTU-chunked UDP without paced 800-1199B profile must NOT gain +0.15.
    udp_mtu_360 = _make_flow_with_distribution(
        flow_id="UDP:generic-mtu-360pps",
        local_ip=local_ip,
        remote_ip="203.0.113.78",
        remote_port=9001,
        local_port=55201,
        duration=20.0,
        fwd_packets=3600,
        rev_packets=3600,
        avg_size=1240.0,
        size_std=300.0,
        avg_iat_ms=2.78,
        iat_std_ms=20.0,
        distribution={"0-99": 200, "100-199": 100, "200-399": 100, "400-799": 100, "800-1199": 700, "1200+": 6000},
        protocols=set(),
    )
    c3 = clf.classify_flow(udp_mtu_360)
    d3 = det.evaluate_flow(udp_mtu_360, c3)
    assert d3.is_call_candidate is False
    assert d3.call_status == CALL_STATUS_NOT_A_CALL


def test_voice_call_detection_unchanged_after_pps_fix() -> None:
    from detection.app_classifier import ApplicationClassifier
    from detection.call_detector import CALL_STATUS_POSSIBLE_QUIC, CallDetector

    local_ip = "2001:db8::10"
    clf = ApplicationClassifier()
    det = CallDetector()

    voice_flow = _make_flow_with_distribution(
        flow_id="UDP:wa-voice-unchanged",
        local_ip=local_ip,
        remote_ip="2001:db8:cafe::4df0",
        remote_port=443,
        local_port=64367,
        duration=49.4,
        fwd_packets=718,
        rev_packets=630,
        avg_size=190.3,
        size_std=130.1,
        avg_iat_ms=36.7,
        iat_std_ms=182.5,
        distribution={"0-99": 205, "100-199": 700, "200-399": 341, "400-799": 97, "800-1199": 0, "1200+": 5},
        protocols={"QUIC", "TLS"},
        sni="wt.example.whatsapp.net",
    )
    c = clf.classify_flow(voice_flow)
    d = det.evaluate_flow(voice_flow, c)
    assert c.application == "WhatsApp"
    assert c.app_confidence == 0.65
    assert c.real_time_media_score == 0.65
    assert d.is_call_candidate is True
    assert d.call_status == CALL_STATUS_POSSIBLE_QUIC
    assert d.call_confidence == 0.65
    assert d.call_type == "voice"
