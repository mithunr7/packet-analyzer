"""Tests for hybrid explainable application classification."""

from __future__ import annotations

import pytest

from detection.app_classifier import (
    STATUS_CONFIRMED,
    STATUS_PROBABLE,
    STATUS_UNKNOWN,
    ApplicationClassifier,
    domain_matches,
)
from processing.flow_tracker import FlowTracker
from processing.packet_parser import ParsedPacket


def _build_udp_flow(
    *,
    remote_ip: str = "198.51.100.10",
    remote_port: int = 40000,
    packet_count: int = 80,
    interval: float = 0.02,
    fwd_size: int = 180,
    rev_size: int = 190,
    app_protos: tuple[str, ...] = ("RTP",),
    sni: str | None = None,
    dns_domains: tuple[str, ...] = (),
    transport: str = "UDP",
):
    tracker = FlowTracker(inactivity_timeout=120.0, local_ips={"192.168.1.10"})
    for i in range(packet_count):
        ts = 1000.0 + i * interval
        if i % 2 == 0:
            pkt = ParsedPacket(
                timestamp=ts,
                src_ip="192.168.1.10",
                dst_ip=remote_ip,
                src_port=52000,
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
                dst_ip="192.168.1.10",
                src_port=remote_port,
                dst_port=52000,
                transport_protocol=transport,
                packet_length=rev_size,
                ip_version=4,
                detected_app_protocols=app_protos,
            )
        flow, _ = tracker.process_packet(pkt)
    if dns_domains:
        flow.dns_domains.update(dns_domains)
    return flow


def test_domain_matches_prevents_spoofed_suffixes() -> None:
    assert domain_matches("whatsapp.com", "whatsapp.com") is True
    assert domain_matches("chat.whatsapp.com", "whatsapp.com") is True
    assert domain_matches("notwhatsapp.com", "whatsapp.com") is False
    assert domain_matches("evil-discord.media", "discord.media") is False
    assert domain_matches("us-west1.discord.media.", "discord.media") is True


@pytest.mark.parametrize(
    ("app_name", "sni"),
    [
        ("WhatsApp", "g.whatsapp.net"),
        ("Signal", "sfu.voip.signal.org"),
        ("Discord", "us-east1.discord.media"),
        ("Instagram", "i.instagram.com"),
        ("Telegram", "api.telegram.org"),
        ("Google Meet", "meet.google.com"),
    ],
)
def test_all_six_applications_classified_via_dedicated_sni(app_name: str, sni: str) -> None:
    classifier = ApplicationClassifier()
    flow = _build_udp_flow(sni=sni, packet_count=100, interval=0.1, app_protos=("STUN", "DTLS"))
    result = classifier.classify_flow(flow)
    assert result.application == app_name
    assert result.classification_status == STATUS_CONFIRMED
    assert result.app_confidence >= 0.65
    assert result.confidence == result.app_confidence
    assert result.real_time_media_score >= 0.60
    assert any(e.category == "infrastructure" for e in result.evidence)
    assert any(e.category == "protocol" for e in result.evidence)
    assert any(e.category == "behavioural" for e in result.evidence)


def test_dns_only_dedicated_domain_yields_probable_or_confirmed() -> None:
    classifier = ApplicationClassifier()
    flow = _build_udp_flow(
        dns_domains=("api.telegram.org",),
        packet_count=60,
        interval=0.2,
        app_protos=(),
    )
    result = classifier.classify_flow(flow)
    assert result.application == "Telegram"
    assert result.classification_status in (STATUS_PROBABLE, STATUS_CONFIRMED)
    assert result.confidence >= 0.50


def test_shared_infrastructure_does_not_uniquely_identify_app() -> None:
    classifier = ApplicationClassifier()
    for shared_domain in ("edge-star.fbcdn.net", "fonts.gstatic.com", "stun.l.google.com"):
        flow = _build_udp_flow(sni=shared_domain, packet_count=60, interval=0.15, app_protos=("STUN",))
        result = classifier.classify_flow(flow)
        assert result.application == "Unknown"
        assert result.classification_status == STATUS_UNKNOWN
        assert result.is_shared_infrastructure is True
        assert any(e.category == "shared_infrastructure" for e in result.evidence)


def test_google_meet_specific_googleapis_takes_precedence_over_shared() -> None:
    classifier = ApplicationClassifier()
    flow = _build_udp_flow(sni="meetings.googleapis.com", packet_count=60, interval=0.15, app_protos=("DTLS",))
    result = classifier.classify_flow(flow)
    assert result.application == "Google Meet"
    assert result.classification_status == STATUS_CONFIRMED


def test_behavioural_voip_without_domain_remains_unknown() -> None:
    classifier = ApplicationClassifier()
    flow = _build_udp_flow(packet_count=400, interval=0.02, app_protos=("STUN", "DTLS", "RTP"))
    result = classifier.classify_flow(flow)
    assert result.application == "Unknown"
    assert result.classification_status == STATUS_UNKNOWN
    assert result.real_time_media_score >= 0.65
