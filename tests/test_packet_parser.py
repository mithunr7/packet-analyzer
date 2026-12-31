"""Tests for packet metadata parsing and DNS correlation cache."""

from __future__ import annotations

from capture.packet_capture import TSHARK_FIELDS, parse_interface_list, resolve_interface
from processing.packet_parser import DNSCache, PacketParser


def _make_row(**overrides: str) -> list[str]:
    row = [""] * len(TSHARK_FIELDS)
    for name, value in overrides.items():
        row[TSHARK_FIELDS.index(name)] = value
    return row


def test_parse_ipv4_udp_stun_packet() -> None:
    parser = PacketParser()
    row = _make_row(
        **{
            "frame.time_epoch": "1700000000.125",
            "frame.len": "180",
            "frame.protocols": "eth:ethertype:ip:udp:stun",
            "ip.src": "192.168.1.10",
            "ip.dst": "203.0.113.5",
            "udp.srcport": "51234",
            "udp.dstport": "3478",
            "stun.type": "0x0001",
        }
    )
    pkt = parser.parse_tshark_fields(row)
    assert pkt is not None
    assert pkt.timestamp == 1700000000.125
    assert pkt.src_ip == "192.168.1.10"
    assert pkt.dst_ip == "203.0.113.5"
    assert pkt.src_port == 51234
    assert pkt.dst_port == 3478
    assert pkt.transport_protocol == "UDP"
    assert pkt.packet_length == 180
    assert pkt.ip_version == 4
    assert "STUN" in pkt.detected_app_protocols
    assert pkt.stun_type == "0x0001"


def test_parse_ipv4_turn_allocate_detection() -> None:
    parser = PacketParser()
    row = _make_row(
        **{
            "frame.time_epoch": "1700000001.000",
            "frame.len": "140",
            "frame.protocols": "eth:ethertype:ip:udp:stun",
            "ip.src": "192.168.1.10",
            "ip.dst": "198.51.100.7",
            "udp.srcport": "52000",
            "udp.dstport": "3478",
            "stun.type": "0x0003",  # TURN Allocate Request
        }
    )
    pkt = parser.parse_tshark_fields(row)
    assert pkt is not None
    assert "STUN" in pkt.detected_app_protocols
    assert "TURN" in pkt.detected_app_protocols


def test_parse_ipv6_tcp_tls_sni() -> None:
    parser = PacketParser()
    row = _make_row(
        **{
            "frame.time_epoch": "1700000002.5",
            "frame.len": "517",
            "frame.protocols": "eth:ethertype:ipv6:tcp:tls",
            "ipv6.src": "2001:0db8::0001",
            "ipv6.dst": "2001:db8::99",
            "tcp.srcport": "54000",
            "tcp.dstport": "443",
            "tls.handshake.extensions_server_name": "Meet.Google.COM.",
        }
    )
    pkt = parser.parse_tshark_fields(row)
    assert pkt is not None
    assert pkt.ip_version == 6
    assert pkt.src_ip == "2001:db8::1"
    assert pkt.dst_ip == "2001:db8::99"
    assert pkt.transport_protocol == "TCP"
    assert pkt.tls_sni == "meet.google.com"
    assert "TLS" in pkt.detected_app_protocols


def test_parse_dns_response_and_cache_cname_chain() -> None:
    parser = PacketParser()
    cache = DNSCache(ttl_seconds=60.0)

    resp_row = _make_row(
        **{
            "frame.time_epoch": "100.0",
            "frame.len": "120",
            "frame.protocols": "eth:ethertype:ip:udp:dns",
            "ip.src": "8.8.8.8",
            "ip.dst": "192.168.1.10",
            "udp.srcport": "53",
            "udp.dstport": "55555",
            "dns.flags.response": "True",
            "dns.qry.name": "us-east1.discord.media.",
            "dns.cname": "edge.voice.example.net.",
            "dns.a": "198.51.100.42,198.51.100.43",
        }
    )
    pkt = parser.parse_tshark_fields(resp_row)
    assert pkt is not None
    assert pkt.dns_is_response is True
    assert pkt.dns_query_names == ("us-east1.discord.media",)
    assert pkt.dns_resolved_ips == ("198.51.100.42", "198.51.100.43")

    cache.record_packet(pkt)
    assert "us-east1.discord.media" in cache.lookup("198.51.100.42", current_time=110.0)
    assert "us-east1.discord.media" in cache.lookup("198.51.100.43", current_time=159.0)
    assert cache.lookup("198.51.100.42", current_time=200.0) == set()


def test_parse_malformed_and_non_ip_rows() -> None:
    parser = PacketParser()
    assert parser.parse_tshark_fields("") is None
    assert parser.parse_tshark_fields(["bad", "row"]) is None
    assert parser.parse_tshark_fields(_make_row(**{"frame.time_epoch": "not-a-float"})) is None
    assert (
        parser.parse_tshark_fields(
            _make_row(**{"frame.time_epoch": "100.0", "frame.len": "60", "frame.protocols": "eth:arp"})
        )
        is None
    )


def test_parse_interface_list_and_resolve() -> None:
    sample = (
        "1. \\Device\\NPF_{AAA} (Wi-Fi)\n"
        "2. \\Device\\NPF_Loopback (Adapter for loopback traffic capture)\n"
    )
    ifaces = parse_interface_list(sample)
    assert len(ifaces) == 2
    assert resolve_interface(1, ifaces).description == "Wi-Fi"
    assert resolve_interface("loopback", ifaces).index == 2
    assert resolve_interface(r"\Device\NPF_{AAA}", ifaces).index == 1


def test_parse_non_finite_timestamps_rejected() -> None:
    """Reject nan, inf, and -inf epoch timestamps while preserving valid timestamps."""
    parser = PacketParser()
    for token in ("nan", "inf", "-inf"):
        row = _make_row(
            **{
                "frame.time_epoch": token,
                "frame.len": "120",
                "frame.protocols": "eth:ethertype:ip:udp",
                "ip.src": "192.168.1.10",
                "ip.dst": "198.51.100.5",
                "udp.srcport": "51000",
                "udp.dstport": "443",
            }
        )
        assert parser.parse_tshark_fields(row) is None

    for valid_ts in ("1700000000.125", "0.0", "123.456"):
        row = _make_row(
            **{
                "frame.time_epoch": valid_ts,
                "frame.len": "120",
                "frame.protocols": "eth:ethertype:ip:udp",
                "ip.src": "192.168.1.10",
                "ip.dst": "198.51.100.5",
                "udp.srcport": "51000",
                "udp.dstport": "443",
            }
        )
        pkt = parser.parse_tshark_fields(row)
        assert pkt is not None
        assert pkt.timestamp == float(valid_ts)
