"""Packet metadata parser and DNS-to-IP correlation cache."""

from __future__ import annotations

import ipaddress
import math
import socket
from collections import defaultdict
from dataclasses import dataclass, field

from capture.packet_capture import TSHARK_FIELDS

_FIELD_INDEX: dict[str, int] = {name: idx for idx, name in enumerate(TSHARK_FIELDS)}

_APP_PROTOCOL_MAP: dict[str, str] = {
    "stun": "STUN",
    "turnchannel": "TURN",
    "dtls": "DTLS",
    "rtp": "RTP",
    "rtcp": "RTCP",
    "quic": "QUIC",
    "tls": "TLS",
    "ssl": "TLS",
    "dns": "DNS",
    "sip": "SIP",
    "sdp": "SDP",
    "http": "HTTP",
    "http2": "HTTP",
    "http3": "HTTP",
}


@dataclass(frozen=True)
class ParsedPacket:
    """Normalized packet metadata without retaining full packet payloads."""

    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    transport_protocol: str
    packet_length: int
    ip_version: int
    protocols: tuple[str, ...] = field(default_factory=tuple)
    detected_app_protocols: tuple[str, ...] = field(default_factory=tuple)
    dns_is_response: bool = False
    dns_query_names: tuple[str, ...] = field(default_factory=tuple)
    dns_resolved_ips: tuple[str, ...] = field(default_factory=tuple)
    dns_cnames: tuple[str, ...] = field(default_factory=tuple)
    tls_sni: str | None = None
    stun_type: str | None = None
    dtls_content_type: str | None = None
    rtp_payload_type: int | None = None


def _normalize_domain(domain: str) -> str:
    return domain.strip().lower().rstrip(".")


def _split_csv(value: str) -> list[str]:
    if not value:
        return []
    return [item.strip() for item in value.split(",") if item.strip()]


def _first_valid_ip(value: str) -> tuple[str, int] | None:
    for candidate in _split_csv(value):
        try:
            addr = ipaddress.ip_address(candidate)
            return str(addr), addr.version
        except ValueError:
            continue
    return None


def _first_int(value: str, default: int = 0) -> int:
    for candidate in _split_csv(value):
        try:
            return int(candidate)
        except ValueError:
            continue
    return default


def _parse_bool(value: str) -> bool:
    for candidate in _split_csv(value):
        low = candidate.lower()
        if low in ("1", "true", "yes"):
            return True
    return False


class DNSCache:
    """Correlates DNS query domains and CNAMEs to resolved IP addresses with TTL."""

    def __init__(self, ttl_seconds: float = 3600.0) -> None:
        self.ttl_seconds = ttl_seconds
        self._ip_to_domains: dict[str, dict[str, float]] = defaultdict(dict)
        self._cname_to_queries: dict[str, dict[str, float]] = defaultdict(dict)

    def record_packet(self, packet: ParsedPacket) -> None:
        """Store DNS response mappings extracted from a parsed packet."""
        if not packet.dns_is_response:
            return
        if not packet.dns_query_names:
            return

        now = packet.timestamp
        all_domains: set[str] = set()
        for qname in packet.dns_query_names:
            norm = _normalize_domain(qname)
            if norm:
                all_domains.add(norm)
                # Preserve upstream query domain if this query was itself a known CNAME alias.
                for upstream, expiry in list(self._cname_to_queries.get(norm, {}).items()):
                    if expiry >= now:
                        all_domains.add(upstream)
                    else:
                        del self._cname_to_queries[norm][upstream]

        expiry_ts = now + self.ttl_seconds
        for cname in packet.dns_cnames:
            norm_cname = _normalize_domain(cname)
            if not norm_cname:
                continue
            for domain in all_domains:
                self._cname_to_queries[norm_cname][domain] = expiry_ts
            all_domains.add(norm_cname)

        for raw_ip in packet.dns_resolved_ips:
            try:
                canon_ip = str(ipaddress.ip_address(raw_ip))
            except ValueError:
                continue
            for domain in all_domains:
                self._ip_to_domains[canon_ip][domain] = expiry_ts

    def lookup(self, ip: str, current_time: float | None = None) -> set[str]:
        """Return active domain names recently resolved to the given IP address."""
        try:
            canon_ip = str(ipaddress.ip_address(ip))
        except ValueError:
            return set()

        entries = self._ip_to_domains.get(canon_ip)
        if not entries:
            return set()

        if current_time is None:
            return set(entries.keys())

        active: set[str] = set()
        expired: list[str] = []
        for domain, expiry in entries.items():
            if expiry >= current_time:
                active.add(domain)
            else:
                expired.append(domain)
        for domain in expired:
            del entries[domain]
        if not entries:
            del self._ip_to_domains[canon_ip]
        return active


class PacketParser:
    """Converts TShark tab-separated metadata rows into ParsedPacket objects."""

    def parse_tshark_fields(self, raw: list[str] | str) -> ParsedPacket | None:
        """Parse a TShark output row into a ParsedPacket, or return None if invalid/non-IP."""
        fields = raw.rstrip("\r\n").split("\t") if isinstance(raw, str) else raw
        if not fields or len(fields) < 4:
            return None

        def get(name: str) -> str:
            idx = _FIELD_INDEX[name]
            return fields[idx].strip() if idx < len(fields) else ""

        ts_raw = get("frame.time_epoch")
        if not ts_raw:
            return None
        try:
            timestamp = float(ts_raw)
        except ValueError:
            return None
        if not math.isfinite(timestamp):
            return None

        packet_length = _first_int(get("frame.len"), default=0)

        src_parsed = _first_valid_ip(get("ip.src")) or _first_valid_ip(get("ipv6.src"))
        dst_parsed = _first_valid_ip(get("ip.dst")) or _first_valid_ip(get("ipv6.dst"))
        if src_parsed is None or dst_parsed is None:
            return None

        src_ip, ip_version = src_parsed
        dst_ip, _ = dst_parsed

        protocols_raw = get("frame.protocols")
        protocols = tuple(p.strip().lower() for p in protocols_raw.split(":") if p.strip())

        tcp_src = get("tcp.srcport")
        tcp_dst = get("tcp.dstport")
        udp_src = get("udp.srcport")
        udp_dst = get("udp.dstport")

        if tcp_src or tcp_dst or "tcp" in protocols:
            transport_protocol = "TCP"
            src_port = _first_int(tcp_src, 0)
            dst_port = _first_int(tcp_dst, 0)
        elif udp_src or udp_dst or "udp" in protocols:
            transport_protocol = "UDP"
            src_port = _first_int(udp_src, 0)
            dst_port = _first_int(udp_dst, 0)
        elif "icmpv6" in protocols:
            transport_protocol = "ICMPV6"
            src_port = 0
            dst_port = 0
        elif "icmp" in protocols:
            transport_protocol = "ICMP"
            src_port = 0
            dst_port = 0
        else:
            transport_protocol = "OTHER"
            src_port = 0
            dst_port = 0

        app_protos: list[str] = []
        seen_app: set[str] = set()
        for proto in protocols:
            mapped = _APP_PROTOCOL_MAP.get(proto)
            if mapped and mapped not in seen_app:
                seen_app.add(mapped)
                app_protos.append(mapped)

        stun_type = _split_csv(get("stun.type"))[0] if get("stun.type") else None
        if stun_type and "STUN" not in seen_app:
            seen_app.add("STUN")
            app_protos.append("STUN")

        # TURN allocate/create-permission/send/data indications share the STUN dissector
        # with message types in 0x0003-0x0009, 0x0016-0x0017 (RFC 5766).
        if stun_type:
            try:
                msg_code = int(stun_type, 16)
                method = (
                    (msg_code & 0x000F)
                    | ((msg_code & 0x00E0) >> 1)
                    | ((msg_code & 0x3E00) >> 2)
                )
                if method in (0x003, 0x004, 0x006, 0x007, 0x008, 0x009) and "TURN" not in seen_app:
                    seen_app.add("TURN")
                    app_protos.append("TURN")
            except ValueError:
                pass

        dtls_content_type = (
            _split_csv(get("dtls.record.content_type"))[0]
            if get("dtls.record.content_type")
            else None
        )
        if dtls_content_type and "DTLS" not in seen_app:
            seen_app.add("DTLS")
            app_protos.append("DTLS")

        rtp_pt_raw = get("rtp.p_type")
        rtp_payload_type: int | None = None
        if rtp_pt_raw:
            try:
                rtp_payload_type = int(_split_csv(rtp_pt_raw)[0])
                if "RTP" not in seen_app:
                    seen_app.add("RTP")
                    app_protos.append("RTP")
            except (ValueError, IndexError):
                pass

        dns_is_response = _parse_bool(get("dns.flags.response"))
        dns_queries = tuple(
            dict.fromkeys(
                _normalize_domain(name)
                for name in _split_csv(get("dns.qry.name"))
                if _normalize_domain(name)
            )
        )
        resolved_ips: list[str] = []
        for raw_ip in _split_csv(get("dns.a")) + _split_csv(get("dns.aaaa")):
            try:
                resolved_ips.append(str(ipaddress.ip_address(raw_ip)))
            except ValueError:
                continue
        dns_cnames = tuple(
            dict.fromkeys(
                _normalize_domain(name)
                for name in _split_csv(get("dns.cname"))
                if _normalize_domain(name)
            )
        )

        sni_list = _split_csv(get("tls.handshake.extensions_server_name"))
        tls_sni = _normalize_domain(sni_list[0]) if sni_list else None

        return ParsedPacket(
            timestamp=timestamp,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            transport_protocol=transport_protocol,
            packet_length=packet_length,
            ip_version=ip_version,
            protocols=protocols,
            detected_app_protocols=tuple(app_protos),
            dns_is_response=dns_is_response,
            dns_query_names=dns_queries,
            dns_resolved_ips=tuple(dict.fromkeys(resolved_ips)),
            dns_cnames=dns_cnames,
            tls_sni=tls_sni,
            stun_type=stun_type,
            dtls_content_type=dtls_content_type,
            rtp_payload_type=rtp_payload_type,
        )


def detect_local_ips() -> set[str]:
    """Best-effort detection of local IPv4/IPv6 addresses without transmitting traffic."""
    local_ips: set[str] = {"127.0.0.1", "::1"}
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None):
            ip_str = info[4][0]
            try:
                local_ips.add(str(ipaddress.ip_address(ip_str)))
            except ValueError:
                continue
    except OSError:
        pass

    # Query OS routing table via UDP connect (does not emit packets on the wire).
    for target in (("8.8.8.8", 80), ("2001:4860:4860::8888", 80)):
        family = socket.AF_INET6 if ":" in target[0] else socket.AF_INET
        sock = None
        try:
            sock = socket.socket(family, socket.SOCK_DGRAM)
            sock.connect(target)
            ip_str = sock.getsockname()[0]
            local_ips.add(str(ipaddress.ip_address(ip_str)))
        except OSError:
            pass
        finally:
            if sock is not None:
                sock.close()

    return local_ips
