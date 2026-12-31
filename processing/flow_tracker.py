"""Bidirectional network flow aggregation with configurable expiration."""

from __future__ import annotations

import ipaddress
import math
from dataclasses import dataclass, field
from typing import Any

from processing.packet_parser import DNSCache, ParsedPacket

PACKET_SIZE_BUCKETS: tuple[tuple[str, int, int | None], ...] = (
    ("0-99", 0, 99),
    ("100-199", 100, 199),
    ("200-399", 200, 399),
    ("400-799", 400, 799),
    ("800-1199", 800, 1199),
    ("1200+", 1200, None),
)


def _canonical_ip_sort_key(ip_str: str) -> tuple[int, int, str]:
    try:
        addr = ipaddress.ip_address(ip_str)
        return (addr.version, int(addr), str(addr))
    except ValueError:
        return (0, 0, ip_str)


def _normalize_ip(ip_str: str) -> str:
    try:
        return str(ipaddress.ip_address(ip_str))
    except ValueError:
        return ip_str.strip()


def make_canonical_flow_key(
    src_ip: str,
    src_port: int,
    dst_ip: str,
    dst_port: int,
    protocol: str,
) -> str:
    """Build a canonical bidirectional flow ID so A<->B maps to one logical flow."""
    proto = protocol.upper()
    norm_src = _normalize_ip(src_ip)
    norm_dst = _normalize_ip(dst_ip)
    ep_src = (_canonical_ip_sort_key(norm_src), int(src_port), norm_src)
    ep_dst = (_canonical_ip_sort_key(norm_dst), int(dst_port), norm_dst)
    first, second = (ep_src, ep_dst) if ep_src <= ep_dst else (ep_dst, ep_src)
    return f"{proto}:{first[2]}:{first[1]}<->{second[2]}:{second[1]}"


def _size_bucket(length: int) -> str:
    for label, low, high in PACKET_SIZE_BUCKETS:
        if length >= low and (high is None or length <= high):
            return label
    return "0-99"


@dataclass
class Flow:
    """Aggregated bidirectional flow statistics and metadata."""

    flow_id: str
    endpoint_a_ip: str
    endpoint_a_port: int
    endpoint_b_ip: str
    endpoint_b_port: int
    transport_protocol: str
    first_seen: float
    last_seen: float
    total_packets: int = 0
    total_bytes: int = 0
    forward_packets: int = 0
    reverse_packets: int = 0
    forward_bytes: int = 0
    reverse_bytes: int = 0
    min_packet_size: int = 0
    max_packet_size: int = 0
    _size_mean: float = 0.0
    _size_m2: float = 0.0
    _iat_count: int = 0
    _iat_sum: float = 0.0
    _iat_mean: float = 0.0
    _iat_m2: float = 0.0
    _prev_timestamp: float | None = None
    packet_size_distribution: dict[str, int] = field(
        default_factory=lambda: {label: 0 for label, _, _ in PACKET_SIZE_BUCKETS}
    )
    observed_protocols: set[str] = field(default_factory=set)
    dns_domains: set[str] = field(default_factory=set)
    tls_snis: set[str] = field(default_factory=set)
    stun_packets: int = 0
    turn_packets: int = 0
    dtls_packets: int = 0
    rtp_packets: int = 0
    rtcp_packets: int = 0
    local_outbound_packets: int = 0
    local_inbound_packets: int = 0
    local_outbound_bytes: int = 0
    local_inbound_bytes: int = 0
    # Compact 1-second activity bins: second_epoch -> [total_pkts, fwd_pkts, rev_pkts, first_ts, last_ts]
    # Uses O(duration_seconds) memory without storing full per-packet lists.
    activity_bins: dict[int, list[float]] = field(default_factory=dict)

    def update(self, packet: ParsedPacket, local_ips: set[str] | None = None) -> None:
        """Incorporate a packet belonging to this bidirectional flow."""
        if self.total_packets == 0:
            self.first_seen = packet.timestamp
            self.last_seen = packet.timestamp
            self.min_packet_size = packet.packet_length
            self.max_packet_size = packet.packet_length
        else:
            if packet.timestamp < self.first_seen:
                self.first_seen = packet.timestamp
            if packet.timestamp >= self.last_seen:
                self.last_seen = packet.timestamp
            if packet.packet_length < self.min_packet_size:
                self.min_packet_size = packet.packet_length
            if packet.packet_length > self.max_packet_size:
                self.max_packet_size = packet.packet_length

            if self._prev_timestamp is not None:
                delta = packet.timestamp - self._prev_timestamp
                if delta >= 0.0:
                    self._iat_count += 1
                    self._iat_sum += delta
                    iat_diff = delta - self._iat_mean
                    self._iat_mean += iat_diff / self._iat_count
                    self._iat_m2 += iat_diff * (delta - self._iat_mean)

        self._prev_timestamp = (
            packet.timestamp
            if self._prev_timestamp is None
            else max(self._prev_timestamp, packet.timestamp)
        )

        self.total_packets += 1
        self.total_bytes += packet.packet_length

        # Welford running mean/variance for packet size.
        delta_size = packet.packet_length - self._size_mean
        self._size_mean += delta_size / self.total_packets
        self._size_m2 += delta_size * (packet.packet_length - self._size_mean)

        self.packet_size_distribution[_size_bucket(packet.packet_length)] += 1

        is_forward = (
            packet.src_ip == self.endpoint_a_ip and packet.src_port == self.endpoint_a_port
        )
        if is_forward:
            self.forward_packets += 1
            self.forward_bytes += packet.packet_length
        else:
            self.reverse_packets += 1
            self.reverse_bytes += packet.packet_length

        # Record 1-second timestamp activity bin for media-duration estimation.
        if math.isfinite(packet.timestamp) and packet.timestamp >= 0.0:
            sec_key = int(packet.timestamp)
            entry = self.activity_bins.get(sec_key)
            if entry is None:
                self.activity_bins[sec_key] = [
                    1.0,
                    1.0 if is_forward else 0.0,
                    0.0 if is_forward else 1.0,
                    packet.timestamp,
                    packet.timestamp,
                ]
            else:
                entry[0] += 1.0
                if is_forward:
                    entry[1] += 1.0
                else:
                    entry[2] += 1.0
                if packet.timestamp < entry[3]:
                    entry[3] = packet.timestamp
                if packet.timestamp > entry[4]:
                    entry[4] = packet.timestamp

        if local_ips:
            src_local = packet.src_ip in local_ips
            dst_local = packet.dst_ip in local_ips
            if src_local and not dst_local:
                self.local_outbound_packets += 1
                self.local_outbound_bytes += packet.packet_length
            elif dst_local and not src_local:
                self.local_inbound_packets += 1
                self.local_inbound_bytes += packet.packet_length

        for proto in packet.detected_app_protocols:
            self.observed_protocols.add(proto)
            if proto == "STUN":
                self.stun_packets += 1
            elif proto == "TURN":
                self.turn_packets += 1
            elif proto == "DTLS":
                self.dtls_packets += 1
            elif proto == "RTP":
                self.rtp_packets += 1
            elif proto == "RTCP":
                self.rtcp_packets += 1

        if packet.tls_sni:
            self.tls_snis.add(packet.tls_sni)
        if packet.dns_query_names:
            self.dns_domains.update(packet.dns_query_names)

    @property
    def duration_seconds(self) -> float:
        return max(0.0, self.last_seen - self.first_seen)

    @property
    def avg_packet_size(self) -> float:
        return self._size_mean if self.total_packets > 0 else 0.0

    @property
    def packet_size_std(self) -> float:
        if self.total_packets < 2:
            return 0.0
        return math.sqrt(max(0.0, self._size_m2 / (self.total_packets - 1)))

    @property
    def avg_inter_arrival_ms(self) -> float:
        if self._iat_count == 0:
            return 0.0
        return (self._iat_sum / self._iat_count) * 1000.0

    @property
    def inter_arrival_std_ms(self) -> float:
        if self._iat_count < 2:
            return 0.0
        return math.sqrt(max(0.0, self._iat_m2 / (self._iat_count - 1))) * 1000.0

    @property
    def packets_per_second(self) -> float:
        duration = self.duration_seconds
        if duration <= 0.0:
            return 0.0
        return self.total_packets / duration

    @property
    def bytes_per_second(self) -> float:
        duration = self.duration_seconds
        if duration <= 0.0:
            return 0.0
        return self.total_bytes / duration

    @property
    def bidirectionality_ratio(self) -> float:
        """Ratio of smaller direction packet count to larger (0.0 unidirectional, 1.0 balanced)."""
        high = max(self.forward_packets, self.reverse_packets)
        if high == 0:
            return 0.0
        return min(self.forward_packets, self.reverse_packets) / high

    @property
    def large_packet_ratio(self) -> float:
        if self.total_packets == 0:
            return 0.0
        large = (
            self.packet_size_distribution.get("800-1199", 0)
            + self.packet_size_distribution.get("1200+", 0)
        )
        return large / self.total_packets

    @property
    def traffic_direction(self) -> str:
        """Classify packet flow direction relative to the monitored device."""
        total_local = self.local_outbound_packets + self.local_inbound_packets
        if total_local == 0:
            return "unknown"
        outbound_share = self.local_outbound_packets / total_local
        inbound_share = self.local_inbound_packets / total_local
        if outbound_share >= 0.75:
            return "outbound_dominant"
        if inbound_share >= 0.75:
            return "inbound_dominant"
        return "bidirectional"

    def remote_ips_relative_to(self, local_ips: set[str] | None) -> set[str]:
        """Return endpoint IPs that are not local (or both if local_ips is unset)."""
        if not local_ips:
            return {self.endpoint_a_ip, self.endpoint_b_ip}
        remotes: set[str] = set()
        if self.endpoint_a_ip not in local_ips:
            remotes.add(self.endpoint_a_ip)
        if self.endpoint_b_ip not in local_ips:
            remotes.add(self.endpoint_b_ip)
        return remotes or {self.endpoint_a_ip, self.endpoint_b_ip}

    def to_dict(self) -> dict[str, Any]:
        return {
            "flow_id": self.flow_id,
            "src_ip": self.endpoint_a_ip,
            "src_port": self.endpoint_a_port,
            "dst_ip": self.endpoint_b_ip,
            "dst_port": self.endpoint_b_port,
            "transport_protocol": self.transport_protocol,
            "first_seen": round(self.first_seen, 6),
            "last_seen": round(self.last_seen, 6),
            "duration_seconds": round(self.duration_seconds, 3),
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "forward_packets": self.forward_packets,
            "reverse_packets": self.reverse_packets,
            "forward_bytes": self.forward_bytes,
            "reverse_bytes": self.reverse_bytes,
            "average_packet_size": round(self.avg_packet_size, 2),
            "packet_size_std": round(self.packet_size_std, 2),
            "average_inter_arrival_ms": round(self.avg_inter_arrival_ms, 2),
            "inter_arrival_std_ms": round(self.inter_arrival_std_ms, 2),
            "packets_per_second": round(self.packets_per_second, 2),
            "bytes_per_second": round(self.bytes_per_second, 2),
            "packet_size_distribution": dict(self.packet_size_distribution),
            "observed_protocols": sorted(self.observed_protocols),
            "tls_snis": sorted(self.tls_snis),
            "dns_domains": sorted(self.dns_domains),
            "traffic_direction": self.traffic_direction,
        }


class FlowTracker:
    """Tracks active bidirectional flows, correlates DNS domains, and expires stale flows."""

    def __init__(
        self,
        inactivity_timeout: float = 60.0,
        max_flow_duration: float = 3600.0,
        dns_ttl: float = 3600.0,
        local_ips: set[str] | None = None,
    ) -> None:
        self.inactivity_timeout = inactivity_timeout
        self.max_flow_duration = max_flow_duration
        self.local_ips = set(local_ips) if local_ips else set()
        self.dns_cache = DNSCache(ttl_seconds=dns_ttl)
        self.active_flows: dict[str, Flow] = {}
        self.expired_flow_count: int = 0
        self.processed_packet_count: int = 0

    def process_packet(self, packet: ParsedPacket) -> tuple[Flow, list[Flow]]:
        """Update flow table with a packet and return (updated_flow, expired_flows)."""
        self.processed_packet_count += 1
        self.dns_cache.record_packet(packet)

        flow_id = make_canonical_flow_key(
            packet.src_ip,
            packet.src_port,
            packet.dst_ip,
            packet.dst_port,
            packet.transport_protocol,
        )

        flow = self.active_flows.get(flow_id)
        if flow is None:
            flow = Flow(
                flow_id=flow_id,
                endpoint_a_ip=packet.src_ip,
                endpoint_a_port=packet.src_port,
                endpoint_b_ip=packet.dst_ip,
                endpoint_b_port=packet.dst_port,
                transport_protocol=packet.transport_protocol,
                first_seen=packet.timestamp,
                last_seen=packet.timestamp,
            )
            self.active_flows[flow_id] = flow

        flow.update(packet, local_ips=self.local_ips)

        # Attach DNS domains previously resolved for either endpoint IP.
        if "DNS" not in packet.detected_app_protocols:
            for ip in (packet.src_ip, packet.dst_ip):
                if self.local_ips and ip in self.local_ips:
                    continue
                domains = self.dns_cache.lookup(ip, current_time=packet.timestamp)
                if domains:
                    flow.dns_domains.update(domains)

        expired = self.expire_flows(packet.timestamp, exclude_flow_id=flow_id)
        return flow, expired

    def expire_flows(
        self,
        current_time: float,
        exclude_flow_id: str | None = None,
    ) -> list[Flow]:
        """Remove and return flows exceeding inactivity or maximum duration thresholds."""
        expired: list[Flow] = []
        to_remove: list[str] = []

        for fid, flow in self.active_flows.items():
            if fid == exclude_flow_id:
                continue
            idle_time = current_time - flow.last_seen
            if idle_time >= self.inactivity_timeout or flow.duration_seconds >= self.max_flow_duration:
                to_remove.append(fid)

        for fid in to_remove:
            expired.append(self.active_flows.pop(fid))
        self.expired_flow_count += len(expired)
        return expired

    def flush_all(self) -> list[Flow]:
        """Drain and return all remaining active flows."""
        flushed = list(self.active_flows.values())
        self.active_flows.clear()
        self.expired_flow_count += len(flushed)
        return flushed
