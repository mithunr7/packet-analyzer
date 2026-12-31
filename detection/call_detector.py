"""Probable VoIP call flow detector with false-positive suppression.

Call detection is evaluated strictly from protocol and flow-behaviour evidence —
independent of which application (if any) was identified by DNS/SNI.
"""

from __future__ import annotations

from dataclasses import dataclass

from detection.app_classifier import (
    ClassificationResult,
    EvidenceItem,
    flow_size_bucket_ratio,
)
from processing.flow_tracker import Flow

_MEDIA_PROTOCOLS = frozenset({"RTP", "RTCP", "DTLS", "STUN", "TURN"})
_WEB_PORTS = frozenset({80, 443, 8080, 8443})

CALL_STATUS_PROBABLE = "probable_call"
CALL_STATUS_POSSIBLE_QUIC = "possible_call_quic_unconfirmed"
CALL_STATUS_NOT_A_CALL = "not_a_call"

CALL_TYPE_STATUS_INFERRED = "inferred_from_metadata"
CALL_TYPE_STATUS_UNAVAILABLE = "unavailable"


@dataclass(frozen=True)
class CallDetectionDecision:
    """Call-detection decision separated from application identification."""

    is_call_candidate: bool
    is_signaling_candidate: bool
    call_type: str  # "voice", "video", "voice_or_video", or "unknown"
    direction: str  # "inbound_dominant", "outbound_dominant", "bidirectional", or "unknown"
    call_initiation_direction: str  # "unknown" unless explicit setup signaling exists
    reason: str
    additional_evidence: tuple[EvidenceItem, ...] = ()
    call_status: str = CALL_STATUS_NOT_A_CALL
    call_confidence: float = 0.0
    call_type_status: str = CALL_TYPE_STATUS_UNAVAILABLE
    traffic_category: str = "ordinary_traffic"


class CallDetector:
    """Distinguishes probable interactive call flows from ordinary traffic and background signaling."""

    def __init__(
        self,
        min_packets: int = 25,
        min_duration_seconds: float = 5.0,
        min_bidirectionality_ratio: float = 0.15,
        min_rt_media_score: float = 0.55,
    ) -> None:
        self.min_packets = min_packets
        self.min_duration_seconds = min_duration_seconds
        self.min_bidirectionality_ratio = min_bidirectionality_ratio
        self.min_rt_media_score = min_rt_media_score

    def evaluate_flow(self, flow: Flow, classification: ClassificationResult) -> CallDetectionDecision:
        """Evaluate whether a flow is a probable call candidate, signaling, or non-call traffic."""
        direction = flow.traffic_direction
        initiation_direction = "unknown"  # Cannot infer who initiated call from packet direction alone.

        # Never treat DNS lookups as calls or call signaling.
        if (
            flow.endpoint_a_port == 53
            or flow.endpoint_b_port == 53
            or flow.observed_protocols == {"DNS"}
        ):
            return CallDetectionDecision(
                is_call_candidate=False,
                is_signaling_candidate=False,
                call_type="unknown",
                direction=direction,
                call_initiation_direction=initiation_direction,
                reason="DNS lookup traffic",
                traffic_category="dns",
            )

        proto = flow.transport_protocol.upper()
        has_media_proto = bool(flow.observed_protocols & _MEDIA_PROTOCOLS)
        has_sip = "SIP" in flow.observed_protocols or "SDP" in flow.observed_protocols
        is_web_port = flow.endpoint_a_port in _WEB_PORTS or flow.endpoint_b_port in _WEB_PORTS
        is_quic_only = "QUIC" in flow.observed_protocols and not has_media_proto

        # Signaling-only flows (e.g. HTTPS/TLS chat or SIP setup) are tracked separately.
        is_signaling = has_sip or (
            classification.has_dedicated_indicator
            and proto == "TCP"
            and not (flow.observed_protocols & {"RTP", "RTCP"})
        )

        # Reject non-UDP/non-TCP traffic.
        if proto not in ("UDP", "TCP"):
            return CallDetectionDecision(
                is_call_candidate=False,
                is_signaling_candidate=False,
                call_type="unknown",
                direction=direction,
                call_initiation_direction=initiation_direction,
                reason=f"Unsupported transport protocol for call media ({proto})",
                traffic_category="other",
            )

        # TCP flows are only considered call media if explicit media/traversal protocols exist.
        if proto == "TCP" and not (flow.observed_protocols & {"RTP", "RTCP", "TURN", "DTLS"}):
            return CallDetectionDecision(
                is_call_candidate=False,
                is_signaling_candidate=is_signaling,
                call_type="unknown",
                direction=direction,
                call_initiation_direction=initiation_direction,
                reason="TCP flow without explicit RTP/RTCP/TURN/DTLS media indicators",
                traffic_category="tcp_web_or_signaling" if is_web_port else "tcp_other",
            )

        # Suppress QUIC/443 traffic exhibiting HTTP/3 web/streaming characteristics.
        if proto == "UDP" and is_web_port and is_quic_only and classification.quic_web_suspected:
            return CallDetectionDecision(
                is_call_candidate=False,
                is_signaling_candidate=False,
                call_type="unknown",
                direction=direction,
                call_initiation_direction=initiation_direction,
                reason=f"QUIC/443 web or streaming traffic ({classification.quic_web_reason})",
                traffic_category="quic_web_or_streaming",
            )

        # Require sustained bidirectional traffic before creating a probable call.
        # Slightly relax packet/duration minimums when explicit RTP/DTLS/STUN/TURN is observed.
        req_packets = max(15, int(self.min_packets * 0.8)) if has_media_proto else self.min_packets
        req_duration = (
            max(3.0, self.min_duration_seconds * 0.6)
            if has_media_proto
            else self.min_duration_seconds
        )

        if flow.total_packets < req_packets:
            return CallDetectionDecision(
                is_call_candidate=False,
                is_signaling_candidate=is_signaling,
                call_type="unknown",
                direction=direction,
                call_initiation_direction=initiation_direction,
                reason=f"Insufficient packet count ({flow.total_packets} < {req_packets})",
                traffic_category="short_udp" if proto == "UDP" else "short_tcp",
            )

        if flow.duration_seconds < req_duration:
            return CallDetectionDecision(
                is_call_candidate=False,
                is_signaling_candidate=is_signaling,
                call_type="unknown",
                direction=direction,
                call_initiation_direction=initiation_direction,
                reason=f"Duration too short ({flow.duration_seconds:.1f}s < {req_duration:.1f}s)",
                traffic_category="short_udp" if proto == "UDP" else "short_tcp",
            )

        if flow.bidirectionality_ratio < self.min_bidirectionality_ratio:
            return CallDetectionDecision(
                is_call_candidate=False,
                is_signaling_candidate=is_signaling,
                call_type="unknown",
                direction=direction,
                call_initiation_direction=initiation_direction,
                reason=(
                    f"Insufficient bidirectionality ({flow.bidirectionality_ratio:.2f} "
                    f"< {self.min_bidirectionality_ratio:.2f})"
                ),
                traffic_category="asymmetric_udp" if proto == "UDP" else "asymmetric_tcp",
            )

        # Guard against asymmetric bulk downloads / streaming.
        if flow.large_packet_ratio > 0.70 and flow.bidirectionality_ratio < 0.30:
            return CallDetectionDecision(
                is_call_candidate=False,
                is_signaling_candidate=is_signaling,
                call_type="unknown",
                direction=direction,
                call_initiation_direction=initiation_direction,
                reason="Large-packet asymmetric profile resembles streaming or bulk transfer",
                traffic_category="streaming_or_download",
            )

        # Extra bar for QUIC-only UDP/443 flows: require sustained, strongly bidirectional,
        # non-MTU-chunked traffic so web/streaming tabs aren't flagged as calls.
        if is_quic_only and is_web_port:
            mtu_ratio = flow_size_bucket_ratio(flow, "1200+")
            if (
                flow.total_packets < 100
                or flow.duration_seconds < 10.0
                or flow.bidirectionality_ratio < 0.50
                or mtu_ratio >= 0.15
            ):
                return CallDetectionDecision(
                    is_call_candidate=False,
                    is_signaling_candidate=False,
                    call_type="unknown",
                    direction=direction,
                    call_initiation_direction=initiation_direction,
                    reason=(
                        "QUIC/443 flow without RTP/STUN/DTLS does not meet strict "
                        f"media criteria (pkts={flow.total_packets}, dur={flow.duration_seconds:.1f}s, "
                        f"bdir={flow.bidirectionality_ratio:.2f}, >=1200B={mtu_ratio * 100:.0f}%)"
                    ),
                    traffic_category="quic_web_or_streaming",
                )

        # Require multiple indicators: either strong RT media score OR explicit media protocol +
        # sustained bidirectional activity.
        score_ok = classification.real_time_media_score >= self.min_rt_media_score
        if not score_ok and not has_media_proto:
            return CallDetectionDecision(
                is_call_candidate=False,
                is_signaling_candidate=is_signaling,
                call_type="unknown",
                direction=direction,
                call_initiation_direction=initiation_direction,
                reason=(
                    f"Real-time media score too low ({classification.real_time_media_score:.2f} "
                    f"< {self.min_rt_media_score:.2f}) without explicit media protocol"
                ),
                traffic_category="quic_web_or_streaming" if is_quic_only else "ordinary_udp",
            )

        if classification.real_time_media_score < 0.40:
            return CallDetectionDecision(
                is_call_candidate=False,
                is_signaling_candidate=is_signaling,
                call_type="unknown",
                direction=direction,
                call_initiation_direction=initiation_direction,
                reason=f"Combined real-time evidence insufficient ({classification.real_time_media_score:.2f})",
                traffic_category="ordinary_udp",
            )

        call_type, type_reason = self.infer_call_type(flow)
        call_type_status = (
            CALL_TYPE_STATUS_INFERRED if call_type != "unknown" else CALL_TYPE_STATUS_UNAVAILABLE
        )
        call_status = CALL_STATUS_POSSIBLE_QUIC if is_quic_only else CALL_STATUS_PROBABLE
        call_confidence = round(
            min(0.75, classification.real_time_media_score)
            if is_quic_only
            else min(1.0, classification.real_time_media_score),
            3,
        )

        extra_ev = [
            EvidenceItem(
                category="behavioural",
                description=f"Inferred call type '{call_type}' (unconfirmed metadata estimate): {type_reason}",
                weight=0.0,
                source="inferred",
                key="behav:call_type",
            )
        ]
        if is_quic_only:
            extra_ev.append(
                EvidenceItem(
                    category="protocol",
                    description=(
                        "Detected over QUIC/UDP without visible RTP/RTCP/DTLS/STUN/TURN; "
                        "call presence is inferred from traffic shape and cannot be confirmed from metadata alone"
                    ),
                    weight=0.0,
                    source="inferred",
                    key="proto:quic_unconfirmed_note",
                )
            )

        return CallDetectionDecision(
            is_call_candidate=True,
            is_signaling_candidate=False,
            call_type=call_type,
            direction=direction,
            call_initiation_direction=initiation_direction,
            reason=(
                "Sustained bidirectional QUIC media-like flow (unconfirmed without RTP/STUN/DTLS)"
                if is_quic_only
                else "Multiple real-time communication indicators satisfied"
            ),
            additional_evidence=tuple(extra_ev),
            call_status=call_status,
            call_confidence=call_confidence,
            call_type_status=call_type_status,
            traffic_category="real_time_media_candidate",
        )

    @staticmethod
    def infer_call_type(flow: Flow) -> tuple[str, str]:
        """Heuristically infer voice vs video from packet sizes, distribution, and throughput."""
        avg_size = flow.avg_packet_size
        kbps = (flow.bytes_per_second * 8.0) / 1000.0
        large_ratio = flow.large_packet_ratio
        mtu_ratio = flow_size_bucket_ratio(flow, "1200+")
        mid_large_ratio = flow_size_bucket_ratio(flow, "800-1199")

        if avg_size <= 0.0:
            return "unknown", "insufficient packet size data"

        if avg_size <= 350.0 and kbps < 200.0 and large_ratio < 0.15 and mtu_ratio < 0.05:
            return "voice", (
                f"small-packet profile ({avg_size:.0f}B avg, {kbps:.0f} kbps, "
                f"{large_ratio * 100:.1f}% >=800B)"
            )

        if (
            (avg_size >= 450.0 and (mid_large_ratio >= 0.25 or mtu_ratio >= 0.10))
            or (kbps >= 300.0 and large_ratio >= 0.25)
        ):
            return "video", (
                f"higher-throughput large-packet profile ({avg_size:.0f}B avg, {kbps:.0f} kbps, "
                f"{mid_large_ratio * 100:.0f}% 800-1199B, {mtu_ratio * 100:.1f}% >=1200B)"
            )

        return "voice_or_video", (
            f"mixed packet profile ({avg_size:.0f}B avg, {kbps:.0f} kbps, "
            f"{large_ratio * 100:.0f}% >=800B)"
        )
