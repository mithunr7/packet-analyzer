"""Session metadata extraction with separated decisions, evidence reports, and provenance."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from detection.call_detector import CALL_STATUS_POSSIBLE_QUIC
from sessions.session_manager import CallSession


def format_iso8601(epoch_seconds: float) -> str:
    """Convert Unix epoch timestamp to ISO-8601 UTC string."""
    dt = datetime.fromtimestamp(epoch_seconds, tz=timezone.utc)
    return dt.isoformat().replace("+00:00", "Z")


def build_evidence_report(session: CallSession) -> dict[str, Any]:
    """Construct a structured, deduplicated evidence report for a detected call session."""
    app_id_items: list[dict[str, Any]] = []
    protocol_items: list[dict[str, Any]] = []
    behaviour_items: list[dict[str, Any]] = []

    for item in session.evidence:
        entry = item.to_dict()
        if item.category in ("infrastructure", "shared_infrastructure"):
            app_id_items.append(entry)
        elif item.category == "protocol":
            protocol_items.append(entry)
        else:
            behaviour_items.append(entry)

    limitations: list[str] = [
        "Encrypted packet payloads are not decrypted; call content and participant identities are unavailable.",
        "Call initiation direction (incoming vs. outgoing) cannot be determined without explicit setup signaling.",
    ]
    if session.application == "Unknown":
        limitations.append(
            "No dedicated application domain indicator (DNS/SNI) matched this session's media endpoints."
        )
    if session.call_status == CALL_STATUS_POSSIBLE_QUIC:
        limitations.append(
            "Media flows used QUIC/UDP without visible RTP/RTCP/DTLS/STUN/TURN headers; "
            "call presence is inferred from traffic shape and is NOT confirmed."
        )
    if session.call_type in ("voice", "video", "voice_or_video"):
        limitations.append(
            "Voice vs. video classification is a heuristic metadata estimate and is NOT confirmed."
        )

    return {
        "application_identification": {
            "application": session.application,
            "status": session.classification_status,
            "app_confidence": round(session.app_confidence, 3),
            "evidence": app_id_items,
        },
        "call_detection": {
            "call_status": session.call_status,
            "call_confidence": round(session.call_confidence, 3),
            "call_type": session.call_type,
            "call_type_status": session.call_type_status,
            "protocol_evidence": protocol_items,
            "behavioural_evidence": behaviour_items,
        },
        "flow_breakdown": session.per_flow_summaries(),
        "limitations": limitations,
    }


def extract_session_metadata(
    session: CallSession,
    data_source: str = "live_capture",
) -> dict[str, Any]:
    """Build a structured JSON-serializable metadata record from a CallSession.

    Every numeric value is computed directly from observed flow counters.
    The `field_provenance` map explicitly separates measured, inferred, and unavailable fields.
    """
    media_flows = list(session.media_flows.values())
    signaling_flows = list(session.signaling_flows.values())

    transport_protocols = sorted({f.transport_protocol for f in media_flows})
    total_packets = sum(f.total_packets for f in media_flows)
    total_bytes = sum(f.total_bytes for f in media_flows)
    forward_packets = sum(f.forward_packets for f in media_flows)
    reverse_packets = sum(f.reverse_packets for f in media_flows)

    avg_packet_size = round(total_bytes / total_packets, 2) if total_packets > 0 else 0.0

    iat_weight_total = sum(f._iat_count for f in media_flows)
    if iat_weight_total > 0:
        avg_iat_ms = round(
            (sum(f._iat_sum for f in media_flows) / iat_weight_total) * 1000.0,
            2,
        )
    else:
        avg_iat_ms = 0.0

    associated_flows: list[dict[str, Any]] = []
    for flow in media_flows:
        entry = flow.to_dict()
        entry["role"] = "media"
        associated_flows.append(entry)
    for flow in signaling_flows:
        entry = flow.to_dict()
        entry["role"] = "correlated_signaling"
        associated_flows.append(entry)

    evidence_list = [e.to_dict() for e in session.evidence]
    evidence_report = build_evidence_report(session)

    dur_est = session.duration_estimate
    flow_duration_seconds = round(session.duration_seconds, 3)
    if dur_est.available and dur_est.estimated_duration_seconds is not None:
        est_duration_seconds: float | None = round(dur_est.estimated_duration_seconds, 3)
        est_start_time: str | None = (
            format_iso8601(dur_est.estimated_start_time)
            if dur_est.estimated_start_time is not None
            else None
        )
        est_end_time: str | None = (
            format_iso8601(dur_est.estimated_end_time)
            if dur_est.estimated_end_time is not None
            else None
        )
        est_provenance = "inferred"
    else:
        est_duration_seconds = None
        est_start_time = None
        est_end_time = None
        est_provenance = "unavailable"

    media_activity_periods = [
        {
            "start_time": format_iso8601(p.start_time),
            "end_time": format_iso8601(p.end_time),
            "duration_seconds": round(p.duration_seconds, 3),
            "packet_count": p.packet_count,
        }
        for p in dur_est.periods
    ]

    field_provenance: dict[str, str] = {
        "session_id": "inferred",
        "application": "inferred" if session.application != "Unknown" else "unavailable",
        "classification_status": "inferred",
        "app_confidence": "inferred",
        "confidence": "inferred",
        "call_status": "inferred",
        "call_confidence": "inferred",
        "call_type": "inferred" if session.call_type != "unknown" else "unavailable",
        "call_type_status": "inferred",
        "direction": "measured" if session.direction != "unknown" else "unavailable",
        "call_initiation_direction": "unavailable",
        "start_time": "measured",
        "end_time": "measured",
        "duration_seconds": "measured",
        "flow_duration_seconds": "measured",
        "estimated_call_duration_seconds": est_provenance,
        "estimated_call_start_time": est_provenance,
        "estimated_call_end_time": est_provenance,
        "media_activity_periods": est_provenance,
        "duration_estimation_method": "inferred" if dur_est.available else "unavailable",
        "transport_protocols": "measured",
        "total_packets": "measured",
        "total_bytes": "measured",
        "forward_packets": "measured",
        "reverse_packets": "measured",
        "average_packet_size": "measured",
        "average_inter_arrival_ms": "measured",
        "associated_flows": "measured",
        "evidence_report": "inferred",
        "decrypted_content": "unavailable",
        "caller_callee_identity": "unavailable",
    }

    return {
        "session_id": session.session_id,
        "application": session.application,
        "classification_status": session.classification_status,
        "app_confidence": round(session.app_confidence, 3),
        "confidence": round(session.confidence, 3),
        "call_status": session.call_status,
        "call_confidence": round(session.call_confidence, 3),
        "call_type": session.call_type,
        "call_type_status": session.call_type_status,
        "direction": session.direction,
        "call_initiation_direction": session.call_initiation_direction,
        "start_time": format_iso8601(session.start_time),
        "end_time": format_iso8601(session.end_time),
        "duration_seconds": flow_duration_seconds,
        "flow_duration_seconds": flow_duration_seconds,
        "estimated_call_duration_seconds": est_duration_seconds,
        "estimated_call_start_time": est_start_time,
        "estimated_call_end_time": est_end_time,
        "media_activity_periods": media_activity_periods,
        "duration_estimation_method": dur_est.method,
        "transport_protocols": transport_protocols,
        "total_packets": total_packets,
        "total_bytes": total_bytes,
        "forward_packets": forward_packets,
        "reverse_packets": reverse_packets,
        "average_packet_size": avg_packet_size,
        "average_inter_arrival_ms": avg_iat_ms,
        "evidence": evidence_list,
        "evidence_report": evidence_report,
        "associated_flows": associated_flows,
        "data_source": data_source,
        "field_provenance": field_provenance,
    }


def extract_all_metadata(
    sessions: list[CallSession],
    data_source: str = "live_capture",
) -> list[dict[str, Any]]:
    """Convert a list of CallSession objects into metadata dictionaries."""
    return [extract_session_metadata(s, data_source=data_source) for s in sessions]
