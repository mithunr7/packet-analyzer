"""Call session correlation and lifecycle management.

Prevents repeated behavioural evidence snapshots and avoids merging unrelated
web/CDN/signaling flows from different remote endpoints into a call session.
"""

from __future__ import annotations

import math
import statistics
import uuid
from dataclasses import dataclass, field

from detection.app_classifier import (
    STATUS_CONFIRMED,
    STATUS_PROBABLE,
    STATUS_UNKNOWN,
    ApplicationClassifier,
    ClassificationResult,
    EvidenceItem,
)
from detection.call_detector import (
    CALL_STATUS_NOT_A_CALL,
    CALL_STATUS_POSSIBLE_QUIC,
    CALL_STATUS_PROBABLE,
    CALL_TYPE_STATUS_INFERRED,
    CALL_TYPE_STATUS_UNAVAILABLE,
    CallDetectionDecision,
    CallDetector,
)
from processing.flow_tracker import Flow


@dataclass(frozen=True)
class MediaActivityPeriod:
    """Contiguous high-activity media segment inferred from 1-second packet bins."""

    start_time: float
    end_time: float
    packet_count: int

    @property
    def duration_seconds(self) -> float:
        return max(0.0, self.end_time - self.start_time)


@dataclass(frozen=True)
class DurationEstimate:
    """Inferred call media-activity duration derived from packet timestamps (never fixed subtraction)."""

    available: bool
    estimated_start_time: float | None
    estimated_end_time: float | None
    estimated_duration_seconds: float | None
    periods: tuple[MediaActivityPeriod, ...] = ()
    method: str = "unavailable"
    reason: str = ""


def estimate_media_activity_duration(
    flows: list[Flow] | tuple[Flow, ...],
    *,
    min_active_pps: float = 5.0,
    max_pause_gap_seconds: float = 3.0,
    min_segment_duration_seconds: float = 2.0,
    min_segment_packets: int = 10,
) -> DurationEstimate:
    """Estimate call media-activity duration from 1-second packet-activity bins.

    Merges bins across all media flows in a session to avoid double-counting overlapping
    streams. Sparse setup/lingering bins below `min_active_pps` are excluded; short pauses
    up to `max_pause_gap_seconds` within an ongoing call are bridged without splitting.
    When multiple distinct qualifying periods exist, their active durations are summed
    (excluding long inactive gaps between them).
    """
    merged_bins: dict[int, list[float]] = {}
    for flow in flows:
        if not flow.activity_bins:
            continue
        for sec_key, entry in flow.activity_bins.items():
            if len(entry) < 5:
                continue
            pkts, fwd, rev, first_ts, last_ts = entry[0], entry[1], entry[2], entry[3], entry[4]
            if pkts <= 0 or not (math.isfinite(first_ts) and math.isfinite(last_ts)):
                continue
            existing = merged_bins.get(sec_key)
            if existing is None:
                merged_bins[sec_key] = [pkts, fwd, rev, first_ts, last_ts]
            else:
                existing[0] += pkts
                existing[1] += fwd
                existing[2] += rev
                if first_ts < existing[3]:
                    existing[3] = first_ts
                if last_ts > existing[4]:
                    existing[4] = last_ts

    if not merged_bins:
        return DurationEstimate(
            available=False,
            estimated_start_time=None,
            estimated_end_time=None,
            estimated_duration_seconds=None,
            method="unavailable",
            reason="No per-second packet timestamp bins available for duration estimation.",
        )

    total_binned_packets = sum(int(entry[0]) for entry in merged_bins.values())
    if total_binned_packets < min_segment_packets:
        return DurationEstimate(
            available=False,
            estimated_start_time=None,
            estimated_end_time=None,
            estimated_duration_seconds=None,
            method="unavailable",
            reason=(
                f"Insufficient timestamped packets ({total_binned_packets} < {min_segment_packets})."
            ),
        )

    initial_active_bins = [
        (sec_key, int(entry[0]), entry[3], entry[4])
        for sec_key, entry in sorted(merged_bins.items())
        if entry[0] >= min_active_pps
    ]

    if not initial_active_bins:
        return DurationEstimate(
            available=False,
            estimated_start_time=None,
            estimated_end_time=None,
            estimated_duration_seconds=None,
            method="unavailable",
            reason=(
                f"No 1-second bin reached minimum media activity rate ({min_active_pps:.1f} pps)."
            ),
        )

    # Adaptive rate threshold computed once from the initial active-bin population so
    # low-rate setup bursts on high-rate (e.g., video) calls do not qualify as active media.
    median_pps = float(statistics.median(pkts for _sec_key, pkts, _first, _last in initial_active_bins))
    effective_min_pps = max(min_active_pps, 0.10 * median_pps)

    active_bins = [
        item for item in initial_active_bins if item[1] >= effective_min_pps
    ]

    if not active_bins:
        return DurationEstimate(
            available=False,
            estimated_start_time=None,
            estimated_end_time=None,
            estimated_duration_seconds=None,
            method="unavailable",
            reason=(
                f"No 1-second bin reached adaptive media activity rate ({effective_min_pps:.1f} pps)."
            ),
        )

    # Group active bins into contiguous segments, bridging short pauses <= max_pause_gap_seconds.
    raw_segments: list[list[float]] = []  # [start_ts, end_ts, pkt_count]
    for _sec_key, pkts, first_ts, last_ts in active_bins:
        if not raw_segments:
            raw_segments.append([first_ts, last_ts, float(pkts)])
            continue
        prev = raw_segments[-1]
        gap = first_ts - prev[1]
        if gap <= max_pause_gap_seconds:
            if last_ts > prev[1]:
                prev[1] = last_ts
            prev[2] += float(pkts)
        else:
            raw_segments.append([first_ts, last_ts, float(pkts)])

    qualifying: list[MediaActivityPeriod] = []
    for seg_start, seg_end, seg_pkts in raw_segments:
        seg_dur = max(0.0, seg_end - seg_start)
        if seg_dur >= min_segment_duration_seconds and int(seg_pkts) >= min_segment_packets:
            qualifying.append(
                MediaActivityPeriod(
                    start_time=seg_start,
                    end_time=seg_end,
                    packet_count=int(seg_pkts),
                )
            )

    if not qualifying:
        return DurationEstimate(
            available=False,
            estimated_start_time=None,
            estimated_end_time=None,
            estimated_duration_seconds=None,
            method="unavailable",
            reason=(
                f"No active segment met minimum duration ({min_segment_duration_seconds:.1f}s) "
                f"and packet count ({min_segment_packets})."
            ),
        )

    if len(qualifying) == 1:
        est_duration = qualifying[0].duration_seconds
        method = "single_active_media_segment"
    else:
        est_duration = sum(p.duration_seconds for p in qualifying)
        method = "sum_of_active_media_segments"

    return DurationEstimate(
        available=True,
        estimated_start_time=qualifying[0].start_time,
        estimated_end_time=qualifying[-1].end_time,
        estimated_duration_seconds=est_duration,
        periods=tuple(qualifying),
        method=method,
        reason=(
            f"Derived from {len(qualifying)} active segment(s) with >= {effective_min_pps:.1f} pps "
            f"(median {median_pps:.1f} pps, floor {min_active_pps:.1f} pps) "
            f"and <= {max_pause_gap_seconds:.1f}s pause bridging."
        ),
    )


@dataclass
class CallSession:
    """Represents a correlated probable voice/video call session."""

    session_id: str
    application: str
    classification_status: str
    confidence: float  # Application ID confidence when identified; 0.0 when Unknown.
    call_type: str
    direction: str
    call_initiation_direction: str
    start_time: float
    end_time: float
    media_flows: dict[str, Flow] = field(default_factory=dict)
    signaling_flows: dict[str, Flow] = field(default_factory=dict)
    local_ips: set[str] = field(default_factory=set)
    is_active: bool = True
    app_confidence: float = 0.0
    call_status: str = CALL_STATUS_PROBABLE
    call_confidence: float = 0.0
    call_type_status: str = CALL_TYPE_STATUS_UNAVAILABLE
    media_min_active_pps: float = 5.0
    media_inactivity_gap: float = 3.0
    media_min_segment_duration: float = 2.0
    media_min_segment_packets: int = 10
    duration_estimate: DurationEstimate = field(
        default_factory=lambda: DurationEstimate(
            available=False,
            estimated_start_time=None,
            estimated_end_time=None,
            estimated_duration_seconds=None,
        )
    )
    _flow_evidence: dict[str, list[EvidenceItem]] = field(default_factory=dict)
    _flow_classifications: dict[str, ClassificationResult] = field(default_factory=dict)
    _flow_decisions: dict[str, CallDetectionDecision] = field(default_factory=dict)
    _extra_evidence: dict[str, EvidenceItem] = field(default_factory=dict)
    evidence: list[EvidenceItem] = field(default_factory=list)

    @property
    def duration_seconds(self) -> float:
        return max(0.0, self.end_time - self.start_time)

    @property
    def remote_ips(self) -> set[str]:
        remotes: set[str] = set()
        for flow in self.media_flows.values():
            remotes.update(flow.remote_ips_relative_to(self.local_ips))
        return remotes

    @property
    def all_flows(self) -> list[Flow]:
        return list(self.media_flows.values()) + list(self.signaling_flows.values())

    def add_evidence(self, items: list[EvidenceItem] | tuple[EvidenceItem, ...]) -> None:
        """Merge session-level evidence items keyed by stable key or (category, description)."""
        for item in items:
            dedup_key = item.key if item.key else f"{item.category}:{item.description}"
            self._extra_evidence[dedup_key] = item
        self._rebuild_evidence()

    def _set_flow_evidence(
        self,
        flow_id: str,
        items: list[EvidenceItem] | tuple[EvidenceItem, ...],
    ) -> None:
        """Replace prior evidence snapshot for a flow so live updates never duplicate entries."""
        deduped: dict[str, EvidenceItem] = {}
        for item in items:
            key = item.key if item.key else f"{item.category}:{item.description}"
            deduped[key] = item
        self._flow_evidence[flow_id] = list(deduped.values())
        self._rebuild_evidence()

    def _rebuild_evidence(self) -> None:
        """Build deduplicated session evidence: infra & protocol once, latest flow behaviour once per flow."""
        combined: list[EvidenceItem] = []
        seen_global: set[str] = set()

        # Pass 1: Infrastructure & shared-infrastructure evidence (deduped across session).
        for flow_items in self._flow_evidence.values():
            for item in flow_items:
                if item.category in ("infrastructure", "shared_infrastructure"):
                    key = item.key if item.key else f"{item.category}:{item.description}"
                    if key not in seen_global:
                        seen_global.add(key)
                        combined.append(item)

        # Pass 2: Protocol evidence (deduped across session).
        for flow_items in self._flow_evidence.values():
            for item in flow_items:
                if item.category == "protocol":
                    key = item.key if item.key else f"{item.category}:{item.description}"
                    if key not in seen_global:
                        seen_global.add(key)
                        combined.append(item)

        # Pass 3: Extra session-level correlation evidence.
        for key, item in self._extra_evidence.items():
            if key not in seen_global:
                seen_global.add(key)
                combined.append(item)

        # Pass 4: Behavioural evidence — strictly the latest snapshot per media flow
        # (keyed by (behavioural_key, flow_id) so distinct flows keep their own summary
        # without ever accumulating repeated updates for the same flow!).
        seen_flow_behav: set[str] = set()
        for flow_id, flow_items in self._flow_evidence.items():
            if flow_id not in self.media_flows:
                continue
            for item in flow_items:
                if item.category == "behavioural":
                    base_key = item.key if item.key else item.description
                    # Collapse identical descriptions across flows; keep distinct per-flow metrics once.
                    unique_key = f"{base_key}:{item.description}"
                    if unique_key not in seen_flow_behav:
                        seen_flow_behav.add(unique_key)
                        combined.append(item)

        self.evidence = combined

    def add_media_flow(
        self,
        flow: Flow,
        classification: ClassificationResult,
        decision: CallDetectionDecision,
    ) -> None:
        self.media_flows[flow.flow_id] = flow
        self._flow_classifications[flow.flow_id] = classification
        self._flow_decisions[flow.flow_id] = decision
        self.start_time = min(self.start_time, flow.first_seen)
        self.end_time = max(self.end_time, flow.last_seen)
        self._merge_classification(classification)
        self._recompute_call_metrics()
        self._set_flow_evidence(flow.flow_id, list(classification.evidence) + list(decision.additional_evidence))

    def add_signaling_flow(self, flow: Flow, classification: ClassificationResult) -> None:
        self.signaling_flows[flow.flow_id] = flow
        self._flow_classifications[flow.flow_id] = classification
        if classification.has_dedicated_indicator and self.application == "Unknown":
            self.application = classification.application
            self.classification_status = STATUS_PROBABLE
            self.app_confidence = round(min(0.75, classification.app_confidence * 0.85), 3)
            self.confidence = self.app_confidence
            self._extra_evidence[f"sig_corr:{flow.flow_id}"] = EvidenceItem(
                category="infrastructure",
                description=(
                    f"Correlated same-endpoint signaling flow {flow.flow_id} matched dedicated "
                    f"{classification.application} indicator"
                ),
                weight=round(min(0.40, classification.app_confidence * 0.5), 3),
                source="inferred",
                key=f"sig_corr:{flow.flow_id}",
            )
            self._set_flow_evidence(flow.flow_id, classification.infrastructure_evidence)
        elif (
            classification.has_dedicated_indicator
            and classification.application == self.application
        ):
            if classification.app_confidence > self.app_confidence:
                self.app_confidence = round(classification.app_confidence, 3)
                self.confidence = self.app_confidence
                if classification.classification_status == STATUS_CONFIRMED:
                    self.classification_status = STATUS_CONFIRMED
            self._set_flow_evidence(flow.flow_id, classification.infrastructure_evidence)

    def _merge_classification(self, classification: ClassificationResult) -> None:
        if classification.has_dedicated_indicator:
            if self.application == "Unknown" or classification.app_confidence > self.app_confidence:
                self.application = classification.application
                self.classification_status = classification.classification_status
                self.app_confidence = round(classification.app_confidence, 3)
                self.confidence = self.app_confidence
            elif (
                classification.application == self.application
                and classification.classification_status == STATUS_CONFIRMED
            ):
                self.classification_status = STATUS_CONFIRMED
                self.app_confidence = round(max(self.app_confidence, classification.app_confidence), 3)
                self.confidence = self.app_confidence
        elif self.application == "Unknown":
            self.classification_status = STATUS_UNKNOWN
            self.app_confidence = 0.0
            self.confidence = 0.0

    def _recompute_call_metrics(self) -> None:
        # Call status & confidence are computed purely from media flow decisions.
        active_decisions = [
            self._flow_decisions[fid]
            for fid in self.media_flows
            if fid in self._flow_decisions and self._flow_decisions[fid].is_call_candidate
        ]
        if not active_decisions:
            self.call_status = CALL_STATUS_NOT_A_CALL
            self.call_confidence = 0.0
            self.call_type = "unknown"
            self.call_type_status = CALL_TYPE_STATUS_UNAVAILABLE
            return

        if any(d.call_status == CALL_STATUS_PROBABLE for d in active_decisions):
            self.call_status = CALL_STATUS_PROBABLE
        else:
            self.call_status = CALL_STATUS_POSSIBLE_QUIC

        self.call_confidence = round(max(d.call_confidence for d in active_decisions), 3)

        # Infer session call_type honestly: if a session contains both voice-like and
        # video-like media flows, report 'voice_or_video' rather than hiding the voice flow.
        inferred_types = {d.call_type for d in active_decisions if d.call_type != "unknown"}
        if inferred_types == {"voice"}:
            self.call_type = "voice"
            self.call_type_status = CALL_TYPE_STATUS_INFERRED
        elif inferred_types == {"video"}:
            self.call_type = "video"
            self.call_type_status = CALL_TYPE_STATUS_INFERRED
        elif inferred_types:
            self.call_type = "voice_or_video"
            self.call_type_status = CALL_TYPE_STATUS_INFERRED
        else:
            self.call_type = "unknown"
            self.call_type_status = CALL_TYPE_STATUS_UNAVAILABLE

        outbound = sum(f.local_outbound_packets for f in self.media_flows.values())
        inbound = sum(f.local_inbound_packets for f in self.media_flows.values())
        total_local = outbound + inbound
        if total_local == 0:
            self.direction = "unknown"
        elif outbound / total_local >= 0.75:
            self.direction = "outbound_dominant"
        elif inbound / total_local >= 0.75:
            self.direction = "inbound_dominant"
        else:
            self.direction = "bidirectional"

        self.duration_estimate = estimate_media_activity_duration(
            list(self.media_flows.values()),
            min_active_pps=self.media_min_active_pps,
            max_pause_gap_seconds=self.media_inactivity_gap,
            min_segment_duration_seconds=self.media_min_segment_duration,
            min_segment_packets=self.media_min_segment_packets,
        )

    def per_flow_summaries(self) -> list[dict[str, object]]:
        """Return compact per-flow classification and detection summary for evidence reports."""
        summaries: list[dict[str, object]] = []
        for fid, flow in self.media_flows.items():
            dec = self._flow_decisions.get(fid)
            cls = self._flow_classifications.get(fid)
            summaries.append(
                {
                    "flow_id": fid,
                    "role": "media",
                    "duration_seconds": round(flow.duration_seconds, 2),
                    "total_packets": flow.total_packets,
                    "forward_packets": flow.forward_packets,
                    "reverse_packets": flow.reverse_packets,
                    "average_packet_size": round(flow.avg_packet_size, 1),
                    "average_inter_arrival_ms": round(flow.avg_inter_arrival_ms, 1),
                    "observed_protocols": sorted(flow.observed_protocols),
                    "tls_snis": sorted(flow.tls_snis),
                    "dns_domains": sorted(flow.dns_domains),
                    "inferred_call_type": dec.call_type if dec else "unknown",
                    "call_status": dec.call_status if dec else CALL_STATUS_NOT_A_CALL,
                    "call_confidence": round(dec.call_confidence, 3) if dec else 0.0,
                    "application": cls.application if cls else "Unknown",
                    "reason": dec.reason if dec else "",
                }
            )
        return summaries


class SessionManager:
    """Correlates call-like media flows and same-endpoint signaling flows into call sessions."""

    def __init__(
        self,
        classifier: ApplicationClassifier | None = None,
        call_detector: CallDetector | None = None,
        inactivity_timeout: float = 30.0,
        correlation_window: float = 30.0,
        local_ips: set[str] | None = None,
        media_min_active_pps: float = 5.0,
        media_inactivity_gap: float = 3.0,
        media_min_segment_duration: float = 2.0,
        media_min_segment_packets: int = 10,
    ) -> None:
        self.classifier = classifier or ApplicationClassifier()
        self.call_detector = call_detector or CallDetector()
        self.inactivity_timeout = inactivity_timeout
        self.correlation_window = correlation_window
        self.local_ips = set(local_ips) if local_ips else set()
        self.media_min_active_pps = media_min_active_pps
        self.media_inactivity_gap = media_inactivity_gap
        self.media_min_segment_duration = media_min_segment_duration
        self.media_min_segment_packets = media_min_segment_packets
        self.active_sessions: dict[str, CallSession] = {}
        self.completed_sessions: list[CallSession] = []
        self._recent_signaling: list[tuple[Flow, ClassificationResult]] = []
        self._flow_to_session: dict[str, str] = {}

    def process_flow(self, flow: Flow) -> CallSession | None:
        """Classify a flow and attach it to an existing or newly created call session."""
        classification = self.classifier.classify_flow(flow)
        decision = self.call_detector.evaluate_flow(flow, classification)

        # If this flow is already part of an active session, update it cleanly in place.
        existing_sid = self._flow_to_session.get(flow.flow_id)
        if existing_sid and existing_sid in self.active_sessions:
            session = self.active_sessions[existing_sid]
            if flow.flow_id in session.media_flows:
                if decision.is_call_candidate:
                    session.add_media_flow(flow, classification, decision)
                else:
                    # Flow evolved into a non-call profile (e.g. QUIC bulk download after initial burst).
                    session.media_flows.pop(flow.flow_id, None)
                    session._flow_decisions.pop(flow.flow_id, None)
                    session._flow_evidence.pop(flow.flow_id, None)
                    session._rebuild_evidence()
                    session._recompute_call_metrics()
                    self._flow_to_session.pop(flow.flow_id, None)
                    if not session.media_flows:
                        self.active_sessions.pop(existing_sid, None)
                        return None
            else:
                session.add_signaling_flow(flow, classification)
            return session

        if decision.is_signaling_candidate and not decision.is_call_candidate:
            self._record_signaling(flow, classification)
            target = self._find_session_for_signaling(flow, classification)
            if target is not None:
                target.add_signaling_flow(flow, classification)
                self._flow_to_session[flow.flow_id] = target.session_id
            return None

        if not decision.is_call_candidate:
            return None

        session = self._find_session_for_media(flow, classification)
        if session is None:
            session = CallSession(
                session_id=f"call-{uuid.uuid4().hex[:12]}",
                application=classification.application,
                classification_status=classification.classification_status,
                confidence=classification.app_confidence,
                app_confidence=classification.app_confidence,
                call_type=decision.call_type,
                call_type_status=decision.call_type_status,
                call_status=decision.call_status,
                call_confidence=decision.call_confidence,
                direction=decision.direction,
                call_initiation_direction=decision.call_initiation_direction,
                start_time=flow.first_seen,
                end_time=flow.last_seen,
                local_ips=set(self.local_ips),
                media_min_active_pps=self.media_min_active_pps,
                media_inactivity_gap=self.media_inactivity_gap,
                media_min_segment_duration=self.media_min_segment_duration,
                media_min_segment_packets=self.media_min_segment_packets,
            )
            self.active_sessions[session.session_id] = session

        session.add_media_flow(flow, classification, decision)
        self._flow_to_session[flow.flow_id] = session.session_id

        # Attach only closely related same-endpoint (or SIP) signaling flows.
        self._attach_recent_signaling(session, flow)
        return session

    def process_flows(self, flows: list[Flow]) -> None:
        """Process multiple flows (e.g. flushed at end of PCAP), sorted by start time."""
        for flow in sorted(flows, key=lambda f: (f.first_seen, f.last_seen)):
            self.expire_sessions(flow.first_seen)
            self.process_flow(flow)

    def expire_sessions(self, current_time: float) -> list[CallSession]:
        """Finalize and move sessions that have been inactive beyond inactivity_timeout."""
        expired: list[CallSession] = []
        for sid, session in list(self.active_sessions.items()):
            if current_time - session.end_time >= self.inactivity_timeout:
                session.is_active = False
                self.active_sessions.pop(sid)
                self.completed_sessions.append(session)
                expired.append(session)
                for fid in list(session.media_flows.keys()) + list(session.signaling_flows.keys()):
                    if self._flow_to_session.get(fid) == sid:
                        del self._flow_to_session[fid]

        cutoff = current_time - max(self.correlation_window * 2.0, self.inactivity_timeout * 2.0)
        self._recent_signaling = [
            entry for entry in self._recent_signaling if entry[0].last_seen >= cutoff
        ]
        return expired

    def finalize_all(self) -> list[CallSession]:
        """Finalize all remaining active sessions and return all completed sessions."""
        for sid, session in list(self.active_sessions.items()):
            session.is_active = False
            self.completed_sessions.append(session)
            del self.active_sessions[sid]
        self._flow_to_session.clear()
        self.completed_sessions.sort(key=lambda s: (s.start_time, s.session_id))
        return list(self.completed_sessions)

    def all_sessions(self) -> list[CallSession]:
        """Return both completed and active sessions ordered by start time."""
        combined = list(self.completed_sessions) + list(self.active_sessions.values())
        combined.sort(key=lambda s: (s.start_time, s.session_id))
        return combined

    def _shares_remote_endpoint(self, flow: Flow, session: CallSession) -> bool:
        """Return True only when flows share the same remote peer (safe even if local_ips is empty)."""
        if self.local_ips:
            return bool(flow.remote_ips_relative_to(self.local_ips) & session.remote_ips)
        flow_pair = frozenset((flow.endpoint_a_ip, flow.endpoint_b_ip))
        return any(
            frozenset((mf.endpoint_a_ip, mf.endpoint_b_ip)) == flow_pair
            for mf in session.media_flows.values()
        )

    def _find_session_for_media(
        self,
        flow: Flow,
        classification: ClassificationResult,
    ) -> CallSession | None:
        for session in self.active_sessions.values():
            gap = max(0.0, flow.first_seen - session.end_time, session.start_time - flow.last_seen)
            if gap > self.correlation_window:
                continue

            # Never merge two sessions with different positively identified applications.
            if (
                classification.has_dedicated_indicator
                and session.application != "Unknown"
                and classification.application != session.application
            ):
                continue

            # Only correlate media flows sharing the same remote endpoint IP
            # (e.g., STUN + DTLS + RTP or audio + video UDP streams to the same relay).
            if self._shares_remote_endpoint(flow, session):
                return session

        return None

    def _find_session_for_signaling(
        self,
        flow: Flow,
        classification: ClassificationResult,
    ) -> CallSession | None:
        has_sip = "SIP" in flow.observed_protocols or "SDP" in flow.observed_protocols
        for session in self.active_sessions.values():
            gap = max(0.0, flow.first_seen - session.end_time, session.start_time - flow.last_seen)
            if gap > self.correlation_window:
                continue
            # Always correlate same remote IP.
            if self._shares_remote_endpoint(flow, session):
                return session
            # Avoid attaching unrelated TCP/443 web/chat flows from different IPs.
            if (
                has_sip
                and classification.has_dedicated_indicator
                and session.application == classification.application
            ):
                return session
        return None

    def _record_signaling(self, flow: Flow, classification: ClassificationResult) -> None:
        for idx, (existing, _) in enumerate(self._recent_signaling):
            if existing.flow_id == flow.flow_id:
                self._recent_signaling[idx] = (flow, classification)
                return
        self._recent_signaling.append((flow, classification))

    def _attach_recent_signaling(self, session: CallSession, media_flow: Flow) -> None:
        for sig_flow, sig_cls in self._recent_signaling:
            if sig_flow.flow_id in session.signaling_flows:
                continue
            gap = max(
                0.0,
                media_flow.first_seen - sig_flow.last_seen,
                sig_flow.first_seen - media_flow.last_seen,
            )
            if gap > self.correlation_window:
                continue
            same_remote = self._shares_remote_endpoint(sig_flow, session)
            has_sip = "SIP" in sig_flow.observed_protocols or "SDP" in sig_flow.observed_protocols
            if same_remote or (
                has_sip
                and sig_cls.has_dedicated_indicator
                and session.application != "Unknown"
                and sig_cls.application == session.application
            ):
                session.add_signaling_flow(sig_flow, sig_cls)
