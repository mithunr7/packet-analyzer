"""Explainable hybrid application classification engine.

Separates two distinct decisions:
1. Application identification (`application`, `classification_status`, `app_confidence`),
   driven only by verified infrastructure indicators (TLS SNI, DNS, VoIP subdomains, weak port hints).
2. Real-time media assessment (`real_time_media_score`, `protocol_evidence`, `behavioural_evidence`),
   driven by protocol and flow-behaviour evidence without guessing an application identity.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from processing.flow_tracker import Flow

DEFAULT_SIGNATURES_PATH = Path(__file__).resolve().parent / "signatures.json"

STATUS_CONFIRMED = "confirmed_application_indicator"
STATUS_PROBABLE = "probable_application"
STATUS_UNKNOWN = "unknown_application"

_REAL_TIME_PROTOCOLS = frozenset({"RTP", "RTCP", "DTLS", "STUN", "TURN", "SIP", "SDP"})
_WEB_PORTS = frozenset({80, 443, 8080, 8443})


def _normalize_domain(domain: str) -> str:
    return domain.strip().lower().rstrip(".")


def domain_matches(observed: str, pattern: str) -> bool:
    """Exact or subdomain suffix match (prevents spoofed suffix matches like notwhatsapp.com)."""
    obs = _normalize_domain(observed)
    pat = _normalize_domain(pattern)
    if not obs or not pat:
        return False
    return obs == pat or obs.endswith(f".{pat}")


def flow_size_bucket_ratio(flow: Flow, bucket: str) -> float:
    """Return the fraction of packets in the given histogram bucket."""
    if flow.total_packets <= 0:
        return 0.0
    return flow.packet_size_distribution.get(bucket, 0) / flow.total_packets


def is_quic_web_profile(flow: Flow) -> tuple[bool, str]:
    """Identify HTTP/3 / QUIC web or streaming traffic masquerading as bidirectional UDP.

    Typical web/streaming QUIC flows on UDP/443 without RTP/RTCP/DTLS/STUN/TURN show:
    - Large MTU-sized payload chunks (`1200+` bucket) paired with small ACK packets,
    - High inter-arrival variability (bursty request/response or buffered chunk fetching),
    - Or significant asymmetry in packet counts.
    """
    if flow.transport_protocol.upper() != "UDP":
        return False, ""
    if "QUIC" not in flow.observed_protocols:
        return False, ""
    if flow.observed_protocols & _REAL_TIME_PROTOCOLS:
        return False, ""

    is_web_port = flow.endpoint_a_port in _WEB_PORTS or flow.endpoint_b_port in _WEB_PORTS
    if not is_web_port:
        return False, ""

    bdir = flow.bidirectionality_ratio
    mtu_ratio = flow_size_bucket_ratio(flow, "1200+")
    tiny_ratio = flow_size_bucket_ratio(flow, "0-99")
    avg_iat = flow.avg_inter_arrival_ms
    iat_cv = (flow.inter_arrival_std_ms / avg_iat) if avg_iat > 0 else 0.0
    size_cv = (flow.packet_size_std / flow.avg_packet_size) if flow.avg_packet_size > 0 else 0.0

    # Asymmetric download/streaming over QUIC/443.
    if bdir < 0.35:
        return True, (
            f"asymmetric QUIC/443 traffic (bidirectionality {bdir:.2f}, "
            f"{mtu_ratio * 100:.0f}% packets >=1200B)"
        )

    # MTU-heavy HTTP/3 transfers (e.g., WhatsApp Web assets/bundles, YouTube video segments).
    if mtu_ratio >= 0.25 and bdir < 0.75:
        return True, (
            f"MTU-chunked QUIC/443 profile ({mtu_ratio * 100:.0f}% packets >=1200B, "
            f"bidirectionality {bdir:.2f})"
        )

    # Bimodal tiny-ACK + MTU-chunk HTTP/3 profile with bursty timing (e.g., YouTube/browsing).
    if mtu_ratio >= 0.15 and tiny_ratio >= 0.30 and (size_cv >= 0.90 or iat_cv >= 2.5):
        return True, (
            f"bimodal HTTP/3 QUIC/443 profile ({tiny_ratio * 100:.0f}% <100B ACKs, "
            f"{mtu_ratio * 100:.0f}% >=1200B, IAT CV {iat_cv:.2f}, size CV {size_cv:.2f})"
        )

    # Sparse, very bursty QUIC request/response traffic.
    if iat_cv >= 3.0 and flow.packets_per_second < 20.0 and flow.total_packets < 300:
        return True, (
            f"sparse bursty QUIC/443 traffic ({flow.total_packets} pkts, "
            f"{flow.packets_per_second:.1f} pps, IAT CV {iat_cv:.2f})"
        )

    return False, ""


@dataclass(frozen=True)
class EvidenceItem:
    """Single explainable classification or detection signal."""

    category: str
    description: str
    weight: float
    source: str = "measured"  # "measured" or "inferred"
    key: str = ""  # Stable identifier used to deduplicate evolving per-flow snapshots.

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "category": self.category,
            "description": self.description,
            "weight": round(self.weight, 3),
            "source": self.source,
        }
        if self.key:
            payload["key"] = self.key
        return payload


@dataclass
class ClassificationResult:
    """Hybrid classification result separating application identity from media likelihood."""

    application: str
    classification_status: str
    confidence: float  # Application identity confidence when matched; 0.0 when Unknown.
    evidence: list[EvidenceItem] = field(default_factory=list)
    candidate_scores: dict[str, float] = field(default_factory=dict)
    is_shared_infrastructure: bool = False
    has_dedicated_indicator: bool = False
    real_time_media_score: float = 0.0
    app_confidence: float = 0.0
    protocol_score: float = 0.0
    behavioural_score: float = 0.0
    infrastructure_evidence: list[EvidenceItem] = field(default_factory=list)
    protocol_evidence: list[EvidenceItem] = field(default_factory=list)
    behavioural_evidence: list[EvidenceItem] = field(default_factory=list)
    quic_web_suspected: bool = False
    quic_web_reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "application": self.application,
            "classification_status": self.classification_status,
            "confidence": round(self.confidence, 3),
            "app_confidence": round(self.app_confidence, 3),
            "evidence": [e.to_dict() for e in self.evidence],
            "candidate_scores": {k: round(v, 3) for k, v in self.candidate_scores.items()},
            "is_shared_infrastructure": self.is_shared_infrastructure,
            "real_time_media_score": round(self.real_time_media_score, 3),
            "protocol_score": round(self.protocol_score, 3),
            "behavioural_score": round(self.behavioural_score, 3),
            "quic_web_suspected": self.quic_web_suspected,
        }


class ApplicationClassifier:
    """Classifies network flows using separated infrastructure, protocol, and behavioural signals."""

    def __init__(self, signatures_path: str | Path | None = None) -> None:
        self.signatures_path = Path(signatures_path) if signatures_path else DEFAULT_SIGNATURES_PATH
        self.signatures = self._load_signatures(self.signatures_path)
        self.applications: dict[str, dict[str, Any]] = self.signatures.get("applications", {})
        self.shared_domains: list[dict[str, Any]] = self.signatures.get(
            "shared_infrastructure_domains", []
        )
        self.generic_voip_ports: dict[str, set[int]] = {
            proto.upper(): set(ports)
            for proto, ports in self.signatures.get("generic_voip_ports", {}).items()
        }

    @staticmethod
    def _load_signatures(path: Path) -> dict[str, Any]:
        if not path.is_file():
            raise FileNotFoundError(f"Signatures file not found: {path}")
        with path.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
        if not isinstance(data, dict) or "applications" not in data:
            raise ValueError(f"Invalid signatures.json format in {path}")
        return data

    def classify_flow(self, flow: Flow) -> ClassificationResult:
        """Evaluate application identity separately from real-time media likelihood."""
        infra_evidence: list[EvidenceItem] = []
        app_scores: dict[str, float] = {}
        app_direct_sni: dict[str, bool] = {}
        app_voip_subdomain: dict[str, bool] = {}
        app_evidence: dict[str, list[EvidenceItem]] = {}
        shared_hits: list[dict[str, Any]] = []
        seen_shared_domains: set[str] = set()

        def add_app_score(app_name: str, weight: float, item: EvidenceItem) -> None:
            app_scores[app_name] = app_scores.get(app_name, 0.0) + weight
            app_evidence.setdefault(app_name, []).append(item)

        # --- A. Service infrastructure evidence (determines application identity) ---
        for sni in sorted(flow.tls_snis):
            matched_apps = self._match_dedicated_domain(sni)
            if matched_apps:
                for app_name, matched_pat, is_voip_sub in matched_apps:
                    app_direct_sni[app_name] = True
                    base_weight = 0.65
                    add_app_score(
                        app_name,
                        base_weight,
                        EvidenceItem(
                            category="infrastructure",
                            description=f"TLS SNI '{sni}' matches dedicated {app_name} domain '{matched_pat}'",
                            weight=base_weight,
                            source="measured",
                            key=f"infra:sni:{app_name}:{sni}",
                        ),
                    )
                    if is_voip_sub:
                        app_voip_subdomain[app_name] = True
                        add_app_score(
                            app_name,
                            0.15,
                            EvidenceItem(
                                category="infrastructure",
                                description=f"TLS SNI '{sni}' matches {app_name} voice/media subdomain '{matched_pat}'",
                                weight=0.15,
                                source="measured",
                                key=f"infra:sni_voip:{app_name}:{sni}",
                            ),
                        )
            else:
                shared = self._match_shared_domain(sni)
                if shared and sni not in seen_shared_domains:
                    seen_shared_domains.add(sni)
                    shared_hits.append({"observed": sni, "source": "TLS SNI", **shared})

        for domain in sorted(flow.dns_domains):
            matched_apps = self._match_dedicated_domain(domain)
            if matched_apps:
                for app_name, matched_pat, is_voip_sub in matched_apps:
                    if domain in flow.tls_snis:
                        continue
                    base_weight = 0.55
                    add_app_score(
                        app_name,
                        base_weight,
                        EvidenceItem(
                            category="infrastructure",
                            description=f"DNS indicator '{domain}' matches dedicated {app_name} domain '{matched_pat}'",
                            weight=base_weight,
                            source="measured",
                            key=f"infra:dns:{app_name}:{domain}",
                        ),
                    )
                    if is_voip_sub and not app_voip_subdomain.get(app_name):
                        app_voip_subdomain[app_name] = True
                        add_app_score(
                            app_name,
                            0.15,
                            EvidenceItem(
                                category="infrastructure",
                                description=f"DNS indicator '{domain}' matches {app_name} voice/media subdomain '{matched_pat}'",
                                weight=0.15,
                                source="measured",
                                key=f"infra:dns_voip:{app_name}:{domain}",
                            ),
                        )
            else:
                shared = self._match_shared_domain(domain)
                if shared and domain not in seen_shared_domains:
                    seen_shared_domains.add(domain)
                    shared_hits.append({"observed": domain, "source": "DNS", **shared})

        is_shared_infra = bool(shared_hits) and not app_scores
        for hit in shared_hits:
            possible = ", ".join(hit.get("possible_applications", []))
            infra_evidence.append(
                EvidenceItem(
                    category="shared_infrastructure",
                    description=(
                        f"{hit['source']} '{hit['observed']}' uses shared {hit.get('owner', '')} "
                        f"infrastructure ({hit['domain']}); may serve: {possible}"
                    ),
                    weight=0.0,
                    source="measured",
                    key=f"infra:shared:{hit['observed']}",
                )
            )

        # Weak supporting port hints apply only to apps already having domain evidence.
        proto_upper = flow.transport_protocol.upper()
        flow_ports = {flow.endpoint_a_port, flow.endpoint_b_port}
        for app_name in list(app_scores.keys()):
            supporting_ports = set(
                self.applications.get(app_name, {}).get("supporting_ports", {}).get(proto_upper.lower(), [])
            )
            matched_ports = sorted(flow_ports & supporting_ports)
            if matched_ports:
                add_app_score(
                    app_name,
                    0.05,
                    EvidenceItem(
                        category="infrastructure",
                        description=(
                            f"{proto_upper} port(s) {matched_ports} align with documented {app_name} ports "
                            "(weak supporting hint only)"
                        ),
                        weight=0.05,
                        source="measured",
                        key=f"infra:port:{app_name}:{proto_upper}:{matched_ports}",
                    ),
                )

        # --- B. Protocol evidence (separate from app identity) ---
        protocol_score, proto_evidence = self._evaluate_protocol_evidence(flow)

        # --- C. Behavioural evidence (separate from app identity) ---
        quic_web_suspected, quic_web_reason = is_quic_web_profile(flow)
        behav_score, behav_evidence = self._evaluate_behavioural_evidence(
            flow,
            quic_web_suspected=quic_web_suspected,
            quic_web_reason=quic_web_reason,
        )

        combined_rt_score = min(1.0, max(0.0, behav_score + protocol_score))

        # --- Final application identity decision (independent of call likelihood!) ---
        if not app_scores:
            all_evidence = infra_evidence + proto_evidence + behav_evidence
            return ClassificationResult(
                application="Unknown",
                classification_status=STATUS_UNKNOWN,
                confidence=0.0,
                app_confidence=0.0,
                evidence=all_evidence,
                candidate_scores={},
                is_shared_infrastructure=is_shared_infra,
                has_dedicated_indicator=False,
                real_time_media_score=round(combined_rt_score, 3),
                protocol_score=round(protocol_score, 3),
                behavioural_score=round(behav_score, 3),
                infrastructure_evidence=infra_evidence,
                protocol_evidence=proto_evidence,
                behavioural_evidence=behav_evidence,
                quic_web_suspected=quic_web_suspected,
                quic_web_reason=quic_web_reason,
            )

        # Cap app confidence purely from infrastructure/domain evidence so behavioural stats
        # never inflate application identity claims.
        final_scores: dict[str, float] = {
            app_name: min(0.95, score)
            for app_name, score in app_scores.items()
        }

        ranked = sorted(final_scores.items(), key=lambda item: item[1], reverse=True)
        best_app, best_score = ranked[0]
        selected_infra = list(app_evidence.get(best_app, [])) + infra_evidence

        ambiguous = len(ranked) > 1 and (best_score - ranked[1][1]) < 0.15
        if ambiguous:
            selected_infra.append(
                EvidenceItem(
                    category="infrastructure",
                    description=(
                        f"Multiple application indicators present: {ranked[0][0]} ({ranked[0][1]:.2f}) "
                        f"vs {ranked[1][0]} ({ranked[1][1]:.2f})"
                    ),
                    weight=0.0,
                    source="inferred",
                    key="infra:ambiguous_candidates",
                )
            )
            status = STATUS_PROBABLE
        elif (app_direct_sni.get(best_app) or app_voip_subdomain.get(best_app)) and best_score >= 0.65:
            status = STATUS_CONFIRMED
        elif best_score >= 0.70:
            status = STATUS_CONFIRMED
        elif best_score >= 0.45:
            status = STATUS_PROBABLE
        else:
            status = STATUS_UNKNOWN

        all_evidence = selected_infra + proto_evidence + behav_evidence
        return ClassificationResult(
            application=best_app,
            classification_status=status,
            confidence=round(best_score, 3),
            app_confidence=round(best_score, 3),
            evidence=all_evidence,
            candidate_scores={k: round(v, 3) for k, v in ranked},
            is_shared_infrastructure=False,
            has_dedicated_indicator=True,
            real_time_media_score=round(combined_rt_score, 3),
            protocol_score=round(protocol_score, 3),
            behavioural_score=round(behav_score, 3),
            infrastructure_evidence=selected_infra,
            protocol_evidence=proto_evidence,
            behavioural_evidence=behav_evidence,
            quic_web_suspected=quic_web_suspected,
            quic_web_reason=quic_web_reason,
        )

    def _match_dedicated_domain(self, observed: str) -> list[tuple[str, str, bool]]:
        matches: list[tuple[str, str, bool]] = []
        for app_name, spec in self.applications.items():
            voip_subs = spec.get("voip_subdomains", [])
            matched_pat: str | None = None
            is_voip_sub = False
            for pat in spec.get("dedicated_domains", []):
                if domain_matches(observed, pat):
                    if matched_pat is None or len(pat) > len(matched_pat):
                        matched_pat = pat
            for vpat in voip_subs:
                if domain_matches(observed, vpat):
                    is_voip_sub = True
                    if matched_pat is None or len(vpat) > len(matched_pat):
                        matched_pat = vpat
            if matched_pat is not None:
                matches.append((app_name, matched_pat, is_voip_sub))
        return matches

    def _match_shared_domain(self, observed: str) -> dict[str, Any] | None:
        best: dict[str, Any] | None = None
        for entry in self.shared_domains:
            pat = entry.get("domain", "")
            if domain_matches(observed, pat):
                if best is None or len(pat) > len(best.get("domain", "")):
                    best = entry
        return best

    def _evaluate_protocol_evidence(self, flow: Flow) -> tuple[float, list[EvidenceItem]]:
        score = 0.0
        items: list[EvidenceItem] = []
        protos = flow.observed_protocols

        if "RTP" in protos or "RTCP" in protos:
            score += 0.25
            items.append(
                EvidenceItem(
                    category="protocol",
                    description=f"RTP/RTCP media protocol observed ({flow.rtp_packets} RTP, {flow.rtcp_packets} RTCP packets)",
                    weight=0.25,
                    source="measured",
                    key="proto:rtp_rtcp",
                )
            )
        if "DTLS" in protos:
            score += 0.15
            items.append(
                EvidenceItem(
                    category="protocol",
                    description=f"DTLS handshake/record observed ({flow.dtls_packets} packets; common in WebRTC/SRTP)",
                    weight=0.15,
                    source="measured",
                    key="proto:dtls",
                )
            )
        if "STUN" in protos or "TURN" in protos:
            score += 0.15
            items.append(
                EvidenceItem(
                    category="protocol",
                    description=f"STUN/TURN NAT traversal observed ({flow.stun_packets} STUN, {flow.turn_packets} TURN packets)",
                    weight=0.15,
                    source="measured",
                    key="proto:stun_turn",
                )
            )
        if "SIP" in protos or "SDP" in protos:
            score += 0.25
            items.append(
                EvidenceItem(
                    category="protocol",
                    description="SIP/SDP VoIP signaling protocol observed",
                    weight=0.25,
                    source="measured",
                    key="proto:sip_sdp",
                )
            )
        if "QUIC" in protos and not (protos & _REAL_TIME_PROTOCOLS):
            items.append(
                EvidenceItem(
                    category="protocol",
                    description="QUIC observed without RTP/RTCP/DTLS/STUN/TURN; could be HTTP/3 web/streaming or encrypted relay",
                    weight=0.0,
                    source="measured",
                    key="proto:quic_only",
                )
            )

        proto_upper = flow.transport_protocol.upper()
        generic_ports = self.generic_voip_ports.get(proto_upper, set())
        hit_ports = sorted({flow.endpoint_a_port, flow.endpoint_b_port} & generic_ports)
        if hit_ports:
            score += 0.05
            items.append(
                EvidenceItem(
                    category="protocol",
                    description=f"Generic VoIP/NAT traversal {proto_upper} port(s) observed: {hit_ports}",
                    weight=0.05,
                    source="measured",
                    key="proto:generic_voip_port",
                )
            )

        if proto_upper == "UDP" and score > 0.0:
            items.append(
                EvidenceItem(
                    category="protocol",
                    description="UDP transport combined with real-time protocol indicators",
                    weight=0.0,
                    source="measured",
                    key="proto:udp_transport",
                )
            )
        elif proto_upper == "UDP":
            items.append(
                EvidenceItem(
                    category="protocol",
                    description="UDP transport observed (insufficient on its own to indicate a call)",
                    weight=0.0,
                    source="measured",
                    key="proto:udp_transport",
                )
            )

        return min(0.50, score), items

    def _evaluate_behavioural_evidence(
        self,
        flow: Flow,
        *,
        quic_web_suspected: bool = False,
        quic_web_reason: str = "",
    ) -> tuple[float, list[EvidenceItem]]:
        items: list[EvidenceItem] = []

        # Suppress pure DNS traffic immediately.
        if (
            flow.endpoint_a_port == 53
            or flow.endpoint_b_port == 53
            or flow.observed_protocols == {"DNS"}
        ):
            items.append(
                EvidenceItem(
                    category="behavioural",
                    description="DNS lookup traffic excluded from real-time media scoring",
                    weight=0.0,
                    source="measured",
                    key="behav:dns",
                )
            )
            return 0.0, items

        # Very short flows lack sustained communication evidence.
        if flow.total_packets < 10 or flow.duration_seconds < 2.0:
            return 0.0, items

        score = 0.0
        duration = flow.duration_seconds
        bdir = flow.bidirectionality_ratio
        pps = flow.packets_per_second
        avg_size = flow.avg_packet_size
        size_cv = (flow.packet_size_std / avg_size) if avg_size > 0 else 0.0
        avg_iat = flow.avg_inter_arrival_ms
        iat_std = flow.inter_arrival_std_ms
        iat_cv = (iat_std / avg_iat) if avg_iat > 0 else 999.0
        mtu_ratio = flow_size_bucket_ratio(flow, "1200+")
        mid_large_ratio = flow_size_bucket_ratio(flow, "800-1199")

        # Sustained traffic
        if duration >= 10.0:
            score += 0.15
            items.append(
                EvidenceItem(
                    category="behavioural",
                    description=f"Sustained flow duration ({duration:.1f}s)",
                    weight=0.15,
                    source="measured",
                    key="behav:duration",
                )
            )
        elif duration >= 5.0:
            score += 0.08
            items.append(
                EvidenceItem(
                    category="behavioural",
                    description=f"Moderately sustained flow duration ({duration:.1f}s)",
                    weight=0.08,
                    source="measured",
                    key="behav:duration",
                )
            )

        # Bidirectional communication
        if bdir >= 0.25:
            score += 0.22
            items.append(
                EvidenceItem(
                    category="behavioural",
                    description=(
                        f"Balanced bidirectional traffic ({flow.forward_packets} fwd / "
                        f"{flow.reverse_packets} rev packets, ratio {bdir:.2f})"
                    ),
                    weight=0.22,
                    source="measured",
                    key="behav:bidirectionality",
                )
            )
        elif bdir >= 0.12:
            score += 0.10
            items.append(
                EvidenceItem(
                    category="behavioural",
                    description=(
                        f"Partially bidirectional traffic ({flow.forward_packets} fwd / "
                        f"{flow.reverse_packets} rev packets, ratio {bdir:.2f})"
                    ),
                    weight=0.10,
                    source="measured",
                    key="behav:bidirectionality",
                )
            )
        else:
            score -= 0.15
            items.append(
                EvidenceItem(
                    category="behavioural",
                    description=(
                        f"Asymmetric traffic ({flow.forward_packets} fwd / {flow.reverse_packets} rev, "
                        f"ratio {bdir:.2f}); atypical for interactive voice/video calls"
                    ),
                    weight=-0.15,
                    source="inferred",
                    key="behav:bidirectionality",
                )
            )

        # Packet frequency
        if 5.0 <= pps <= 300.0:
            score += 0.15
            items.append(
                EvidenceItem(
                    category="behavioural",
                    description=f"Real-time-compatible packet rate ({pps:.1f} pps)",
                    weight=0.15,
                    source="measured",
                    key="behav:packet_rate",
                )
            )
        elif (
            300.0 < pps <= 450.0
            and not quic_web_suspected
            and bdir >= 0.50
            and mid_large_ratio >= 0.40
            and mtu_ratio < 0.15
        ):
            score += 0.15
            items.append(
                EvidenceItem(
                    category="behavioural",
                    description=(
                        f"High-rate paced video-compatible packet rate ({pps:.1f} pps, "
                        f"{mid_large_ratio * 100:.0f}% in 800-1199B, {mtu_ratio * 100:.1f}% >=1200B)"
                    ),
                    weight=0.15,
                    source="measured",
                    key="behav:packet_rate",
                )
            )
        elif pps > 500.0 and flow.large_packet_ratio > 0.6:
            score -= 0.15
            items.append(
                EvidenceItem(
                    category="behavioural",
                    description=f"High-rate large-packet burst ({pps:.1f} pps); resembles bulk transfer/streaming",
                    weight=-0.15,
                    source="inferred",
                    key="behav:packet_rate",
                )
            )

        # Packet size distribution (guard against bimodal tiny-ACK + MTU-chunk web traffic!)
        if 60.0 <= avg_size <= 1350.0:
            if 60.0 <= avg_size <= 400.0 and mtu_ratio < 0.10 and size_cv < 1.1:
                score += 0.13
                items.append(
                    EvidenceItem(
                        category="behavioural",
                        description=(
                            f"Voice-like packet size profile ({avg_size:.1f}B avg, "
                            f"std {flow.packet_size_std:.0f}B, {mtu_ratio * 100:.1f}% >=1200B)"
                        ),
                        weight=0.13,
                        source="inferred",
                        key="behav:packet_size",
                    )
                )
            elif mid_large_ratio >= 0.40 and mtu_ratio < 0.15:
                score += 0.14
                items.append(
                    EvidenceItem(
                        category="behavioural",
                        description=(
                            f"Paced media-frame packet size profile ({avg_size:.1f}B avg, "
                            f"{mid_large_ratio * 100:.0f}% in 800-1199B, {mtu_ratio * 100:.1f}% >=1200B)"
                        ),
                        weight=0.14,
                        source="inferred",
                        key="behav:packet_size",
                    )
                )
            elif mtu_ratio >= 0.25 and size_cv >= 0.55:
                score -= 0.08
                items.append(
                    EvidenceItem(
                        category="behavioural",
                        description=(
                            f"MTU-chunked packet size profile ({avg_size:.1f}B avg, "
                            f"{mtu_ratio * 100:.0f}% >=1200B, size CV {size_cv:.2f}); "
                            "resembles HTTP/3 or bulk transfer"
                        ),
                        weight=-0.08,
                        source="inferred",
                        key="behav:packet_size",
                    )
                )
            else:
                score += 0.08
                items.append(
                    EvidenceItem(
                        category="behavioural",
                        description=(
                            f"Mixed packet size profile ({avg_size:.1f}B avg, "
                            f"std {flow.packet_size_std:.0f}B)"
                        ),
                        weight=0.08,
                        source="measured",
                        key="behav:packet_size",
                    )
                )

        # Inter-arrival timing & pacing regularity (avoid rewarding bursty web flows!)
        if 3.0 <= avg_iat <= 120.0:
            if iat_cv <= 1.2:
                score += 0.20
                items.append(
                    EvidenceItem(
                        category="behavioural",
                        description=f"Regular real-time packet pacing ({avg_iat:.1f} ms avg IAT, CV {iat_cv:.2f})",
                        weight=0.20,
                        source="measured",
                        key="behav:iat",
                    )
                )
            elif iat_cv <= 2.5:
                score += 0.10
                items.append(
                    EvidenceItem(
                        category="behavioural",
                        description=f"Moderately variable inter-arrival time ({avg_iat:.1f} ms avg IAT, CV {iat_cv:.2f})",
                        weight=0.10,
                        source="measured",
                        key="behav:iat",
                    )
                )
            else:
                items.append(
                    EvidenceItem(
                        category="behavioural",
                        description=(
                            f"Bursty/paused inter-arrival timing ({avg_iat:.1f} ms avg IAT, "
                            f"std {iat_std:.1f} ms, CV {iat_cv:.2f})"
                        ),
                        weight=0.0,
                        source="measured",
                        key="behav:iat",
                    )
                )

        # Suppress TCP web ports without RT protocols.
        has_rt_proto = bool(flow.observed_protocols & _REAL_TIME_PROTOCOLS)
        is_web_port = flow.endpoint_a_port in _WEB_PORTS or flow.endpoint_b_port in _WEB_PORTS
        if not has_rt_proto and is_web_port and flow.transport_protocol.upper() == "TCP":
            score *= 0.25
            items.append(
                EvidenceItem(
                    category="behavioural",
                    description="TCP web port without RTP/STUN/TURN/DTLS indicators; likely browsing/signaling",
                    weight=0.0,
                    source="inferred",
                    key="behav:tcp_web",
                )
            )

        # Dampen web/streaming QUIC/443 profiles.
        if quic_web_suspected:
            score *= 0.30
            items.append(
                EvidenceItem(
                    category="behavioural",
                    description=f"Suppressed as probable web/streaming QUIC: {quic_web_reason}",
                    weight=0.0,
                    source="inferred",
                    key="behav:quic_web",
                )
            )

        # Large-packet asymmetric downloads/video streaming penalty.
        if bdir < 0.15 and flow.large_packet_ratio > 0.50:
            score *= 0.20
            items.append(
                EvidenceItem(
                    category="behavioural",
                    description="Asymmetric large-packet flow resembles media streaming or file download",
                    weight=0.0,
                    source="inferred",
                    key="behav:asymmetric_bulk",
                )
            )

        return max(0.0, min(0.85, score)), items
