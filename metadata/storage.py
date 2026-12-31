"""JSON/CSV persistence and readable terminal reporting for detected call sessions."""

from __future__ import annotations

import csv
import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_OUTPUT_DIR = Path(__file__).resolve().parent.parent / "output"
DEFAULT_JSON_PATH = DEFAULT_OUTPUT_DIR / "detected_calls.json"
DEFAULT_CSV_PATH = DEFAULT_OUTPUT_DIR / "detected_calls.csv"

CSV_COLUMNS: tuple[str, ...] = (
    "session_id",
    "application",
    "classification_status",
    "app_confidence",
    "call_status",
    "call_confidence",
    "call_type",
    "call_type_status",
    "direction",
    "call_initiation_direction",
    "start_time",
    "end_time",
    "duration_seconds",
    "flow_duration_seconds",
    "estimated_call_duration_seconds",
    "estimated_call_start_time",
    "estimated_call_end_time",
    "transport_protocols",
    "total_packets",
    "total_bytes",
    "forward_packets",
    "reverse_packets",
    "average_packet_size",
    "average_inter_arrival_ms",
    "data_source",
    "flow_count",
    "evidence_summary",
)


def _atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=".tmp_", suffix=path.suffix)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
            handle.write(content)
        os.replace(tmp_name, path)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def save_json(
    records: list[dict[str, Any]],
    json_path: str | Path = DEFAULT_JSON_PATH,
    source_mode: str = "live_capture",
    capture_info: dict[str, Any] | None = None,
) -> Path:
    """Write detected session metadata records to JSON atomically."""
    target = Path(json_path)
    payload: dict[str, Any] = {
        "generated_at": datetime.now(tz=timezone.utc).isoformat().replace("+00:00", "Z"),
        "source_mode": source_mode,
        "session_count": len(records),
        "capture_info": capture_info or {},
        "sessions": records,
    }
    _atomic_write_text(target, json.dumps(payload, indent=2))
    return target


def load_json(json_path: str | Path = DEFAULT_JSON_PATH) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Load session metadata records from a JSON report file."""
    target = Path(json_path)
    if not target.is_file():
        raise FileNotFoundError(f"JSON report file not found: {target}")
    with target.open("r", encoding="utf-8") as handle:
        data = json.load(handle)

    if isinstance(data, list):
        return data, {}
    if isinstance(data, dict) and isinstance(data.get("sessions"), list):
        meta = {k: v for k, v in data.items() if k != "sessions"}
        return data["sessions"], meta
    raise ValueError(f"Invalid detected calls JSON format in {target}")


def save_csv(
    records: list[dict[str, Any]],
    csv_path: str | Path = DEFAULT_CSV_PATH,
) -> Path:
    """Export detected session metadata records to CSV atomically."""
    target = Path(csv_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=target.parent, prefix=".tmp_", suffix=".csv")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=list(CSV_COLUMNS))
            writer.writeheader()
            for rec in records:
                ev_items = rec.get("evidence", [])
                ev_summary = "; ".join(
                    str(item.get("description", item)) if isinstance(item, dict) else str(item)
                    for item in ev_items[:6]
                )
                protocols = rec.get("transport_protocols", [])
                flows = rec.get("associated_flows", [])
                writer.writerow(
                    {
                        "session_id": rec.get("session_id", ""),
                        "application": rec.get("application", "Unknown"),
                        "classification_status": rec.get("classification_status", "unknown_application"),
                        "app_confidence": rec.get("app_confidence", rec.get("confidence", 0.0)),
                        "call_status": rec.get("call_status", "probable_call"),
                        "call_confidence": rec.get("call_confidence", 0.0),
                        "call_type": rec.get("call_type", "unknown"),
                        "call_type_status": rec.get("call_type_status", "unavailable"),
                        "direction": rec.get("direction", "unknown"),
                        "call_initiation_direction": rec.get("call_initiation_direction", "unknown"),
                        "start_time": rec.get("start_time", ""),
                        "end_time": rec.get("end_time", ""),
                        "duration_seconds": rec.get("duration_seconds", 0.0),
                        "flow_duration_seconds": rec.get("flow_duration_seconds", rec.get("duration_seconds", 0.0)),
                        "estimated_call_duration_seconds": (
                            ""
                            if rec.get("estimated_call_duration_seconds") is None
                            else rec.get("estimated_call_duration_seconds")
                        ),
                        "estimated_call_start_time": rec.get("estimated_call_start_time") or "",
                        "estimated_call_end_time": rec.get("estimated_call_end_time") or "",
                        "transport_protocols": ",".join(str(p) for p in protocols),
                        "total_packets": rec.get("total_packets", 0),
                        "total_bytes": rec.get("total_bytes", 0),
                        "forward_packets": rec.get("forward_packets", 0),
                        "reverse_packets": rec.get("reverse_packets", 0),
                        "average_packet_size": rec.get("average_packet_size", 0.0),
                        "average_inter_arrival_ms": rec.get("average_inter_arrival_ms", 0.0),
                        "data_source": rec.get("data_source", ""),
                        "flow_count": len(flows),
                        "evidence_summary": ev_summary,
                    }
                )
        os.replace(tmp_name, target)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise
    return target


def save_results(
    records: list[dict[str, Any]],
    json_path: str | Path = DEFAULT_JSON_PATH,
    csv_path: str | Path = DEFAULT_CSV_PATH,
    source_mode: str = "live_capture",
    capture_info: dict[str, Any] | None = None,
) -> tuple[Path, Path]:
    """Persist detected session metadata to both JSON and CSV files."""
    saved_json = save_json(records, json_path=json_path, source_mode=source_mode, capture_info=capture_info)
    saved_csv = save_csv(records, csv_path=csv_path)
    return saved_json, saved_csv


def _format_bytes(num_bytes: int) -> str:
    value = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024.0 or unit == "GB":
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024.0
    return f"{num_bytes} B"


def _format_evidence_lines(items: list[Any], indent: str = "        ") -> list[str]:
    lines: list[str] = []
    for item in items:
        if isinstance(item, dict):
            src = item.get("source", "measured")
            desc = item.get("description", "")
            weight = item.get("weight", 0.0)
            weight_str = f" ({weight:+.2f})" if weight else ""
            lines.append(f"{indent}- [{src}]{weight_str} {desc}")
        else:
            lines.append(f"{indent}- {item}")
    return lines


def format_terminal_report(records: list[dict[str, Any]], source_label: str = "") -> str:
    """Format detected call sessions with separated application ID and call evidence reports."""
    lines: list[str] = []
    header = "Detected Probable Call Sessions"
    if source_label:
        header = f"{header} ({source_label})"
    lines.append("=" * 78)
    lines.append(header)
    lines.append("=" * 78)

    if not records:
        lines.append("No probable voice/video call sessions detected.")
        lines.append("Note: Background browsing, DNS queries, and web/streaming QUIC are filtered out.")
        return "\n".join(lines)

    for idx, rec in enumerate(records, start=1):
        lines.append(f"[{idx}] Session ID: {rec.get('session_id', 'n/a')}")
        lines.append(
            f"    Application ID : {rec.get('application', 'Unknown')} | "
            f"Status: {rec.get('classification_status', 'unknown_application')} | "
            f"App confidence: {float(rec.get('app_confidence', rec.get('confidence', 0.0))):.2f}"
        )
        lines.append(
            f"    Call Detection : {rec.get('call_status', 'probable_call')} | "
            f"Call confidence: {float(rec.get('call_confidence', 0.0)):.2f} | "
            f"Type: {rec.get('call_type', 'unknown')} ({rec.get('call_type_status', 'unavailable')})"
        )
        lines.append(
            f"    Flow Window    : {rec.get('start_time', 'n/a')} -> {rec.get('end_time', 'n/a')} "
            f"({float(rec.get('flow_duration_seconds', rec.get('duration_seconds', 0.0))):.2f}s measured)"
        )
        est_dur = rec.get("estimated_call_duration_seconds")
        if est_dur is not None:
            lines.append(
                f"    Est. Media Call: {rec.get('estimated_call_start_time', 'n/a')} -> "
                f"{rec.get('estimated_call_end_time', 'n/a')} "
                f"({float(est_dur):.2f}s inferred, {rec.get('duration_estimation_method', 'inferred')})"
            )
        else:
            lines.append("    Est. Media Call: unavailable (insufficient timestamped media activity)")
        lines.append(
            f"    Traffic        : {rec.get('total_packets', 0)} pkts "
            f"(fwd {rec.get('forward_packets', 0)} / rev {rec.get('reverse_packets', 0)}) | "
            f"{_format_bytes(int(rec.get('total_bytes', 0)))} | "
            f"Avg size: {float(rec.get('average_packet_size', 0.0)):.1f} B | "
            f"Avg IAT: {float(rec.get('average_inter_arrival_ms', 0.0)):.1f} ms"
        )
        lines.append(
            f"    Direction      : {rec.get('direction', 'unknown')} (measured traffic) | "
            f"Call initiation: {rec.get('call_initiation_direction', 'unknown')} (unavailable) | "
            f"Protocols: {', '.join(rec.get('transport_protocols', [])) or 'n/a'}"
        )

        report = rec.get("evidence_report")
        if isinstance(report, dict):
            lines.append("    Evidence Report:")
            app_ev = report.get("application_identification", {}).get("evidence", [])
            if app_ev:
                lines.append("      Application indicators:")
                lines.extend(_format_evidence_lines(app_ev))
            proto_ev = report.get("call_detection", {}).get("protocol_evidence", [])
            if proto_ev:
                lines.append("      Protocol indicators:")
                lines.extend(_format_evidence_lines(proto_ev))
            behav_ev = report.get("call_detection", {}).get("behavioural_evidence", [])
            if behav_ev:
                lines.append("      Behavioural indicators (latest per flow):")
                lines.extend(_format_evidence_lines(behav_ev))
            flows = report.get("flow_breakdown", [])
            if flows:
                lines.append("      Media flows:")
                for fl in flows:
                    lines.append(
                        f"        * {fl.get('flow_id')} | {fl.get('total_packets')} pkts | "
                        f"{fl.get('duration_seconds')}s | avg {fl.get('average_packet_size')}B | "
                        f"inferred: {fl.get('inferred_call_type')} ({fl.get('call_status')})"
                    )
            lims = report.get("limitations", [])
            if lims:
                lines.append("      Limitations:")
                for lim in lims:
                    lines.append(f"        - {lim}")
        else:
            evidence_items = rec.get("evidence", [])
            if evidence_items:
                lines.append("    Evidence:")
                lines.extend(_format_evidence_lines(evidence_items[:12], indent="      "))

        lines.append("-" * 78)

    return "\n".join(lines)
