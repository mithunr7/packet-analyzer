"""CLI entry point for the Real-Time Encrypted VoIP Traffic Detection and Metadata Analyzer."""

from __future__ import annotations

import argparse
import signal
import sys
import threading
import time
from pathlib import Path
from typing import Any

from capture.packet_capture import (
    CapturePermissionError,
    InterfaceNotFoundError,
    PacketCaptureEngine,
    TSharkError,
    TSharkNotFoundError,
    get_tshark_version,
    list_interfaces,
    resolve_interface,
)
from detection.app_classifier import DEFAULT_SIGNATURES_PATH, ApplicationClassifier
from detection.call_detector import CallDetector
from metadata.extractor import extract_all_metadata
from metadata.storage import (
    DEFAULT_CSV_PATH,
    DEFAULT_JSON_PATH,
    format_terminal_report,
    load_json,
    save_csv,
    save_json,
    save_results,
)
from processing.flow_tracker import FlowTracker
from processing.packet_parser import PacketParser, detect_local_ips
from sessions.session_manager import SessionManager


def analyze_packet_stream(
    raw_rows: Any,
    *,
    local_ips: set[str],
    signatures_path: Path,
    flow_timeout: float,
    session_timeout: float,
    min_packets: int,
    min_duration: float,
    data_source: str,
    live_progress: bool = False,
    media_inactivity_gap: float = 3.0,
    media_min_pps: float = 5.0,
    media_min_segment_duration: float = 2.0,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Run parsing, flow extraction, classification, call detection, and session correlation."""
    parser = PacketParser()
    flow_tracker = FlowTracker(inactivity_timeout=flow_timeout, local_ips=local_ips)
    classifier = ApplicationClassifier(signatures_path=signatures_path)
    detector = CallDetector(min_packets=min_packets, min_duration_seconds=min_duration)
    session_manager = SessionManager(
        classifier=classifier,
        call_detector=detector,
        inactivity_timeout=session_timeout,
        local_ips=local_ips,
        media_min_active_pps=media_min_pps,
        media_inactivity_gap=media_inactivity_gap,
        media_min_segment_duration=media_min_segment_duration,
    )

    parsed_count = 0
    skipped_count = 0
    last_status_time = time.monotonic()

    for row in raw_rows:
        packet = parser.parse_tshark_fields(row)
        if packet is None:
            skipped_count += 1
            continue
        parsed_count += 1

        flow, expired_flows = flow_tracker.process_packet(packet)
        if expired_flows:
            for exp_flow in expired_flows:
                session_manager.process_flow(exp_flow)
            session_manager.expire_sessions(packet.timestamp)

        # Evaluate active call-like flows periodically so live sessions appear promptly.
        if live_progress and (flow.total_packets == min_packets or flow.total_packets % 100 == 0):
            session_manager.process_flow(flow)
            session_manager.expire_sessions(packet.timestamp)

        if live_progress:
            now = time.monotonic()
            if now - last_status_time >= 2.0:
                last_status_time = now
                print(
                    f"[live] packets={parsed_count} active_flows={len(flow_tracker.active_flows)} "
                    f"active_sessions={len(session_manager.active_sessions)} "
                    f"completed_sessions={len(session_manager.completed_sessions)}",
                    flush=True,
                )

    remaining_flows = flow_tracker.flush_all()
    if remaining_flows:
        session_manager.process_flows(remaining_flows)
    sessions = session_manager.finalize_all()

    records = extract_all_metadata(sessions, data_source=data_source)
    stats = {
        "parsed_packets": parsed_count,
        "skipped_rows": skipped_count,
        "total_flows": flow_tracker.expired_flow_count,
        "detected_sessions": len(records),
    }
    return records, stats


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Real-Time Encrypted VoIP Traffic Detection and Metadata Analyzer (TShark/Npcap)"
    )

    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check-tshark", action="store_true", help="Verify TShark installation and version.")
    mode.add_argument("--list-interfaces", action="store_true", help="List available network interfaces.")
    mode.add_argument("--live", action="store_true", help="Start real-time packet capture on a Windows interface.")
    mode.add_argument("--pcap", type=str, help="Analyze an offline PCAP/PCAPNG file.")
    mode.add_argument(
        "--export",
        action="store_true",
        help="Export metadata from an existing JSON report to JSON/CSV paths.",
    )

    parser.add_argument("-i", "--interface", type=str, help="Interface index, device ID, or description substring.")
    parser.add_argument("--duration", type=int, default=None, help="Live capture duration in seconds.")
    parser.add_argument("--packet-count", type=int, default=None, help="Maximum packets to capture in live mode.")
    parser.add_argument("--filter", type=str, default="ip or ip6", help="BPF capture filter (default: 'ip or ip6').")
    parser.add_argument("--display-filter", type=str, default="ip or ipv6", help="TShark display filter for PCAP mode.")
    parser.add_argument(
        "--local-ip",
        action="append",
        default=[],
        help="Explicit local IP address(es) for traffic direction classification (repeatable).",
    )
    parser.add_argument("--tshark-path", type=str, default=None, help="Explicit path to tshark.exe.")
    parser.add_argument(
        "--signatures",
        type=str,
        default=str(DEFAULT_SIGNATURES_PATH),
        help="Path to signatures.json.",
    )
    parser.add_argument("--flow-timeout", type=float, default=60.0, help="Flow inactivity timeout in seconds.")
    parser.add_argument("--session-timeout", type=float, default=30.0, help="Call session inactivity timeout in seconds.")
    parser.add_argument("--min-packets", type=int, default=25, help="Minimum packets for a probable call flow.")
    parser.add_argument("--min-duration", type=float, default=5.0, help="Minimum seconds for a probable call flow.")
    parser.add_argument(
        "--media-inactivity-gap",
        type=float,
        default=3.0,
        help="Maximum pause (seconds) bridged within one media-activity period (default: 3.0).",
    )
    parser.add_argument(
        "--media-min-pps",
        type=float,
        default=5.0,
        help="Minimum packets/second in a 1s bin to count as active media (default: 5.0).",
    )
    parser.add_argument(
        "--media-min-segment-duration",
        type=float,
        default=2.0,
        help="Minimum seconds for a qualifying media-activity segment (default: 2.0).",
    )
    parser.add_argument("--input-json", type=str, default=str(DEFAULT_JSON_PATH), help="Source JSON for --export.")
    parser.add_argument("--output-json", type=str, default=str(DEFAULT_JSON_PATH), help="Output JSON report path.")
    parser.add_argument("--output-csv", type=str, default=str(DEFAULT_CSV_PATH), help="Output CSV report path.")
    return parser


def _prompt_for_interface(interfaces: list[Any]) -> str:
    print("Available network interfaces:")
    for iface in interfaces:
        print(f"  {iface.display_label()}")
    return input("Select interface index or name: ").strip()


def _install_stop_handler(stop_event: threading.Event) -> None:
    def _handler(_signum: int, _frame: Any) -> None:
        if not stop_event.is_set():
            print("\nStopping capture gracefully...", flush=True)
            stop_event.set()

    signal.signal(signal.SIGINT, _handler)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handler)


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        if args.check_tshark:
            version = get_tshark_version(args.tshark_path)
            print(f"TShark found: {version}")
            return 0

        if args.list_interfaces:
            interfaces = list_interfaces(args.tshark_path)
            if not interfaces:
                print("No capture interfaces found.")
                return 1
            print("Available capture interfaces:")
            for iface in interfaces:
                print(f"  {iface.display_label()}")
            return 0

        if args.export:
            records, meta = load_json(args.input_json)
            source_mode = str(meta.get("source_mode", "exported"))
            capture_info = dict(meta.get("capture_info", {}))
            json_path = save_json(records, args.output_json, source_mode=source_mode, capture_info=capture_info)
            csv_path = save_csv(records, args.output_csv)
            print(format_terminal_report(records, source_label=f"exported from {args.input_json}"))
            print(f"\nExported JSON: {json_path}")
            print(f"Exported CSV : {csv_path}")
            return 0

        local_ips = set(args.local_ip) if args.local_ip else detect_local_ips()
        engine = PacketCaptureEngine(tshark_path=args.tshark_path)
        signatures_path = Path(args.signatures)

        if args.pcap:
            pcap_path = Path(args.pcap)
            print(f"Analyzing offline PCAP: {pcap_path}")
            raw_rows = engine.read_pcap(pcap_path, display_filter=args.display_filter)
            records, stats = analyze_packet_stream(
                raw_rows,
                local_ips=local_ips,
                signatures_path=signatures_path,
                flow_timeout=args.flow_timeout,
                session_timeout=args.session_timeout,
                min_packets=args.min_packets,
                min_duration=args.min_duration,
                data_source="offline_pcap",
                live_progress=False,
                media_inactivity_gap=args.media_inactivity_gap,
                media_min_pps=args.media_min_pps,
                media_min_segment_duration=args.media_min_segment_duration,
            )
            capture_info = {"pcap_file": str(pcap_path), "stats": stats}
            json_path, csv_path = save_results(
                records,
                json_path=args.output_json,
                csv_path=args.output_csv,
                source_mode="offline_pcap",
                capture_info=capture_info,
            )
            print(format_terminal_report(records, source_label=f"offline PCAP: {pcap_path.name}"))
            print(
                f"\nSummary: parsed {stats['parsed_packets']} packets across {stats['total_flows']} flows "
                f"-> {stats['detected_sessions']} probable call session(s)."
            )
            print(f"Saved JSON: {json_path}")
            print(f"Saved CSV : {csv_path}")
            return 0

        if args.live:
            interfaces = list_interfaces(args.tshark_path)
            selection = args.interface if args.interface is not None else _prompt_for_interface(interfaces)
            iface = resolve_interface(selection, interfaces)

            stop_event = threading.Event()
            _install_stop_handler(stop_event)

            print(f"Starting live capture on {iface.display_label()}")
            print(f"Filter: '{args.filter}' | Press Ctrl+C to stop gracefully.")
            raw_rows = engine.capture_live(
                interface=iface,
                duration_seconds=args.duration,
                packet_count=args.packet_count,
                bpf_filter=args.filter,
                stop_event=stop_event,
            )
            records, stats = analyze_packet_stream(
                raw_rows,
                local_ips=local_ips,
                signatures_path=signatures_path,
                flow_timeout=args.flow_timeout,
                session_timeout=args.session_timeout,
                min_packets=args.min_packets,
                min_duration=args.min_duration,
                data_source="live_capture",
                live_progress=True,
                media_inactivity_gap=args.media_inactivity_gap,
                media_min_pps=args.media_min_pps,
                media_min_segment_duration=args.media_min_segment_duration,
            )
            capture_info = {"interface": iface.display_label(), "bpf_filter": args.filter, "stats": stats}
            json_path, csv_path = save_results(
                records,
                json_path=args.output_json,
                csv_path=args.output_csv,
                source_mode="live_capture",
                capture_info=capture_info,
            )
            print()
            print(format_terminal_report(records, source_label=f"live capture: {iface.description or iface.device}"))
            print(
                f"\nSummary: parsed {stats['parsed_packets']} packets across {stats['total_flows']} flows "
                f"-> {stats['detected_sessions']} probable call session(s)."
            )
            print(f"Saved JSON: {json_path}")
            print(f"Saved CSV : {csv_path}")
            return 0

    except (
        TSharkNotFoundError,
        InterfaceNotFoundError,
        CapturePermissionError,
        TSharkError,
        FileNotFoundError,
        ValueError,
    ) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nInterrupted by user.", file=sys.stderr)
        return 130

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
