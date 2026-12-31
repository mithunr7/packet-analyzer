"""Minimal Streamlit frontend for the Real-Time Encrypted VoIP Traffic Analyzer."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import streamlit as st

from capture.packet_capture import (
    CapturePermissionError,
    NetworkInterface,
    TSharkError,
    TSharkNotFoundError,
    get_tshark_version,
    list_interfaces,
)

PROJECT_ROOT = Path(__file__).resolve().parent
MAIN_SCRIPT = PROJECT_ROOT / "main.py"
OUTPUT_DIR = PROJECT_ROOT / "output"
DEFAULT_JSON_PATH = OUTPUT_DIR / "detected_calls.json"
DEFAULT_CSV_PATH = OUTPUT_DIR / "detected_calls.csv"

_LIVE_PROGRESS_RE = re.compile(
    r"\[live\]\s+packets=(\d+)\s+active_flows=(\d+)\s+active_sessions=(\d+)\s+completed_sessions=(\d+)"
)


def format_call_status_label(status: str | None) -> str:
    """Return a clear, honest human-readable label for backend call_status values."""
    mapping = {
        "possible_call_quic_unconfirmed": "Potential call — unconfirmed (QUIC)",
        "probable_call": "Probable call (inferred)",
        "not_a_call": "Not a call",
    }
    if not status:
        return "Unavailable"
    return mapping.get(status, status)


def format_app_status_label(status: str | None) -> str:
    """Return a clear label for backend classification_status values."""
    mapping = {
        "confirmed_application_indicator": "Confirmed domain indicator",
        "probable_application": "Probable application",
        "unknown_application": "Unknown application",
    }
    if not status:
        return "Unavailable"
    return mapping.get(status, status)


def format_call_type_label(call_type: str | None, call_type_status: str | None = None) -> str:
    """Format inferred voice/video labels without implying confirmation."""
    if not call_type or call_type == "unknown":
        return "unavailable"
    base = call_type.replace("_", " ")
    if call_type_status == "inferred_from_metadata":
        return f"{base} (inferred)"
    return base


def format_bytes(num_bytes: Any) -> str:
    """Format integer byte count into readable units, or 'unavailable'."""
    if num_bytes is None:
        return "unavailable"
    try:
        value = float(num_bytes)
    except (TypeError, ValueError):
        return "unavailable"
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024.0 or unit == "GB":
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024.0
    return f"{num_bytes} B"


def build_capture_command(
    interface_index: int,
    duration_seconds: int,
    output_json: Path = DEFAULT_JSON_PATH,
    output_csv: Path = DEFAULT_CSV_PATH,
) -> list[str]:
    """Build a safe argument list invoking the existing main.py backend (no shell=True)."""
    return [
        sys.executable,
        str(MAIN_SCRIPT),
        "--live",
        "--interface",
        str(int(interface_index)),
        "--duration",
        str(int(duration_seconds)),
        "--output-json",
        str(output_json),
        "--output-csv",
        str(output_csv),
    ]


def parse_live_progress(text: str) -> dict[str, int] | None:
    """Extract the latest [live] counter line printed by main.py."""
    matches = _LIVE_PROGRESS_RE.findall(text)
    if not matches:
        return None
    packets, active_flows, active_sessions, completed_sessions = matches[-1]
    return {
        "packets": int(packets),
        "active_flows": int(active_flows),
        "active_sessions": int(active_sessions),
        "completed_sessions": int(completed_sessions),
    }


def list_report_files(output_dir: Path = OUTPUT_DIR) -> list[Path]:
    """List available JSON report files in output/, prioritizing detected_calls.json."""
    if not output_dir.is_dir():
        return []
    files = sorted(output_dir.glob("*.json"), key=lambda p: (p.name != "detected_calls.json", p.name))
    return files


def load_report_file(json_path: Path) -> tuple[dict[str, Any] | None, str | None]:
    """Load and validate a backend JSON report file without inventing missing values."""
    if not json_path.is_file():
        return None, f"Report file not found: {json_path}"
    try:
        raw = json_path.read_text(encoding="utf-8")
        data = json.loads(raw)
    except (OSError, json.JSONDecodeError) as exc:
        return None, f"Unable to parse report file '{json_path.name}': {exc}"

    if not isinstance(data, dict):
        return None, f"Invalid report structure in '{json_path.name}': expected a JSON object."
    sessions = data.get("sessions")
    if not isinstance(sessions, list):
        return None, f"Invalid report structure in '{json_path.name}': missing 'sessions' list."
    return data, None


def sessions_to_table_rows(sessions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Convert backend session dictionaries into readable table rows."""
    rows: list[dict[str, Any]] = []
    for idx, rec in enumerate(sessions, start=1):
        if not isinstance(rec, dict):
            continue
        est_dur = rec.get("estimated_call_duration_seconds")
        flow_dur = rec.get("flow_duration_seconds", rec.get("duration_seconds"))
        app_conf = rec.get("app_confidence", rec.get("confidence"))
        call_conf = rec.get("call_confidence")
        rows.append(
            {
                "#": idx,
                "Application": rec.get("application") or "Unknown",
                "Call Type": format_call_type_label(rec.get("call_type"), rec.get("call_type_status")),
                "Est. Duration": f"{float(est_dur):.2f}s" if isinstance(est_dur, (int, float)) else "unavailable",
                "Flow Duration": f"{float(flow_dur):.2f}s" if isinstance(flow_dur, (int, float)) else "unavailable",
                "Start Time": rec.get("estimated_call_start_time") or rec.get("start_time") or "unavailable",
                "End Time": rec.get("estimated_call_end_time") or rec.get("end_time") or "unavailable",
                "App Conf.": f"{float(app_conf):.2f}" if isinstance(app_conf, (int, float)) else "unavailable",
                "Call Conf.": f"{float(call_conf):.2f}" if isinstance(call_conf, (int, float)) else "unavailable",
                "Detection Status": format_call_status_label(rec.get("call_status")),
            }
        )
    return rows


def _init_session_state() -> None:
    defaults: dict[str, Any] = {
        "capture_proc": None,
        "capture_log_path": None,
        "capture_log_handle": None,
        "capture_start_monotonic": None,
        "capture_duration_target": None,
        "capture_interface_label": None,
        "capture_state": "idle",  # idle | running | completed | error
        "capture_message": "",
        "last_capture_elapsed": None,
        "selected_report_path": str(DEFAULT_JSON_PATH),
    }
    for key, value in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = value


def _cleanup_log_handle() -> None:
    handle = st.session_state.get("capture_log_handle")
    if handle is not None:
        try:
            handle.close()
        except OSError:
            pass
        st.session_state["capture_log_handle"] = None


def _read_log_text() -> str:
    log_path = st.session_state.get("capture_log_path")
    if not log_path:
        return ""
    path = Path(log_path)
    if not path.is_file():
        return ""
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _delete_temp_log() -> None:
    log_path = st.session_state.get("capture_log_path")
    if log_path and os.path.exists(log_path):
        try:
            os.unlink(log_path)
        except OSError:
            pass
    st.session_state["capture_log_path"] = None


def _start_capture(iface: NetworkInterface, duration_seconds: int) -> None:
    existing = st.session_state.get("capture_proc")
    if existing is not None and existing.poll() is None:
        st.warning("A capture process is already running.")
        return

    _cleanup_log_handle()
    _delete_temp_log()

    fd, log_path = tempfile.mkstemp(prefix="voip_capture_", suffix=".log")
    log_file = os.fdopen(fd, "w", encoding="utf-8", errors="replace")
    cmd = build_capture_command(
        interface_index=iface.index,
        duration_seconds=duration_seconds,
        output_json=DEFAULT_JSON_PATH,
        output_csv=DEFAULT_CSV_PATH,
    )
    try:
        proc = subprocess.Popen(
            cmd,
            cwd=str(PROJECT_ROOT),
            stdout=log_file,
            stderr=subprocess.STDOUT,
            text=True,
        )
    except OSError as exc:
        log_file.close()
        _delete_temp_log()
        st.session_state["capture_state"] = "error"
        st.session_state["capture_message"] = f"Failed to start capture process: {exc}"
        return

    st.session_state["capture_proc"] = proc
    st.session_state["capture_log_path"] = log_path
    st.session_state["capture_log_handle"] = log_file
    st.session_state["capture_start_monotonic"] = time.monotonic()
    st.session_state["capture_duration_target"] = int(duration_seconds)
    st.session_state["capture_interface_label"] = iface.display_label()
    st.session_state["capture_state"] = "running"
    st.session_state["capture_message"] = f"Capturing on {iface.display_label()} for {duration_seconds}s..."
    st.session_state["last_capture_elapsed"] = None


def _poll_capture_status() -> bool:
    """Check running subprocess status. Returns True if still running."""
    proc = st.session_state.get("capture_proc")
    if proc is None:
        return False

    returncode = proc.poll()
    if returncode is None:
        return True

    _cleanup_log_handle()
    started = st.session_state.get("capture_start_monotonic")
    elapsed = (time.monotonic() - started) if started is not None else None
    st.session_state["last_capture_elapsed"] = round(elapsed, 1) if elapsed is not None else None
    log_text = _read_log_text()
    st.session_state["capture_proc"] = None

    if returncode == 0:
        st.session_state["capture_state"] = "completed"
        st.session_state["capture_message"] = (
            f"Capture completed on {st.session_state.get('capture_interface_label', 'selected interface')} "
            f"({st.session_state['last_capture_elapsed']}s)."
        )
        st.session_state["selected_report_path"] = str(DEFAULT_JSON_PATH)
    else:
        tail = "\n".join(log_text.strip().splitlines()[-8:]) or f"Process exited with code {returncode}."
        st.session_state["capture_state"] = "error"
        st.session_state["capture_message"] = tail
    return False


def _render_live_status_panel() -> None:
    if st.session_state["capture_state"] != "running":
        return

    still_running = _poll_capture_status()
    if not still_running:
        st.rerun(scope="app")
        return

    target = max(1, int(st.session_state.get("capture_duration_target") or 1))
    started = st.session_state.get("capture_start_monotonic") or time.monotonic()
    elapsed = max(0.0, time.monotonic() - started)
    progress = min(1.0, elapsed / target)

    st.info(
        f"Capture running on **{st.session_state.get('capture_interface_label', '')}** "
        f"— elapsed **{elapsed:.0f}s / {target}s**. Final JSON/CSV reports will be written when capture completes."
    )
    st.progress(progress)

    log_text = _read_log_text()
    live_counts = parse_live_progress(log_text)
    if live_counts:
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Live Packets", f"{live_counts['packets']:,}")
        c2.metric("Active Flows", f"{live_counts['active_flows']:,}")
        c3.metric("Active Sessions", f"{live_counts['active_sessions']:,}")
        c4.metric("Completed Sessions", f"{live_counts['completed_sessions']:,}")


def _render_evidence_items(title: str, items: list[Any]) -> None:
    st.markdown(f"**{title}**")
    if not items:
        st.caption("None recorded.")
        return
    for item in items:
        if isinstance(item, dict):
            src = item.get("source", "measured")
            desc = item.get("description", "")
            weight = item.get("weight", 0.0)
            weight_str = f" ({weight:+.2f})" if isinstance(weight, (int, float)) and weight else ""
            st.markdown(f"- `[{src}]`{weight_str} {desc}")
        else:
            st.markdown(f"- {item}")


def _render_session_details(rec: dict[str, Any]) -> None:
    call_status = rec.get("call_status")
    status_label = format_call_status_label(call_status)
    app_name = rec.get("application") or "Unknown"

    if call_status == "possible_call_quic_unconfirmed":
        st.warning(
            f"**{status_label}** — Traffic to `{app_name}` used encrypted QUIC/UDP without visible "
            "RTP/RTCP/DTLS/STUN/TURN headers. Call presence and type are inferred from metadata and are **not confirmed**."
        )
    elif call_status == "probable_call":
        st.warning(
            f"**{status_label}** — Call detection is inferred from protocol and flow-behaviour evidence."
        )
    else:
        st.info(f"**{status_label}**")

    measured_col, inferred_col = st.columns(2)
    est_dur = rec.get("estimated_call_duration_seconds")
    flow_dur = rec.get("flow_duration_seconds", rec.get("duration_seconds"))
    provenance = rec.get("field_provenance") if isinstance(rec.get("field_provenance"), dict) else {}

    with measured_col:
        st.markdown("#### Measured Fields")
        st.markdown(f"- **Flow Start:** `{rec.get('start_time') or 'unavailable'}`")
        st.markdown(f"- **Flow End:** `{rec.get('end_time') or 'unavailable'}`")
        st.markdown(
            f"- **Flow Duration:** `{f'{float(flow_dur):.3f}s' if isinstance(flow_dur, (int, float)) else 'unavailable'}`"
        )
        st.markdown(
            f"- **Packet Count:** `{rec.get('total_packets', 'unavailable')}` "
            f"(fwd `{rec.get('forward_packets', 'unavailable')}` / rev `{rec.get('reverse_packets', 'unavailable')}`)"
        )
        st.markdown(f"- **Traffic Volume:** `{format_bytes(rec.get('total_bytes'))}`")
        avg_size = rec.get("average_packet_size")
        st.markdown(
            f"- **Average Packet Size:** `{f'{float(avg_size):.2f} B' if isinstance(avg_size, (int, float)) else 'unavailable'}`"
        )
        avg_iat = rec.get("average_inter_arrival_ms")
        st.markdown(
            f"- **Average Inter-Arrival Time:** `{f'{float(avg_iat):.2f} ms' if isinstance(avg_iat, (int, float)) else 'unavailable'}`"
        )
        protocols = rec.get("transport_protocols") or []
        st.markdown(f"- **Transport Protocols:** `{', '.join(str(p) for p in protocols) or 'unavailable'}`")
        st.markdown(
            f"- **Traffic Direction ({provenance.get('direction', 'measured')}):** `{rec.get('direction', 'unavailable')}`"
        )

    with inferred_col:
        st.markdown("#### Inferred / Unavailable Fields")
        st.markdown(f"- **Application:** `{app_name}` ({format_app_status_label(rec.get('classification_status'))})")
        app_conf = rec.get("app_confidence", rec.get("confidence"))
        st.markdown(
            f"- **Application Confidence:** `{f'{float(app_conf):.2f}' if isinstance(app_conf, (int, float)) else 'unavailable'}`"
        )
        st.markdown(f"- **Call Detection Status:** `{call_status or 'unavailable'}` → {status_label}")
        call_conf = rec.get("call_confidence")
        st.markdown(
            f"- **Call Confidence:** `{f'{float(call_conf):.2f}' if isinstance(call_conf, (int, float)) else 'unavailable'}`"
        )
        st.markdown(
            f"- **Call Type:** `{format_call_type_label(rec.get('call_type'), rec.get('call_type_status'))}` "
            f"(`{rec.get('call_type_status', 'unavailable')}`)"
        )
        st.markdown(
            f"- **Estimated Media Duration:** "
            f"`{f'{float(est_dur):.3f}s' if isinstance(est_dur, (int, float)) else 'unavailable'}` "
            f"(`{provenance.get('estimated_call_duration_seconds', 'unavailable')}`)"
        )
        st.markdown(f"- **Estimated Call Start:** `{rec.get('estimated_call_start_time') or 'unavailable'}`")
        st.markdown(f"- **Estimated Call End:** `{rec.get('estimated_call_end_time') or 'unavailable'}`")
        st.markdown(f"- **Estimation Method:** `{rec.get('duration_estimation_method') or 'unavailable'}`")
        st.markdown(
            f"- **Call Initiation Direction:** `{rec.get('call_initiation_direction', 'unknown')}` (`unavailable`)"
        )

    periods = rec.get("media_activity_periods") or []
    if periods:
        st.markdown("#### Detected Media-Activity Periods (inferred)")
        st.dataframe(periods, width="stretch", hide_index=True)

    st.markdown("#### Evidence Report")
    report = rec.get("evidence_report")
    if isinstance(report, dict):
        app_ev = report.get("application_identification", {}).get("evidence", [])
        proto_ev = report.get("call_detection", {}).get("protocol_evidence", [])
        behav_ev = report.get("call_detection", {}).get("behavioural_evidence", [])
        _render_evidence_items("Application Indicators", app_ev)
        _render_evidence_items("Protocol Indicators", proto_ev)
        _render_evidence_items("Behavioural Indicators (latest per flow)", behav_ev)

        limitations = report.get("limitations") or []
        if limitations:
            st.markdown("**Limitations**")
            for lim in limitations:
                st.markdown(f"- {lim}")
    else:
        _render_evidence_items("Evidence", rec.get("evidence") or [])


def main() -> None:
    st.set_page_config(page_title="VoIP Traffic Analyzer", layout="wide")
    _init_session_state()

    st.title("VoIP Traffic Analyzer")
    st.caption("Real-Time Encrypted Communication Traffic Detection and Metadata Analysis")

    # Poll running capture once on full page load as well.
    is_running = _poll_capture_status()

    # --- Sidebar: A. Capture Controls & Report Source ---
    with st.sidebar:
        st.header("Capture Controls")

        tshark_ok = False
        try:
            tshark_ver = get_tshark_version()
            st.success(f"TShark ready\n\n{tshark_ver}")
            tshark_ok = True
        except (TSharkNotFoundError, TSharkError) as exc:
            st.error(f"TShark unavailable: {exc}")

        interfaces: list[NetworkInterface] = []
        if tshark_ok:
            try:
                interfaces = list_interfaces()
            except (CapturePermissionError, TSharkError) as exc:
                st.error(f"Interface discovery error: {exc}")

        selected_iface: NetworkInterface | None = None
        if interfaces:
            iface_labels = [iface.display_label() for iface in interfaces]
            choice_idx = st.selectbox(
                "Network interface",
                options=list(range(len(interfaces))),
                format_func=lambda i: iface_labels[i],
                disabled=is_running,
            )
            selected_iface = interfaces[choice_idx]
        else:
            st.warning("No capture interfaces found.")

        duration = st.number_input(
            "Capture duration (seconds)",
            min_value=10,
            max_value=600,
            value=60,
            step=10,
            disabled=is_running,
        )

        start_clicked = st.button(
            "Start Capture",
            type="primary",
            width="stretch",
            disabled=(is_running or not tshark_ok or selected_iface is None),
        )
        if start_clicked and selected_iface is not None:
            _start_capture(selected_iface, int(duration))
            st.rerun()

        st.caption(
            "Captures run for the selected fixed duration so the backend cleanly "
            "flushes `output/detected_calls.json` and `output/detected_calls.csv` on completion."
        )

        st.divider()
        st.header("Result File")
        report_files = list_report_files(OUTPUT_DIR)
        if report_files:
            report_strs = [str(p) for p in report_files]
            default_idx = (
                report_strs.index(st.session_state["selected_report_path"])
                if st.session_state["selected_report_path"] in report_strs
                else 0
            )
            chosen_report = st.selectbox(
                "View JSON report",
                options=report_strs,
                index=default_idx,
                format_func=lambda p: Path(p).name,
                disabled=is_running,
            )
            st.session_state["selected_report_path"] = chosen_report
        else:
            st.info("No JSON reports found in `output/`.")

        if st.button("Refresh", width="stretch", disabled=is_running):
            st.rerun()

    # --- Capture Status Banner ---
    if is_running:
        if hasattr(st, "fragment"):
            @st.fragment(run_every=1.5)
            def _live_fragment() -> None:
                _render_live_status_panel()

            _live_fragment()
        else:
            _render_live_status_panel()
    elif st.session_state["capture_state"] == "completed":
        st.success(st.session_state["capture_message"])
    elif st.session_state["capture_state"] == "error":
        st.error(f"Capture failed:\n\n{st.session_state['capture_message']}")

    # --- Load Selected JSON Report ---
    report_path = Path(st.session_state["selected_report_path"])
    report_data, load_error = load_report_file(report_path)

    if load_error is not None:
        st.warning(load_error)
        return

    assert report_data is not None
    sessions: list[dict[str, Any]] = report_data.get("sessions", [])
    capture_info = report_data.get("capture_info") if isinstance(report_data.get("capture_info"), dict) else {}
    stats = capture_info.get("stats") if isinstance(capture_info.get("stats"), dict) else {}

    # --- B. Capture Statistics ---
    st.subheader("Capture Statistics")
    st.caption(
        f"Report: `{report_path.name}` | Source mode: `{report_data.get('source_mode', 'unavailable')}` | "
        f"Generated: `{report_data.get('generated_at', 'unavailable')}`"
    )

    m1, m2, m3, m4 = st.columns(4)
    total_packets = stats.get("parsed_packets")
    total_flows = stats.get("total_flows")
    detected_sessions = report_data.get("session_count", len(sessions))

    m1.metric("Total Packets Captured", f"{int(total_packets):,}" if isinstance(total_packets, (int, float)) else "—")
    m2.metric("Total Flows Analyzed", f"{int(total_flows):,}" if isinstance(total_flows, (int, float)) else "—")
    m3.metric("Detected Sessions", f"{int(detected_sessions)}")

    elapsed_val = st.session_state.get("last_capture_elapsed")
    if elapsed_val is not None and report_path == DEFAULT_JSON_PATH:
        m4.metric("Capture Duration", f"{elapsed_val:.1f}s")
    else:
        m4.metric("Capture Duration", "—", help="Not recorded in historical JSON report metadata.")

    # --- C. Detected Communication Sessions ---
    st.subheader("Detected Communication Sessions")
    if not sessions:
        st.info("No probable voice or video call sessions detected in this capture.")
    else:
        table_rows = sessions_to_table_rows(sessions)
        st.dataframe(table_rows, width="stretch", hide_index=True)

        # --- D. Session Details ---
        st.subheader("Session Details")
        options = list(range(len(sessions)))
        selected_idx = st.selectbox(
            "Select session to inspect",
            options=options,
            format_func=lambda i: (
                f"[{i + 1}] {sessions[i].get('application', 'Unknown')} — "
                f"{format_call_type_label(sessions[i].get('call_type'), sessions[i].get('call_type_status'))} — "
                f"{sessions[i].get('session_id', 'n/a')}"
            ),
        )
        _render_session_details(sessions[selected_idx])

    # --- E. Export Results ---
    st.divider()
    st.subheader("Export Results")
    dl1, dl2 = st.columns(2)
    with dl1:
        try:
            json_bytes = report_path.read_bytes()
            st.download_button(
                label=f"Download {report_path.name}",
                data=json_bytes,
                file_name=report_path.name,
                mime="application/json",
                width="stretch",
            )
        except OSError as exc:
            st.error(f"Could not read JSON file: {exc}")

    csv_path = report_path.with_suffix(".csv")
    with dl2:
        if csv_path.is_file():
            try:
                csv_bytes = csv_path.read_bytes()
                st.download_button(
                    label=f"Download {csv_path.name}",
                    data=csv_bytes,
                    file_name=csv_path.name,
                    mime="text/csv",
                    width="stretch",
                )
            except OSError as exc:
                st.error(f"Could not read CSV file: {exc}")
        else:
            st.button(
                f"{csv_path.name} unavailable",
                disabled=True,
                width="stretch",
            )


if __name__ == "__main__":
    main()
