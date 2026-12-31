"""TShark/Npcap packet capture engine for live interfaces and offline PCAP files."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

TSHARK_FIELDS: tuple[str, ...] = (
    "frame.time_epoch",
    "frame.len",
    "frame.protocols",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
    "dns.flags.response",
    "dns.qry.name",
    "dns.a",
    "dns.aaaa",
    "dns.cname",
    "tls.handshake.extensions_server_name",
    "stun.type",
    "dtls.record.content_type",
    "rtp.p_type",
)

WINDOWS_TSHARK_CANDIDATES: tuple[str, ...] = (
    r"C:\Program Files\Wireshark\tshark.exe",
    r"C:\Program Files (x86)\Wireshark\tshark.exe",
)

_INTERFACE_LINE_RE = re.compile(r"^\s*(\d+)\.\s+(\S+)(?:\s+\((.*)\))?\s*$")

_PERMISSION_ERROR_HINTS = (
    "permission denied",
    "you do not have permission",
    "you don't have permission",
    "failed to open adapter",
    "access is denied",
    "npcap",
    "run as administrator",
)


class TSharkError(RuntimeError):
    """Base error for TShark capture failures."""


class TSharkNotFoundError(TSharkError):
    """Raised when the TShark executable cannot be located."""


class InterfaceNotFoundError(TSharkError):
    """Raised when a requested capture interface does not exist."""


class CapturePermissionError(TSharkError):
    """Raised when packet capture fails due to missing permissions or Npcap issues."""


@dataclass(frozen=True)
class NetworkInterface:
    """Metadata for a capture interface reported by TShark."""

    index: int
    device: str
    description: str = ""

    def display_label(self) -> str:
        if self.description:
            return f"{self.index}. {self.description} [{self.device}]"
        return f"{self.index}. {self.device}"


def find_tshark(explicit_path: str | None = None) -> str:
    """Locate the TShark executable on PATH or standard Windows install directories."""
    if explicit_path:
        candidate = Path(explicit_path)
        if candidate.is_file():
            return str(candidate)
        raise TSharkNotFoundError(f"Specified TShark path not found: {explicit_path}")

    on_path = shutil.which("tshark")
    if on_path:
        return on_path

    if os.name == "nt":
        for path_str in WINDOWS_TSHARK_CANDIDATES:
            if Path(path_str).is_file():
                return path_str

    raise TSharkNotFoundError(
        "TShark executable not found. Install Wireshark (with Npcap on Windows) "
        "or pass --tshark-path explicitly."
    )


def get_tshark_version(tshark_path: str | None = None) -> str:
    """Return the first version line reported by TShark."""
    binary = find_tshark(tshark_path)
    result = subprocess.run(
        [binary, "--version"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
        check=False,
    )
    if result.returncode != 0:
        raise TSharkError(f"Failed to query TShark version: {result.stderr.strip()}")
    for line in result.stdout.splitlines():
        if line.strip():
            return line.strip()
    return "TShark (version unknown)"


def parse_interface_list(output: str) -> list[NetworkInterface]:
    """Parse `tshark -D` stdout into structured NetworkInterface records."""
    interfaces: list[NetworkInterface] = []
    for raw_line in output.splitlines():
        match = _INTERFACE_LINE_RE.match(raw_line)
        if not match:
            continue
        index = int(match.group(1))
        device = match.group(2).strip()
        description = (match.group(3) or "").strip()
        interfaces.append(NetworkInterface(index=index, device=device, description=description))
    return interfaces


def list_interfaces(tshark_path: str | None = None) -> list[NetworkInterface]:
    """List network interfaces visible to TShark/Npcap."""
    binary = find_tshark(tshark_path)
    result = subprocess.run(
        [binary, "-D"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
        check=False,
    )
    interfaces = parse_interface_list(result.stdout)
    if result.returncode != 0 and not interfaces:
        stderr = result.stderr.strip()
        if _is_permission_error(stderr):
            raise CapturePermissionError(
                f"Unable to list interfaces due to permission or Npcap error: {stderr}"
            )
        raise TSharkError(f"Failed to list interfaces with TShark: {stderr}")
    return interfaces


def resolve_interface(
    selection: str | int,
    interfaces: list[NetworkInterface],
) -> NetworkInterface:
    """Resolve an interface by 1-based index, device ID, or description substring."""
    if not interfaces:
        raise InterfaceNotFoundError(
            "No capture interfaces available. Verify Npcap is installed and "
            "run PowerShell as Administrator if required."
        )

    sel_str = str(selection).strip()
    if sel_str.isdigit():
        idx = int(sel_str)
        for iface in interfaces:
            if iface.index == idx:
                return iface
        raise InterfaceNotFoundError(f"Interface index {idx} not found.")

    sel_lower = sel_str.lower()
    for iface in interfaces:
        if iface.device.lower() == sel_lower:
            return iface

    for iface in interfaces:
        if sel_lower in iface.description.lower() or sel_lower in iface.device.lower():
            return iface

    raise InterfaceNotFoundError(f"No capture interface matches '{selection}'.")


def _build_field_args() -> list[str]:
    args: list[str] = [
        "-T",
        "fields",
        "-E",
        "header=n",
        "-E",
        "separator=\t",
        "-E",
        "occurrence=a",
        "-E",
        "aggregator=,",
    ]
    for field in TSHARK_FIELDS:
        args.extend(["-e", field])
    return args


def _is_permission_error(stderr_text: str) -> bool:
    lower = stderr_text.lower()
    return any(hint in lower for hint in _PERMISSION_ERROR_HINTS)


def _filter_benign_stderr_lines(stderr_lines: list[str]) -> str:
    """Keep actionable stderr messages while ignoring Wireshark profile warnings."""
    meaningful: list[str] = []
    for line in stderr_lines:
        stripped = line.strip()
        if not stripped:
            continue
        low = stripped.lower()
        if "appdata\\roaming\\wireshark" in low:
            continue
        if low.startswith("capturing on ") or low.endswith("packets captured"):
            continue
        meaningful.append(stripped)
    return "\n".join(meaningful)


class PacketCaptureEngine:
    """Streams metadata-only fields from TShark for live capture or offline PCAP analysis."""

    def __init__(self, tshark_path: str | None = None) -> None:
        self.tshark_path = find_tshark(tshark_path)

    def build_live_command(
        self,
        interface: str | NetworkInterface,
        duration_seconds: int | None = None,
        packet_count: int | None = None,
        bpf_filter: str = "ip or ip6",
    ) -> list[str]:
        """Build the TShark command line for real-time metadata capture."""
        device = interface.device if isinstance(interface, NetworkInterface) else interface
        cmd = [self.tshark_path, "-i", device, "-n", "-l"]
        if bpf_filter:
            cmd.extend(["-f", bpf_filter])
        if duration_seconds is not None and duration_seconds > 0:
            cmd.extend(["-a", f"duration:{int(duration_seconds)}"])
        if packet_count is not None and packet_count > 0:
            cmd.extend(["-c", str(int(packet_count))])
        cmd.extend(_build_field_args())
        return cmd

    def build_pcap_command(
        self,
        pcap_path: str | Path,
        display_filter: str = "ip or ipv6",
    ) -> list[str]:
        """Build the TShark command line for offline PCAP/PCAPNG analysis."""
        path = Path(pcap_path)
        if not path.is_file():
            raise FileNotFoundError(f"PCAP file not found: {path}")
        cmd = [self.tshark_path, "-r", str(path), "-n"]
        if display_filter:
            cmd.extend(["-Y", display_filter])
        cmd.extend(_build_field_args())
        return cmd

    def capture_live(
        self,
        interface: str | NetworkInterface,
        duration_seconds: int | None = None,
        packet_count: int | None = None,
        bpf_filter: str = "ip or ip6",
        stop_event: threading.Event | None = None,
    ) -> Iterator[list[str]]:
        """Yield tab-split metadata field lists from a live interface capture."""
        cmd = self.build_live_command(
            interface=interface,
            duration_seconds=duration_seconds,
            packet_count=packet_count,
            bpf_filter=bpf_filter,
        )
        yield from self._stream_tshark(cmd, stop_event=stop_event, is_live=True)

    def read_pcap(
        self,
        pcap_path: str | Path,
        display_filter: str = "ip or ipv6",
        stop_event: threading.Event | None = None,
    ) -> Iterator[list[str]]:
        """Yield tab-split metadata field lists from an offline PCAP/PCAPNG file."""
        cmd = self.build_pcap_command(pcap_path=pcap_path, display_filter=display_filter)
        yield from self._stream_tshark(cmd, stop_event=stop_event, is_live=False)

    def _stream_tshark(
        self,
        cmd: list[str],
        stop_event: threading.Event | None,
        is_live: bool,
    ) -> Iterator[list[str]]:
        stderr_lines: list[str] = []
        stderr_lock = threading.Lock()
        yielded_any = False
        user_stopped = False

        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
            )
        except OSError as exc:
            raise TSharkError(f"Failed to start TShark process: {exc}") from exc

        def _drain_stderr() -> None:
            assert proc.stderr is not None
            for line in proc.stderr:
                with stderr_lock:
                    if len(stderr_lines) < 200:
                        stderr_lines.append(line)

        stderr_thread = threading.Thread(target=_drain_stderr, daemon=True)
        stderr_thread.start()

        try:
            assert proc.stdout is not None
            for line in proc.stdout:
                if stop_event is not None and stop_event.is_set():
                    user_stopped = True
                    break
                stripped = line.rstrip("\r\n")
                if not stripped:
                    continue
                yielded_any = True
                yield stripped.split("\t")
        except KeyboardInterrupt:
            user_stopped = True
        finally:
            self._terminate_process(proc)
            stderr_thread.join(timeout=2.0)

        returncode = proc.returncode
        with stderr_lock:
            actionable_stderr = _filter_benign_stderr_lines(stderr_lines)

        if user_stopped:
            return

        if returncode not in (0, None):
            # When live capture ends gracefully via stop/terminate, Windows may return 1 or 15.
            if is_live and yielded_any and returncode in (1, 15, -15, -9, 3221225786):
                return
            if _is_permission_error(actionable_stderr):
                raise CapturePermissionError(
                    "Packet capture failed due to permissions or Npcap access. "
                    "Ensure Npcap is installed and try running PowerShell as Administrator.\n"
                    f"Details: {actionable_stderr}"
                )
            raise TSharkError(
                f"TShark exited with code {returncode}.\n"
                f"Details: {actionable_stderr or 'No additional error output.'}"
            )

    @staticmethod
    def _terminate_process(proc: subprocess.Popen[str]) -> None:
        if proc.poll() is not None:
            return
        try:
            proc.terminate()
            proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2.0)
        except OSError:
            pass
