# Real-Time Encrypted VoIP Traffic Detection and Metadata Analyzer

A lightweight, metadata-only Python network packet analyzer for **Windows 10/11** built on **TShark/Npcap** and **Streamlit**. It ingests live network traffic in real time without decrypting payloads, aggregates packets into bidirectional flows, separates application identification from call detection, infers probable voice/video call activity, estimates active media duration, and exports structured JSON/CSV reports.

---

## Project Overview

Modern voice and video calling applications (such as WhatsApp, Signal, Discord, Instagram, Telegram, and Google Meet) encrypt both signaling and media traffic using TLS, DTLS/SRTP, or QUIC. Traditional deep packet inspection (DPI) cannot read encrypted payloads without TLS interception.

This project demonstrates how **non-intrusive packet metadata and flow-level traffic behaviour** can be used to detect probable encrypted VoIP sessions, distinguish application indicators from call behaviour, infer voice-like versus video-like traffic patterns, and estimate active media duration — while explicitly communicating uncertainty and provenance.

---

## Problem Statement

Encrypted calling traffic blends with ordinary web browsing, HTTP/3/QUIC video streaming, and background application synchronization. A practical host-based analyzer needs to:

1. Observe encrypted traffic without decrypting payloads or storing full packet contents.
2. Avoid falsely labeling browsing, DNS queries, asset downloads, or streaming QUIC traffic as calls.
3. Separate *which application* a domain indicator belongs to from *whether a flow behaves like a call*.
4. Distinguish full network flow lifetime (which includes setup and lingering packets) from active media duration.
5. Clearly separate **measured** network facts from **inferred** or **unavailable** assessments.

---

## Project Objectives

- Capture IPv4 and IPv6 packet metadata from a Windows network interface (plus offline PCAP/PCAPNG replay).
- Group opposite-direction packets into canonical bidirectional flows with compact statistical summaries.
- Perform explainable, rule-based application classification using verified domain signatures without hardcoding static IP ranges.
- Detect probable real-time call sessions while suppressing ordinary web, DNS, and streaming QUIC false positives.
- Infer active media-activity duration separately from measured flow duration using an adaptive packet-rate threshold.
- Export structured JSON and CSV reports with explicit `measured` / `inferred` / `unavailable` provenance.
- Provide a clean Streamlit dashboard for live demonstrations and inspection of generated reports.

---

## Key Features

- **Metadata-only live capture & offline PCAP analysis** via TShark subprocess integration (no payload storage, no decryption).
- **Canonical bidirectional flow tracking** with Welford running mean/standard deviation for packet size and inter-arrival time (IAT), size histogram buckets, and compact 1-second timestamp activity bins.
- **Separated application identification & call detection**, each with its own status and confidence score.
- **Shared-infrastructure awareness** (`fbcdn.net`, `googleapis.com`, `gstatic.com`, `stun.l.google.com`, `cloudflare.com`, `amazonaws.com` are logged explicitly and never uniquely attributed to one application).
- **Conservative QUIC handling** — QUIC-only UDP/443 call-like flows are labeled `possible_call_quic_unconfirmed`, never confirmed calls.
- **Heuristic voice/video inference** based on packet-size profile, distribution, and throughput (`inferred_from_metadata`).
- **Single-pass adaptive median-rate duration estimator** separating active media periods from sparse setup/teardown traffic.
- **Stable-key evidence deduplication** across periodic live updates.
- **Atomic JSON/CSV export** with structured `evidence_report` and `field_provenance`.
- **Streamlit demonstration dashboard** (`app.py`) with interface discovery, fixed-duration live capture, live packet/flow counters, session table, measured vs. inferred detail view, and report downloads.
- **Input validation** rejecting malformed rows, non-IP frames, and non-finite (`nan`, `inf`, `-inf`) packet timestamps.

---

## Technology Stack

| Layer | Technology | Role |
| --- | --- | --- |
| Language | **Python 3.11+** (tested on Python 3.12) | Core analyzer (standard library only for backend) |
| Packet Capture | **Wireshark / TShark** + **Npcap** | Live interface metadata streaming and offline PCAP/PCAPNG parsing |
| Frontend | **Streamlit** (`>=1.37.0`) | Interactive demonstration dashboard (`app.py`) |
| Persistence | **JSON** & **CSV** | Structured report storage with atomic writes |
| Testing | **Scapy** (`>=2.5.0`) + **pytest** (`>=8.0.0`) | Synthetic packet/PCAP generation and automated test suite |

No Docker, cloud services, databases, Kafka/Spark, or machine learning frameworks are required.

---

## System Architecture

![System Architecture Diagram](docs/architecture.png)

Editable Mermaid source: [docs/architecture.mmd](docs/architecture.mmd).

### Project Structure

```text
packet-analyzer/
├── app.py                      # Minimal Streamlit frontend dashboard
├── main.py                     # CLI entry point (capture, PCAP, export)
├── requirements.txt            # Python dependencies (testing + Streamlit)
├── pytest.ini                  # Pytest configuration
├── README.md                   # Project documentation
├── RESULTS.md                  # Controlled live-test & pytest summary
├── docs/
│   ├── architecture.mmd        # Editable Mermaid architecture source
│   └── architecture.png        # Rendered system architecture diagram
├── capture/
│   ├── __init__.py
│   └── packet_capture.py       # TShark/Npcap subprocess capture engine
├── processing/
│   ├── __init__.py
│   ├── packet_parser.py        # Metadata parser, finite-timestamp check & DNS cache
│   └── flow_tracker.py         # Canonical bidirectional flows, stats & 1s bins
├── detection/
│   ├── __init__.py
│   ├── app_classifier.py       # Infrastructure ID + protocol/behavioural scoring
│   ├── call_detector.py        # Call candidacy, QUIC filters & voice/video inference
│   └── signatures.json         # Verified dedicated & shared domain indicators
├── sessions/
│   ├── __init__.py
│   └── session_manager.py      # Multi-flow correlation, dedup & duration estimator
├── metadata/
│   ├── __init__.py
│   ├── extractor.py            # JSON schema, evidence_report & field_provenance
│   └── storage.py              # Atomic JSON/CSV export & terminal report formatter
├── tests/
│   ├── test_packet_parser.py
│   ├── test_flow_tracker.py
│   ├── test_classifier.py
│   ├── test_call_detector.py
│   └── test_metadata.py        # Includes Scapy synthetic PCAP -> TShark e2e test
└── output/
    ├── detected_calls.json     # Latest capture/analysis JSON output
    └── detected_calls.csv      # Latest capture/analysis CSV output
```

---

## End-to-End Processing Pipeline

1. **Packet Capture (`capture/packet_capture.py`)**
   Runs `tshark -l -n -T fields` on a selected live interface (BPF filter `ip or ip6`) or offline PCAP/PCAPNG file (`-Y "ip or ipv6"`). Extracts only selected header/metadata fields (`frame.time_epoch`, `frame.len`, `frame.protocols`, IPv4/IPv6 addresses, TCP/UDP ports, DNS query/answer/CNAME, visible TLS SNI, STUN message type, DTLS content type, RTP payload type). Never stores packet payloads or decrypts traffic.
2. **Packet Parsing & DNS Correlation (`processing/packet_parser.py`)**
   Normalizes IPv4/IPv6 addresses and transport/application protocol tags (`STUN`, `TURN`, `DTLS`, `RTP`, `RTCP`, `QUIC`, `TLS`, `DNS`, `SIP`, `SDP`). Rejects malformed rows and non-finite timestamps (`nan`, `inf`, `-inf`). Tracks DNS responses and CNAME chains in a TTL-backed `DNSCache`.
3. **Flow Tracking (`processing/flow_tracker.py`)**
   Groups packets in both directions under one symmetric canonical key (`PROTO:ep1<->ep2`). Computes forward/reverse packets and bytes, min/max/mean/std-dev packet size, 6 size histogram buckets (`0-99`, `100-199`, `200-399`, `400-799`, `800-1199`, `1200+`), Welford inter-arrival time statistics, duration, packet rate, bidirectionality ratio, and 1-second timestamp `activity_bins`.
4. **Application Classification (`detection/app_classifier.py` + `detection/signatures.json`)**
   Matches exact or subdomain suffixes of observed TLS SNI and correlated DNS names against verified dedicated domains for **WhatsApp**, **Signal**, **Discord**, **Instagram**, **Telegram**, and **Google Meet** (rejecting spoofed suffixes such as `notwhatsapp.com`). Logs shared cloud/CDN domains without uniquely attributing them.
5. **Call Detection (`detection/call_detector.py`)**
   Evaluates protocol and behavioural evidence to distinguish probable call media flows from DNS, TCP/HTTPS browsing, chat signaling, short UDP bursts, and HTTP/3/QUIC web or streaming traffic.
6. **Session Management & Metadata Extraction (`sessions/session_manager.py`, `metadata/extractor.py`)**
   Correlates related media flows (and same-endpoint or SIP/SDP signaling) by shared remote IP, keeps concurrent calls separate, deduplicates evidence using stable keys, computes measured session counters, attaches `evidence_report` and `field_provenance`.
7. **Duration Estimation (`sessions/session_manager.py`)**
   Runs `estimate_media_activity_duration()` on merged 1-second `activity_bins` from each session's media flows to infer active call duration separately from flow duration.
8. **Dashboard & Export (`app.py`, `metadata/storage.py`)**
   Writes `output/detected_calls.json` and `output/detected_calls.csv` atomically upon capture completion, prints a terminal summary, and exposes results in the Streamlit dashboard with download buttons.

---

## Detection Methodology

### Application Classification vs. Call Detection

The analyzer keeps these two decisions strictly separate:

- **Application Identification (`classification_status`, `app_confidence`)**:
  Driven **only** by verified domain/infrastructure evidence (TLS SNI, DNS, VoIP subdomains, and weak port hints when domain evidence already exists). Behavioural traffic patterns never increase `app_confidence`.
  - `confirmed_application_indicator`: dedicated TLS SNI matched (`>= 0.65`), or dedicated DNS/VoIP subdomain score `>= 0.70` (**infrastructure evidence only**, not confirmation of a call).
  - `probable_application`: dedicated DNS or correlated same-endpoint signaling score `0.45–0.69`, or multiple candidate apps close in score.
  - `unknown_application`: no dedicated indicator matched (including shared-only infrastructure or behavioural-only flows).

- **Call Detection (`call_status`, `call_confidence`)**:
  Driven by protocol indicators (`RTP`, `RTCP`, `DTLS`, `STUN`, `TURN`, `SIP`, `SDP`) and flow-behaviour evidence (duration, bidirectionality, packet rate, packet-size distribution, IAT variability, and QUIC web-profile checks), independent of application identity.
  - `probable_call`: multiple real-time indicators satisfied with visible real-time protocol headers or non-QUIC UDP media behaviour.
  - `possible_call_quic_unconfirmed`: sustained, strongly bidirectional, non-MTU-chunked QUIC/UDP/443 flow without visible `RTP`/`RTCP`/`DTLS`/`STUN`/`TURN` headers. **Call presence is probabilistic and unconfirmed.**
  - `not_a_call`: filtered out (e.g., DNS, HTTPS browsing, HTTP/3/QUIC web/streaming, short UDP bursts, standalone chat signaling).

> Note: The top-level JSON field `confidence` mirrors `app_confidence` for backward compatibility. Always inspect `app_confidence` alongside `call_confidence`.

### QUIC False-Positive Filtering

To avoid flagging ordinary web browsing or YouTube/CDN QUIC transfers as calls:

- `is_quic_web_profile()` flags UDP/443 QUIC-only flows exhibiting asymmetry (`bdir < 0.35`), MTU-chunked transfer (`>= 25%` packets `>= 1200B` with `bdir < 0.75`), bimodal ACK+MTU profiles, or sparse bursty timing.
- `CallDetector` enforces stricter QUIC-only UDP/443 thresholds: `>= 100` packets, `>= 10.0s` duration, `bidirectionality_ratio >= 0.50`, `< 15%` packets `>= 1200B`, and `real_time_media_score >= 0.55`.
- For paced video-like traffic (`800–1199B >= 40%`, `1200+B < 15%`, `bdir >= 0.50`, not flagged as QUIC web), the packet-rate score covers `300.0 < pps <= 450.0` in addition to `5.0 <= pps <= 300.0`, while keeping the bulk-transfer penalty (`-0.15`) for `pps > 500.0` and `large_packet_ratio > 0.6`.

### Voice / Video Inference

When a flow passes call detection, `call_type` is inferred **heuristically** from observed metadata (`call_type_status = "inferred_from_metadata"`):

- **`voice`**: `avg_size <= 350B`, `< 200 kbps`, `< 15%` packets `>= 800B`, `< 5%` packets `>= 1200B`.
- **`video`**: `avg_size >= 450B` with (`>= 25%` in `800–1199B` or `>= 10%` in `1200+B`), or (`>= 300 kbps` and `>= 25%` `>= 800B`).
- **`voice_or_video`**: mixed profile or a session containing both a voice-like and a video-like media flow.
- **`unknown`**: insufficient size data (`call_type_status = "unavailable"`).

These rules reflect observable metadata heuristics, not decoded media streams or guaranteed codec classifications.

### Duration Estimation Methodology

A raw flow window (`flow_duration_seconds`) spans from the very first packet to the very last packet, which often includes pre-call setup, ringing, and post-call keepalive packets. To separate active media time from flow lifetime without fixed-duration subtraction:

1. Merge 1-second timestamp `activity_bins` across all media flows in the session (preventing double-counting when flows overlap).
2. Select initially active bins where `packets >= --media-min-pps` (default `5.0`).
3. Compute `median_pps` **once** across those initially active bins.
4. Set `effective_min_pps = max(min_active_pps, 0.10 * median_pps)` and re-filter the initial active bins in a single pass (so low-rate setup bursts on high-rate video calls are excluded before gap bridging).
5. Group active bins into segments, bridging short pauses `<= --media-inactivity-gap` (default `3.0s`).
6. Retain segments with duration `>= --media-min-segment-duration` (default `2.0s`) and `>= 10` packets.
7. Report single segment duration (`single_active_media_segment`), sum multiple qualifying segments (`sum_of_active_media_segments`), or return `null` (`unavailable`) when timestamp data is insufficient.

**Measured flow duration and estimated media duration are distinct fields:** `start_time`, `end_time`, `duration_seconds`, and `flow_duration_seconds` are **measured**; `estimated_call_duration_seconds`, `estimated_call_start_time`, `estimated_call_end_time`, and `media_activity_periods` are **inferred** (or `unavailable` when insufficient data exists).

---

## Installation and Prerequisites (Windows)

1. Install **Python 3.11 or newer** (tested on Python 3.12).
2. Install **Wireshark** (which includes **TShark**). The default Windows path `C:\Program Files\Wireshark\tshark.exe` (and `C:\Program Files (x86)\Wireshark\tshark.exe`) is auto-detected even if `tshark` is not on `PATH`.
3. Install **Npcap** (bundled with the Wireshark installer; enabling WinPcap API-compatible mode is recommended).
4. Clone/open the project folder and install Python dependencies:

```powershell
cd c:\Users\Mithun\packet\packet-analyzer
python -m pip install -r requirements.txt
```

> Core packet analysis uses only the Python standard library plus TShark/Npcap. `scapy` and `pytest` are used for testing and synthetic PCAP generation; `streamlit` powers the dashboard.

---

## Usage Commands (Windows PowerShell)

### Check TShark Installation

```powershell
python main.py --check-tshark
```

Specify a custom TShark path if needed:

```powershell
python main.py --check-tshark --tshark-path "D:\Wireshark\tshark.exe"
```

### List Network Interfaces

```powershell
python main.py --list-interfaces
```

### Run Live Capture

Interactive interface prompt:

```powershell
python main.py --live
```

Fixed-duration capture on a specific interface (recommended on Windows):

```powershell
python main.py --live --interface 4 --duration 60
```

> **Note:** Capturing from physical Wi-Fi/Ethernet adapters on Windows may require an **Administrator PowerShell** session depending on your Npcap configuration. Packet ingestion and status counters (`[live] packets=...`) run in real time, while final JSON/CSV reports are written when capture finishes.

### Run Offline PCAP Analysis

```powershell
python main.py --pcap path\to\capture.pcap
```

With explicit local IP (useful for PCAPs captured on another host or multi-homed Windows machines):

```powershell
python main.py --pcap path\to\capture.pcap --local-ip 192.168.1.10
```

### Re-export Existing Results

```powershell
python main.py --export --input-json output\detected_calls.json --output-json output\export.json --output-csv output\export.csv
```

### Run Automated Tests

```powershell
python -m pytest -v
```

### Launch the Streamlit Dashboard

```powershell
streamlit run app.py
```

The dashboard uses the existing `capture.packet_capture` module for interface discovery and invokes `main.py --live --duration <N>` as a safe subprocess argument list (no `shell=True`). Captures run for a fixed duration so `output/detected_calls.json` and `output/detected_calls.csv` are flushed cleanly on completion.

### Configurable CLI Flags

| Flag | Default | Purpose |
| --- | --- | --- |
| `-i`, `--interface` | prompt | Interface index, device ID, or description substring |
| `--duration` | none | Live capture duration in seconds |
| `--packet-count` | none | Maximum packets to capture in live mode |
| `--filter` | `ip or ip6` | BPF capture filter for live mode |
| `--display-filter` | `ip or ipv6` | TShark display filter for PCAP mode |
| `--local-ip` | auto-detect | Explicit local IP address(es) for direction classification (repeatable) |
| `--tshark-path` | auto-detect | Explicit path to `tshark.exe` |
| `--signatures` | `detection/signatures.json` | Path to application domain signatures JSON |
| `--flow-timeout` | `60.0` | Flow inactivity timeout (seconds) |
| `--session-timeout` | `30.0` | Call session inactivity timeout (seconds) |
| `--min-packets` | `25` | Minimum packets for a non-protocol-tagged probable call flow |
| `--min-duration` | `5.0` | Minimum flow duration (seconds) for a probable call flow |
| `--media-inactivity-gap` | `3.0` | Maximum pause (seconds) bridged within one media-activity period |
| `--media-min-pps` | `5.0` | Floor packet rate (packets/sec) for initial 1s active-bin selection |
| `--media-min-segment-duration` | `2.0` | Minimum duration (seconds) for a qualifying media-activity segment |
| `--input-json` | `output/detected_calls.json` | Source JSON path for `--export` |
| `--output-json` | `output/detected_calls.json` | Output JSON report path |
| `--output-csv` | `output/detected_calls.csv` | Output CSV report path |

---

## Output Formats (JSON and CSV)

### JSON Output (`output/detected_calls.json`)

The JSON report contains capture-level metadata (`generated_at`, `source_mode`, `session_count`, `capture_info`) and a `sessions` array. Each session includes measured counters, separated application/call decisions, duration estimates, a structured `evidence_report`, `associated_flows`, and `field_provenance`:

```json
{
  "generated_at": "2026-12-31T15:36:51.728958Z",
  "source_mode": "live_capture",
  "session_count": 1,
  "capture_info": {
    "interface": "4. Wi-Fi [\\Device\\NPF_...]",
    "bpf_filter": "ip or ip6",
    "stats": {
      "parsed_packets": 3590,
      "skipped_rows": 0,
      "total_flows": 68,
      "detected_sessions": 1
    }
  },
  "sessions": [
    {
      "session_id": "call-xxxxxxxxxxxx",
      "application": "WhatsApp",
      "classification_status": "confirmed_application_indicator",
      "app_confidence": 0.65,
      "confidence": 0.65,
      "call_status": "possible_call_quic_unconfirmed",
      "call_confidence": 0.65,
      "call_type": "voice",
      "call_type_status": "inferred_from_metadata",
      "direction": "bidirectional",
      "call_initiation_direction": "unknown",
      "start_time": "2026-12-31T15:36:24.924129Z",
      "end_time": "2026-12-31T15:36:46.493881Z",
      "duration_seconds": 21.57,
      "flow_duration_seconds": 21.57,
      "estimated_call_duration_seconds": 12.659,
      "estimated_call_start_time": "2026-12-31T15:36:28.163900Z",
      "estimated_call_end_time": "2026-12-31T15:36:40.823209Z",
      "media_activity_periods": [
        {
          "start_time": "2026-12-31T15:36:28.163900Z",
          "end_time": "2026-12-31T15:36:40.823209Z",
          "duration_seconds": 12.659,
          "packet_count": 419
        }
      ],
      "duration_estimation_method": "single_active_media_segment",
      "transport_protocols": ["UDP"],
      "total_packets": 456,
      "total_bytes": 84816,
      "forward_packets": 245,
      "reverse_packets": 211,
      "average_packet_size": 186.0,
      "average_inter_arrival_ms": 47.41,
      "evidence": [ ... ],
      "evidence_report": {
        "application_identification": { ... },
        "call_detection": { ... },
        "flow_breakdown": [ ... ],
        "limitations": [ ... ]
      },
      "associated_flows": [ ... ],
      "data_source": "live_capture",
      "field_provenance": {
        "start_time": "measured",
        "flow_duration_seconds": "measured",
        "estimated_call_duration_seconds": "inferred",
        "call_initiation_direction": "unavailable",
        "decrypted_content": "unavailable",
        "caller_callee_identity": "unavailable"
      }
    }
  ]
}
```

### CSV Output (`output/detected_calls.csv`)

A flat 27-column summary containing:

`session_id`, `application`, `classification_status`, `app_confidence`, `call_status`, `call_confidence`, `call_type`, `call_type_status`, `direction`, `call_initiation_direction`, `start_time`, `end_time`, `duration_seconds`, `flow_duration_seconds`, `estimated_call_duration_seconds`, `estimated_call_start_time`, `estimated_call_end_time`, `transport_protocols`, `total_packets`, `total_bytes`, `forward_packets`, `reverse_packets`, `average_packet_size`, `average_inter_arrival_ms`, `data_source`, `flow_count`, `evidence_summary`.

Unavailable estimated duration fields are written as empty strings rather than placeholders. Note that `duration_estimation_method`, `media_activity_periods`, and `field_provenance` are stored in the JSON report only.

---

## Testing Summary

Run all automated tests with:

```powershell
python -m pytest -v
```

Latest verified suite result: **`51 passed, 0 failed`** covering:

- Packet parsing (IPv4/IPv6, STUN/TURN, TLS SNI, DNS/CNAME chains, malformed rows, non-finite timestamp rejection).
- Canonical bidirectional flow tracking, Welford statistics, histogram buckets, expiration, and DNS-to-flow correlation.
- Domain signature matching across all 6 configured apps (unit tests), spoofed-suffix rejection, shared-infrastructure handling, and unknown behavioural-only handling.
- False-positive suppression (HTTPS browsing, DNS, short UDP bursts, WhatsApp web/static QUIC, YouTube QUIC streaming, high-rate bulk/MTU UDP).
- High-rate paced QUIC video detection (`320–400 pps`) and unchanged voice detection.
- Session correlation, concurrent sessions, empty-`local_ips` safety, and live-update evidence deduplication.
- Adaptive duration estimation (voice/video synthetic profiles, short pause bridging, multi-period summation, setup-burst edge cases, voice-to-video transitions, overlapping multi-flow merging, and unavailable/missing bins).
- JSON/CSV roundtrip (including empty cells when estimated duration is `unavailable`) and an end-to-end Scapy synthetic PCAP → TShark pipeline test.

See [RESULTS.md](RESULTS.md) for the controlled live-capture comparison table.

---

## Limitations

- **No payload decryption**: Audio/video content, caller/callee identities, and call initiation direction (incoming vs. outgoing) cannot be determined from encrypted packet metadata.
- **Probabilistic QUIC detection**: Calls over encrypted QUIC/UDP without visible `RTP`/`RTCP`/`DTLS`/`STUN`/`TURN` headers are reported as `possible_call_quic_unconfirmed`, not definitively confirmed calls.
- **Heuristic voice/video inference**: `call_type` is inferred from packet sizes, distribution, and throughput (`inferred_from_metadata`). Adaptive codecs, screen sharing, or muted streams can blur boundaries.
- **Inferred duration vs. measured flow duration**: `estimated_call_duration_seconds` approximates active media time. Pre-call setup bursts on lower-rate voice calls (when `0.10 * median_pps` clamps at `5.0 pps`) can inflate estimates; mixed voice-to-video calls can trim lower-rate voice seconds if video bins dominate the median.
- **High-rate / asymmetric QUIC edge cases**: QUIC-only calls exceeding `450 pps`, having `bidirectionality_ratio < 0.50`, or using `>= 15%` packets `>= 1200B` may still be suppressed to avoid streaming false positives.
- **Shared infrastructure & hidden domains**: Shared CDN/cloud domains do not uniquely identify an application, and DoH/DoT, TLS 1.3 ECH, or pre-cached DNS can leave sessions classified as `Unknown`.
- **Host-only visibility**: On a Windows laptop without mirrored/SPAN traffic or a managed switch, live capture only sees traffic entering or leaving the selected network interface.
- **Limited live validation**: Controlled live testing currently covers WhatsApp encrypted QUIC voice/video calls and browsing/YouTube baselines. Signal, Discord, Instagram, Telegram, and Google Meet have unit/synthetic coverage only.
- **Single-host MVP scope**: No throughput/scalability benchmarking has been performed; the DNS cache uses lazy per-IP eviction and in-memory flow tables.
- **Fixed-duration UI capture**: Because Windows `subprocess.Popen.terminate()` stops `main.py` before reports flush, the Streamlit UI runs fixed-duration captures rather than an interactive Stop button.

---

## Future Improvements

1. Perform controlled live validation across Signal, Discord, Instagram, Telegram, and Google Meet, plus additional streaming platforms and prolonged mute/hold scenarios.
2. Persist `duration_estimation_reason` (recording `median_pps` and `effective_min_pps`) in JSON output and add `duration_estimation_method` to CSV export.
3. Evaluate segment-aware or dual-regime duration estimation to handle mixed voice-to-video transitions and ~14–15 pps pre-call voice setup bursts.
4. Add periodic TTL pruning and a maximum-size cap to `DNSCache` for long-running captures.
5. Add optional PCAP retention (`--save-pcap`) for easier post-hoc debugging of misclassified live sessions.
6. Benchmark CPU and memory performance under sustained high-bandwidth traffic.

---

## Conclusion

This project delivers a functional, lightweight, explainable MVP for analyzing encrypted VoIP traffic metadata on Windows without decrypting payloads or relying on heavy infrastructure. By separating application identification from call detection, filtering common QUIC web/streaming false positives, estimating active media duration separately from flow duration, and clearly labeling inferred and unconfirmed outputs, it provides an honest, reproducible foundation for both academic demonstration and further live evaluation.
