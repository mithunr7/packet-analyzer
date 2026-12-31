# Experimental Results Summary

## 1. Test Setup and Scope

All live captures were conducted on a Windows 11 laptop capturing metadata-only packets from its own Wi-Fi interface (`tshark` + `Npcap`, BPF filter `ip or ip6`) using the analyzer's default configuration. Traffic payloads were **not** decrypted.

Both observed WhatsApp calls operated over encrypted **QUIC/UDP (port 443)** relay traffic without visible `RTP`, `RTCP`, `DTLS`, `STUN`, or `TURN` headers. Accordingly, detections are reported as `possible_call_quic_unconfirmed` (probabilistic, unconfirmed inference from metadata and traffic behaviour) and voice/video labels are reported as `inferred_from_metadata`.

> **Important scope note:** These results represent a small set of controlled single-host experiments on WhatsApp alongside browsing/YouTube baselines. They are **not** a comprehensive validation across applications, networks, or codecs, and no general detection accuracy percentage is claimed.

---

## 2. Controlled Live-Test Comparison (Voice vs. Video)

| Metric | WhatsApp Voice Test | WhatsApp Video Test |
| --- | ---: | ---: |
| **Actual call duration (approx.)** | ~36 seconds | ~36 seconds |
| **Estimated media activity duration (inferred)** | **39.49 seconds** | **39.73 seconds** |
| **Flow duration (measured)** | 53.89 seconds | 51.24 seconds |
| **Packets in media flow (measured)** | 1,246 | 15,858 |
| **Average packet size (measured)** | 164.6 bytes | 916.7 bytes |
| **Packet rate (measured)** | 23.1 packets/second | 309.5 packets/second |
| **Call confidence (inferred)** | 0.65 | 0.66 |
| **Inferred call type** | Voice (`inferred_from_metadata`) | Video (`inferred_from_metadata`) |
| **Detection status** | `possible_call_quic_unconfirmed` | `possible_call_quic_unconfirmed` |

### Interpretation of Results

- **Packet rate and packet size contrast:** In these captures, video traffic exhibited a substantially higher packet rate (`309.5 pps` vs. `23.1 pps`) and larger average packet size (`916.7 B` vs. `164.6 B`) than voice traffic. These are **observed characteristics in the tested captures, not universal rules** — adaptive codecs, resolution changes, screen sharing, mute states, and network conditions can shift both metrics.
- **High-rate video coverage:** The video capture averaged `309.5 pps`, exceeding the original `300.0 pps` ceiling that previously caused a scoring drop (`0.66 → 0.51`). With the constrained `300.0 < pps <= 450.0` paced-video rule in place, the flow was detected as `video` (`0.66`) while preserving bulk/MTU-chunked streaming suppression.
- **Estimated duration vs. flow duration:** In both captures, `estimated_call_duration_seconds` (`39.49s` voice, `39.73s` video) was markedly closer to the ~`36s` actual call duration than the full measured flow lifetime (`53.89s` voice, `51.24s` video), because sparse pre-call/post-call packets outside the active media window were trimmed. The remaining ~`3.5–3.7s` difference illustrates that packet-activity duration is an **approximation** and can still include pre-call setup bursts, teardown frames, or manual timing offset.
- **Unconfirmed status & confidence:** Both calls report `possible_call_quic_unconfirmed` (`call_confidence` `0.65` / `0.66`), reflecting the absence of explicit VoIP/media protocol headers (`RTP`/`RTCP`/`DTLS`/`STUN`/`TURN`) inside encrypted QUIC.

---

## 3. Baseline False-Positive Checks

During earlier controlled browsing and YouTube baseline captures (metadata-only, no call placed), the analyzer produced **zero** probable call sessions, confirming that ordinary HTTPS browsing and the tested YouTube QUIC streaming sessions were filtered out in those runs.

---

## 4. Automated Test Suite Summary

Command:

```powershell
python -m pytest -v
```

Latest verified result: **`51 passed, 0 failed`**

Coverage includes:

- IPv4/IPv6 packet parsing, DNS/CNAME correlation, STUN/TURN/TLS SNI extraction, malformed rows, and non-finite (`nan`/`inf`/`-inf`) timestamp rejection.
- Canonical bidirectional flow grouping, Welford statistics, histogram buckets, and flow expiration.
- Domain signature matching across all 6 configured applications (WhatsApp, Signal, Discord, Instagram, Telegram, Google Meet), spoofed-suffix rejection, and shared-infrastructure handling.
- False-positive suppression (HTTPS browsing, DNS lookups, short UDP bursts, WhatsApp web/static QUIC, YouTube QUIC streaming, high-rate bulk/MTU UDP).
- High-rate paced QUIC video detection (`320–400 pps`) and unchanged voice detection.
- Session correlation, concurrent sessions, empty-`local_ips` safety, and evidence deduplication.
- Adaptive duration estimation (voice/video synthetic timelines, pause bridging, multi-period summation, setup-burst and voice-to-video edge cases, overlapping multi-flow bin merging, and unavailable/missing bins).
- JSON/CSV export integrity (including blank CSV fields when estimated duration is `unavailable`) and an end-to-end Scapy synthetic PCAP → TShark pipeline test.

---

## 5. Summary of Remaining Validation Gaps

- **Other applications not yet live-tested:** Signal, Discord, Instagram, Telegram, and Google Meet are validated through unit and synthetic PCAP tests only.
- **No general accuracy metric:** The sample size is too small to report precision, recall, or overall classification accuracy.
- **Duration edge cases:** Pre-call setup bursts on lower-rate voice calls (~`14–15 pps`), mixed voice-to-video transitions within one session, and prolonged mute/hold periods remain documented limitations.
