# Wireshark Packet Analysis Lab

A packet-analysis lab built on **real .pcap files generated with scapy**.
It generates six lab captures — normal traffic, port scan, SYN flood,
DNS tunneling, data exfiltration, and suspicious TLS — parses them with
a Python analyzer (scapy), runs six detection rules, and presents the
results in a Streamlit dashboard and a CLI findings report. Every
finding has a documented Wireshark display filter and tshark command so
it can be verified packet-by-packet.

**No real systems, no real incidents, no production data.** Every host,
IP, domain and payload in this repo is invented for the lab. The .pcap
files themselves are real packet captures (libpcap format) produced by
scapy, so they open in Wireshark and parse with tshark.

## Dashboard & Architecture

![Wireshark Packet Analysis Lab — live Streamlit dashboard](docs/screenshots/dashboard.png)

*Live Streamlit dashboard on lab-generated PCAP data.*

![Wireshark Packet Analysis Lab architecture](docs/architecture.png)

*Pipeline: scapy traffic generation → real .pcap files → analyzer
(flow extraction, protocol breakdown, 6 detection rules, TLS parsing)
→ Streamlit dashboard, Wireshark/tshark verification, CLI report.*

## What it does

- **PCAP generation (`scripts/generate_pcaps.py`):** six scenarios
  built packet-by-packet with scapy — real TCP handshakes, DNS
  query/response pairs, HTTP requests, and hand-built TLS ClientHello
  records that Wireshark dissects as ClientHellos.
- **Analysis (`src/analyzer.py`):** flow extraction (5-tuple, packets,
  bytes, SYN/SYN-ACK counts), protocol breakdown, top talkers by
  packets and bytes, DNS query analysis (label lengths, entropy, base
  domains), and TLS ClientHello parsing (version, SNI, cipher suites).
- **Detection (6 rules):** port scan, SYN flood, DNS tunneling, DNS
  exfiltration, HTTP exfiltration, suspicious TLS.
- **Dashboard (`app.py`):** per-PCAP findings, protocol charts, top
  talkers, DNS stats, TLS sessions, flow table.
- **CLI (`cli.py`):** text or JSON findings report; exit 0/1/2 by
  highest severity.
- **Wireshark (`docs/WIRESHARK_FILTERS.md`):** the exact display filter
  and tshark command for every finding.

## PCAP inventory

| File | Packets | Contents |
|---|---|---|
| `pcaps/normal_traffic.pcap` | 55 | DNS + HTTP browsing, TLS 1.2/1.3, ICMP, one small POST |
| `pcaps/port_scan.pcap` | 100 | 47 ports probed from 203.0.113.45, RST replies |
| `pcaps/syn_flood.pcap` | 334 | 322 SYNs to 10.0.0.10:80, 10 SYN-ACK replies |
| `pcaps/dns_tunneling.pcap` | 184 | 90 long-label TXT queries to tunnel.evil.example |
| `pcaps/data_exfiltration.pcap` | 140 | 40 DNS exfil queries + 12 × 5 KB HTTP POSTs |
| `pcaps/suspicious_tls.pcap` | 24 | TLS 1.0/1.1, no-SNI, IP-literal SNI, .xyz/.top/.pw |
| **Total** | **837** | |

Lab network (all synthetic): workstations `10.0.0.20` / `10.0.0.21`,
internal server `10.0.0.10`, internal DNS `10.0.0.53`, attacker
`203.0.113.45`, exfil host `198.51.100.77`.

## Detection rules

| Rule | Severity | Trigger |
|---|---|---|
| `PORT_SCAN` | High | One source → ≥ 20 distinct dst ports in 60 s |
| `SYN_FLOOD` | Critical | ≥ 50 SYNs to one dst in 60 s with ≤ 10% SYN-ACK replies |
| `DNS_TUNNELING` | Critical | ≥ 20 queries to one base domain, avg longest label ≥ 30 chars, high query volume |
| `DNS_EXFILTRATION` | High | ≥ 20 long-label queries to one base domain, ≥ 4 KB total query-name bytes |
| `HTTP_EXFILTRATION` | High | ≥ 10 KB of HTTP POST bodies to one external host |
| `SUSPICIOUS_TLS` | High | ClientHello with TLS < 1.2, missing SNI, IP-literal SNI, or high-risk TLD (.xyz/.top/.pw/.cc/.ru) |

## Verified lab results (2026-12-09)

| PCAP | Packets | Findings |
|---|---|---|
| normal_traffic | 55 | 0 — no rule fired |
| port_scan | 100 | 1 High — PORT_SCAN, 47 ports |
| syn_flood | 334 | 1 Critical — SYN_FLOOD, 322 SYNs, 3.1% answered |
| dns_tunneling | 184 | 1 Critical — DNS_TUNNELING, 90 queries |
| data_exfiltration | 140 | 2 High — DNS_EXFILTRATION + HTTP_EXFILTRATION (60,000 POST bytes) |
| suspicious_tls | 24 | 5 High — SUSPICIOUS_TLS |
| **Total** | **837** | **10 (2 Critical, 8 High)** |

- **38 pytest tests passed** (1.86 s) — see `docs/TEST_RESULTS.md`.
- Streamlit smoke test: **HTTP 200**; dashboard screenshot verified
  by eye in `docs/screenshots/`.
- GitHub Actions runs pytest on every push; see
  `.github/workflows/tests.yml`.

## Wireshark / tshark

Open any PCAP in Wireshark on your PC — no extra setup. Example
filters:

```
# SYNs with no ACK (connection attempts)
tcp.flags.syn == 1 && tcp.flags.ack == 0
# DNS tunnel queries
dns.qry.name contains "tunnel.evil.example"
# old TLS versions
tls.handshake.version == 0x0301 || tls.handshake.version == 0x0302
# HTTP POSTs to the exfil host
http.request.method == "POST" && ip.dst == 198.51.100.77
```

The full filter list plus the matching tshark command for every
finding is in `docs/WIRESHARK_FILTERS.md`, including real tshark 4.2.2
output run against these PCAPs on this VM.

## Quick start

```bash
python -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python scripts/generate_pcaps.py   # regenerate the PCAPs
.venv/bin/python cli.py --all                # findings report (exit 2: Critical present)
.venv/bin/python cli.py --pcap pcaps/port_scan.pcap
.venv/bin/streamlit run app.py
.venv/bin/python -m pytest tests/ -q
```

## Project structure

```
app.py                  Streamlit dashboard
cli.py                  Findings CLI (text/JSON, exit 0/1/2)
src/                    analyzer.py, tlsutil.py (ClientHello builder/parser)
scripts/                generate_pcaps.py, make_diagram.py
pcaps/                  6 real .pcap files (837 packets)
tests/                  38 pytest tests
docs/                   architecture, WIRESHARK_FILTERS, TEST_RESULTS,
                        screenshots/
.github/workflows/      tests.yml (pytest on every push)
```

## Known limitations

- **Lab-generated traffic verifies thresholds; it does not model
  low-and-slow evasion.** Attack patterns here are fixed bursts, so
  the rules prove their thresholds and prevent regressions. A
  production deployment needs rolling baselines and stateful tracking
  to catch activity spread below fixed thresholds over time.
- **DNS tunneling vs. exfiltration is a heuristic split** (query count
  and total query-name bytes), not a ground-truth label — both rules
  describe the same underlying technique (data in DNS labels) at
  different volumes.
- **TLS analysis covers the ClientHello only.** Certificates, JA3
  fingerprints and encrypted payloads are not inspected; the lab
  ClientHellos are hand-built records, not full handshakes.
- **Thresholds are tuned to this lab's traffic.** Point the analyzer
  at a real capture and expect to re-tune; the thresholds live at the
  top of `src/analyzer.py`.

## License

MIT — see `LICENSE`. Author: Akhil Reddy <badeakhil.k@gmail.com>. Contact: akhil.cyg@gmail.com.
GitHub: https://github.com/Akhil-DSec/wireshark-packet-analysis-lab
