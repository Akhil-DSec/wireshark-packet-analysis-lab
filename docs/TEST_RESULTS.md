# Test results — 2026-12-09

## pytest

**38 passed, 0 failed** (1.86 s), run from the repo root:

```bash
.venv/bin/python -m pytest tests/ -q
```

Coverage of the suite (`tests/test_analyzer.py`):

| Area | Tests |
|---|---|
| Helpers (entropy, base domain, IP check, TLS round-trip/parse) | 6 |
| PCAP inventory exists + exact packet counts | 7 |
| Normal traffic: no findings, protocol breakdown, TLS parse, DNS stats, top talker | 5 |
| Port scan: detection, evidence, rule exclusivity | 2 |
| SYN flood: detection, evidence, rule exclusivity | 2 |
| DNS tunneling: detection, evidence, rule exclusivity | 2 |
| Exfiltration: DNS + HTTP rules, rule exclusivity | 3 |
| Suspicious TLS: count, reasons, clean session not flagged | 3 |
| Synthetic in-memory packets: scan thresholds, SYN-flood completion, DNS labels, TLS versions, empty PCAP, flow extraction | 8 |

## CLI verification

```bash
.venv/bin/python cli.py --all
```

| PCAP | Packets | Findings |
|---|---|---|
| normal_traffic.pcap | 55 | 0 |
| port_scan.pcap | 100 | 1 High — PORT_SCAN (47 ports from 203.0.113.45) |
| syn_flood.pcap | 334 | 1 Critical — SYN_FLOOD (322 SYNs, 3.1% answered) |
| dns_tunneling.pcap | 184 | 1 Critical — DNS_TUNNELING (90 queries, avg longest label 40 chars) |
| data_exfiltration.pcap | 140 | 2 High — DNS_EXFILTRATION (40 queries) + HTTP_EXFILTRATION (60,000 POST bytes) |
| suspicious_tls.pcap | 24 | 5 High — SUSPICIOUS_TLS (TLS 1.0 ×2, IP-literal SNI, .top, .pw) |
| **Total** | **837** | **10 (2 Critical, 8 High)** |

Exit code 2 (Critical findings present), as designed. `cli.py --pcap
pcaps/normal_traffic.pcap` exits 0.

## Streamlit smoke test

```bash
.venv/bin/streamlit run app.py --server.port 8507 --server.headless true
curl -s -o /dev/null -w "%{http_code}" http://localhost:8507/
# HTTP 200
```

Dashboard screenshot captured with headless Chromium (Playwright) and
verified by eye: `docs/screenshots/dashboard.png`.

## tshark

TShark (Wireshark) 4.2.2 installed on this VM via apt and run against
all six PCAPs — see `docs/WIRESHARK_FILTERS.md` for the full verified
output. Key confirmations: 47 distinct ports probed (port scan);
322 SYNs vs 10 SYN-ACKs (SYN flood); 90 tunnel queries, avg query-name
length 139.2 chars; 12 POSTs totalling 60,000 bytes; 6 ClientHellos
with versions 0x0301/0x0301/0x0303/0x0302/0x0303/0x0304; 0 old-TLS
packets in the normal capture. Install note: the VM's default apt
mirrors were extremely slow (the `mirror.cogentco.com` URI stalled
`apt-get update` for 20+ minutes); the install succeeded after
updating against the `azure.archive.ubuntu.com` URI only.
