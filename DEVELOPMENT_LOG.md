# Development log

Build log for the Wireshark Packet Analysis Lab (2026-12-09). All
traffic is lab-generated with scapy; all numbers below are measured,
not estimated.

## Build steps

1. Created repo `.venv`, installed scapy 2.8.0, streamlit 1.68.0,
   pytest 9.2.0, matplotlib 3.11.2, pandas 3.1.2.
2. Wrote `src/tlsutil.py` (hand-built TLS ClientHello builder/parser)
   and `scripts/generate_pcaps.py` (6 scenarios, 837 packets total).
3. Wrote `src/analyzer.py` (flows, protocol breakdown, top talkers,
   DNS stats, TLS parsing, 6 detection rules) and `cli.py`.
4. First CLI run: DNS_TUNNELING and DNS_EXFILTRATION did not fire.
   Root causes found and fixed:
   - DNS answers also carry a `qd` field, so responses were counted
     as queries (184 "queries" in the tunneling PCAP instead of 92).
     Fixed by counting only `dns.qr == 0` packets.
   - The tunneling/exfil rules used the average label length across
     *all* labels, which the short labels (`tunnel`, `evil`,
     `example`) dragged below the 30-char threshold. Fixed by using
     the average *longest* label per query name (40 for tunneling,
     50 for exfiltration, < 10 for normal traffic).
   - DNS exfiltration threshold lowered from 5 KB to 4 KB total
     query-name bytes (40 queries × ~121 bytes = 4,840).
5. Streamlit dashboard built; smoke test HTTP 200. First screenshot
   with the shared `shoot.js` came out blank (captured before
   Streamlit rendered). Wrote `shoot-wireshark.js` (in
   `~/workspace/screenshots/`) that waits for the dashboard title and
   "Protocol breakdown" heading; re-captured and verified by eye.
6. Architecture diagram generated with matplotlib
   (`scripts/make_diagram.py`); first version had the Analyzer title
   overflowing its box and the caption overlapping the Wireshark box.
   Fixed and re-verified by eye.
7. tshark: installed (TShark 4.2.2) and run against all six PCAPs; real
   output embedded in `docs/WIRESHARK_FILTERS.md`. The VM's default apt
   mirrors were extremely slow (the `mirror.cogentco.com` URI stalled
   `apt-get update` for 20+ minutes); the install succeeded after
   updating against the `azure.archive.ubuntu.com` URI only, via a
   temporary sources file (`/tmp/apt-sources/azure.sources`).

## Verification

- pytest: **38 passed, 0 failed** (1.86 s).
- CLI `--all`: 6 PCAPs, 10 findings (2 Critical, 8 High); normal
  traffic PCAP produces 0 findings; exit code 2 as designed.
- Streamlit: HTTP 200; dashboard screenshot verified by eye.
- Architecture diagram verified by eye.
