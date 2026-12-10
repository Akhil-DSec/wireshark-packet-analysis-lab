"""CLI: analyze one or all lab PCAPs and print a findings report.

Usage:
    python cli.py --pcap pcaps/port_scan.pcap
    python cli.py --all
    python cli.py --all --json

Exit codes: 0 = no findings above Low, 1 = High findings,
            2 = Critical findings.
"""

import argparse
import glob
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "src"))

from analyzer import analyze_file  # noqa: E402

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


def print_report(result):
    print(f"\n{'=' * 70}")
    print(f"PCAP: {result.name}  ({len(result.packets)} packets, "
          f"{result.duration:.1f}s, {len(result.flows)} flows)")
    print(f"{'=' * 70}")
    print("Protocol breakdown:")
    for proto, count in result.protocol_counts.most_common():
        print(f"  {proto:<8} {count}")
    print("Top talkers (by packets):")
    for ip, pkts, nbytes in result.top_talkers:
        print(f"  {ip:<16} {pkts} packets, {nbytes} bytes")
    print(f"DNS: {result.dns_stats['total_queries']} queries, "
          f"{result.dns_stats['unique_names']} unique names, "
          f"avg label {result.dns_stats['avg_label_len']} chars, "
          f"avg entropy {result.dns_stats['avg_name_entropy']}")
    if result.tls_sessions:
        print(f"TLS ClientHellos: {len(result.tls_sessions)}")
        for s in result.tls_sessions:
            print(f"  {s['src']} -> {s['dst']}  {s['version_str']}  "
                  f"SNI={s['sni']}")
    if not result.findings:
        print("Findings: none — no detection rule fired.")
    else:
        print(f"Findings ({len(result.findings)}):")
        for f in sorted(result.findings,
                        key=lambda x: SEVERITY_ORDER[x.severity]):
            print(f"  [{f.severity}] {f.rule}: {f.title}")
            print(f"      {f.detail}")


def main():
    parser = argparse.ArgumentParser(description="Wireshark Lab PCAP analyzer")
    parser.add_argument("--pcap", help="Path to a single .pcap file")
    parser.add_argument("--all", action="store_true",
                        help="Analyze every PCAP in pcaps/")
    parser.add_argument("--json", action="store_true",
                        help="Print JSON instead of a text report")
    args = parser.parse_args()

    base = os.path.dirname(os.path.abspath(__file__))
    if args.all:
        paths = sorted(glob.glob(os.path.join(base, "pcaps", "*.pcap"))
                       )
    elif args.pcap:
        paths = [args.pcap]
    else:
        parser.error("pass --pcap <file> or --all")

    results = [analyze_file(p) for p in paths]
    if args.json:
        print(json.dumps([r.to_dict() for r in results], indent=2))
    else:
        for r in results:
            print_report(r)
        total = sum(len(r.findings) for r in results)
        crit = sum(1 for r in results for f in r.findings
                   if f.severity == "Critical")
        high = sum(1 for r in results for f in r.findings
                   if f.severity == "High")
        print(f"\nTotal: {len(results)} PCAPs, {total} findings "
              f"({crit} Critical, {high} High)")

    if any(f.severity == "Critical" for r in results for f in r.findings):
        return 2
    if any(f.severity == "High" for r in results for f in r.findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
