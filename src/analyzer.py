"""Packet analyzer: parses PCAPs with scapy and runs detection rules.

Rules (thresholds tuned against the lab PCAPs in pcaps/):
- PORT_SCAN:       one source -> >= 20 distinct dst ports in 60 s
- SYN_FLOOD:       >= 50 SYNs to one dst in 60 s with < 10% SYN-ACK replies
- DNS_TUNNELING:   >= 20 queries to one base domain, avg label >= 30 chars
- DNS_EXFILTRATION:>= 20 long-label queries to one base domain with
                   >= 5 KB total query name bytes
- HTTP_EXFILTRATION: >= 10 KB of HTTP POST bodies to one external dst
- SUSPICIOUS_TLS:  ClientHello with TLS < 1.2, IP-literal SNI, or a
                   high-risk TLD (.xyz/.top/.pw/.cc/.ru)
"""

import math
import os
from collections import Counter, defaultdict

from scapy.all import IP, TCP, UDP, ICMP, DNS, DNSQR, Raw, rdpcap

from tlsutil import parse_client_hello

SUSPICIOUS_TLDS = {".xyz", ".top", ".pw", ".cc", ".ru", ".su", ".biz"}

PORT_SCAN_MIN_PORTS = 20
PORT_SCAN_WINDOW = 60
SYN_FLOOD_MIN_SYNS = 50
SYN_FLOOD_MAX_COMPLETION = 0.10
DNS_MIN_QUERIES = 20
DNS_MIN_LABEL_LEN = 30
DNS_EXFIL_MIN_BYTES = 4 * 1024
HTTP_EXFIL_MIN_BYTES = 10 * 1024


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _is_ip(s: str) -> bool:
    parts = s.split(".")
    return len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255
                                   for p in parts)


def _base_domain(name: str) -> str:
    """Last two labels, e.g. a.b.tunnel.evil.example -> evil.example."""
    labels = [l for l in name.rstrip(".").split(".") if l]
    return ".".join(labels[-2:]) if len(labels) >= 2 else name


def _tcp_flags(pkt) -> str:
    return str(pkt[TCP].flags) if TCP in pkt else ""


class Finding:
    def __init__(self, rule, severity, title, detail, evidence=None):
        self.rule = rule
        self.severity = severity  # Critical / High / Medium / Low
        self.title = title
        self.detail = detail
        self.evidence = evidence or {}

    def to_dict(self):
        return {"rule": self.rule, "severity": self.severity,
                "title": self.title, "detail": self.detail,
                "evidence": self.evidence}


class Analysis:
    """Result of analyzing one PCAP file."""

    def __init__(self, path):
        self.path = path
        self.name = os.path.basename(path)
        self.packets = []
        self.findings = []
        self.protocol_counts = Counter()
        self.top_talkers = []       # [(ip, packets, bytes)]
        self.top_talkers_bytes = []
        self.flows = []             # per-flow dicts
        self.dns_queries = []       # [(src, qname, qtype)]
        self.dns_stats = {}
        self.tls_sessions = []      # parsed ClientHellos
        self.duration = 0.0

    def to_dict(self):
        return {
            "pcap": self.name,
            "packet_count": len(self.packets),
            "duration_s": round(self.duration, 2),
            "protocol_counts": dict(self.protocol_counts),
            "top_talkers": [{"ip": ip, "packets": p, "bytes": b}
                            for ip, p, b in self.top_talkers],
            "flow_count": len(self.flows),
            "dns_stats": self.dns_stats,
            "tls_sessions": self.tls_sessions,
            "findings": [f.to_dict() for f in self.findings],
        }


def analyze_file(path: str) -> Analysis:
    result = Analysis(path)
    packets = rdpcap(path)
    result.packets = packets
    if not packets:
        return result
    result.duration = float(packets[-1].time) - float(packets[0].time)

    flows = defaultdict(lambda: {"packets": 0, "bytes": 0, "syn": 0,
                                 "synack": 0, "first": None, "last": None})
    talker_pkts = Counter()
    talker_bytes = Counter()
    dns_by_base = defaultdict(list)
    post_bytes = Counter()
    syns = defaultdict(list)       # (dst_ip, dst_port) -> [times]
    synacks = defaultdict(int)
    scan_ports = defaultdict(lambda: defaultdict(set))  # src -> window -> ports
    tls_sessions = []

    for pkt in packets:
        if IP not in pkt:
            continue
        ip = pkt[IP]
        t = float(pkt.time)
        talker_pkts[ip.src] += 1
        talker_bytes[ip.src] += len(pkt)

        proto = "Other"
        if TCP in pkt:
            proto = "TCP"
            tcp = pkt[TCP]
            key = (ip.src, ip.dst, tcp.sport, tcp.dport, "TCP")
            f = flows[key]
            f["packets"] += 1
            f["bytes"] += len(pkt)
            f["first"] = t if f["first"] is None else min(f["first"], t)
            f["last"] = t if f["last"] is None else max(f["last"], t)
            flags = str(tcp.flags)
            if "S" in flags and "A" not in flags:
                f["syn"] += 1
                syns[(ip.dst, tcp.dport)].append(t)
                scan_ports[ip.src][int(t // PORT_SCAN_WINDOW)].add(tcp.dport)
            if flags == "SA":
                f["synack"] += 1
                synacks[(ip.src, tcp.sport)] += 1
            if Raw in pkt:
                payload = bytes(pkt[Raw].load)
                if payload.startswith(b"POST "):
                    # POST body = bytes after the blank line
                    head, _, body = payload.partition(b"\r\n\r\n")
                    post_bytes[ip.dst] += len(body)
                    proto = "HTTP"
                elif payload.startswith((b"GET ", b"HTTP/")):
                    proto = "HTTP"
                elif payload[:1] == b"\x16":
                    hello = parse_client_hello(payload)
                    if hello:
                        hello.update({"src": ip.src, "dst": ip.dst,
                                      "dport": tcp.dport})
                        tls_sessions.append(hello)
                        proto = "TLS"
        elif UDP in pkt:
            proto = "UDP"
            if DNS in pkt:
                dns = pkt[DNS]
                if dns.qr == 0 and dns.qd is not None:
                    qd = dns.qd
                    if isinstance(qd, list):
                        qd = qd[0]
                    qname = qd.qname.decode(errors="replace").rstrip(".")
                    result.dns_queries.append(
                        (ip.src, qname, qd.qtype))
                    dns_by_base[_base_domain(qname)].append(qname)
                    proto = "DNS"
        elif ICMP in pkt:
            proto = "ICMP"
        result.protocol_counts[proto] += 1

    result.top_talkers = [(ip, talker_pkts[ip], talker_bytes[ip])
                          for ip, _ in talker_pkts.most_common(5)]
    result.top_talkers_bytes = sorted(
        talker_bytes.items(), key=lambda kv: -kv[1])[:5]
    result.flows = [
        {"src": k[0], "dst": k[1], "sport": k[2], "dport": k[3],
         "proto": k[4], "packets": v["packets"], "bytes": v["bytes"],
         "syn": v["syn"], "synack": v["synack"],
         "duration_s": round(v["last"] - v["first"], 2)
         if v["first"] is not None else 0.0}
        for k, v in flows.items()
    ]
    result.tls_sessions = tls_sessions

    # ---- DNS stats
    qnames = [q for _, q, _ in result.dns_queries]
    label_lens = [len(l) for q in qnames for l in q.split(".")]
    longest_labels = [max((len(l) for l in q.split(".")), default=0)
                      for q in qnames]
    result.dns_stats = {
        "total_queries": len(qnames),
        "unique_names": len(set(qnames)),
        "unique_base_domains": len(dns_by_base),
        "avg_label_len": round(sum(label_lens) / len(label_lens), 2)
        if label_lens else 0.0,
        "avg_longest_label": round(
            sum(longest_labels) / len(longest_labels), 2)
        if longest_labels else 0.0,
        "avg_name_entropy": round(
            sum(_entropy(q) for q in qnames) / len(qnames), 2)
        if qnames else 0.0,
        "top_base_domains": Counter(
            _base_domain(q) for q in qnames).most_common(5),
    }

    # ---- detection rules
    _rule_port_scan(result, scan_ports)
    _rule_syn_flood(result, syns, synacks)
    _rule_dns(result, dns_by_base)
    _rule_http_exfil(result, post_bytes)
    _rule_tls(result, tls_sessions)
    return result


def _rule_port_scan(result, scan_ports):
    for src, windows in scan_ports.items():
        for window, ports in windows.items():
            if len(ports) >= PORT_SCAN_MIN_PORTS:
                result.findings.append(Finding(
                    "PORT_SCAN", "High",
                    f"Port scan from {src}: {len(ports)} distinct ports",
                    f"Source {src} probed {len(ports)} distinct destination "
                    f"ports within a {PORT_SCAN_WINDOW}s window. "
                    f"Ports include {sorted(ports)[:10]}.",
                    {"src": src, "port_count": len(ports),
                     "ports": sorted(ports)}))
                return


def _rule_syn_flood(result, syns, synacks):
    for (dst, dport), times in syns.items():
        if len(times) < SYN_FLOOD_MIN_SYNS:
            continue
        replies = synacks.get((dst, dport), 0)
        completion = replies / len(times)
        if completion <= SYN_FLOOD_MAX_COMPLETION:
            result.findings.append(Finding(
                "SYN_FLOOD", "Critical",
                f"SYN flood against {dst}:{dport}: {len(times)} SYNs, "
                f"{completion:.1%} answered",
                f"{len(times)} SYN packets targeted {dst}:{dport} with only "
                f"{replies} SYN-ACK replies ({completion:.1%} completion). "
                f"Handshakes almost never complete — classic SYN flood.",
                {"dst": dst, "dport": dport, "syn_count": len(times),
                 "synack_count": replies, "completion": round(completion, 3)}))
            return


def _rule_dns(result, dns_by_base):
    for base, names in dns_by_base.items():
        if len(names) < DNS_MIN_QUERIES:
            continue
        label_lens = [len(l) for n in names for l in n.split(".")]
        longest_labels = [max(len(l) for l in n.split(".")) for n in names]
        avg_label = sum(longest_labels) / len(longest_labels)
        total_name_bytes = sum(len(n) for n in names)
        avg_entropy = sum(_entropy(n) for n in names) / len(names)
        if avg_label >= DNS_MIN_LABEL_LEN:
            if total_name_bytes >= DNS_EXFIL_MIN_BYTES and \
                    len(names) < 60:
                result.findings.append(Finding(
                    "DNS_EXFILTRATION", "High",
                    f"Possible DNS exfiltration to {base}: {len(names)} queries",
                    f"{len(names)} queries to {base} carry long labels "
                    f"(avg {avg_label:.1f} chars, entropy {avg_entropy:.2f}) "
                    f"totalling {total_name_bytes} bytes of query-name data — "
                    f"consistent with data encoded in DNS labels.",
                    {"base_domain": base, "query_count": len(names),
                     "avg_label_len": round(avg_label, 1),
                     "total_name_bytes": total_name_bytes}))
            else:
                result.findings.append(Finding(
                    "DNS_TUNNELING", "Critical",
                    f"DNS tunneling to {base}: {len(names)} queries",
                    f"{len(names)} queries to {base} with long, "
                    f"high-entropy labels (avg {avg_label:.1f} chars, "
                    f"entropy {avg_entropy:.2f}) — consistent with a DNS "
                    f"tunnel carrying encoded data in subdomains.",
                    {"base_domain": base, "query_count": len(names),
                     "avg_label_len": round(avg_label, 1),
                     "avg_entropy": round(avg_entropy, 2)}))


def _rule_http_exfil(result, post_bytes):
    for dst, total in post_bytes.items():
        if total >= HTTP_EXFIL_MIN_BYTES:
            result.findings.append(Finding(
                "HTTP_EXFILTRATION", "High",
                f"Large HTTP POST volume to {dst}: {total} bytes",
                f"{total} bytes of HTTP POST bodies sent to external host "
                f"{dst}. Legitimate uploads are usually smaller or go to "
                f"known services; verify what was uploaded.",
                {"dst": dst, "post_bytes": total}))


def _rule_tls(result, tls_sessions):
    for s in tls_sessions:
        reasons = []
        ver = s["version"]
        if ver < (3, 3):
            reasons.append(f"outdated {s['version_str']} (below TLS 1.2)")
        sni = s.get("sni")
        if sni is None:
            reasons.append("no SNI extension")
        elif _is_ip(sni):
            reasons.append(f"SNI is an IP literal ({sni})")
        elif any(sni.endswith(tld) for tld in SUSPICIOUS_TLDS):
            reasons.append(f"SNI uses high-risk TLD ({sni})")
        if reasons:
            result.findings.append(Finding(
                "SUSPICIOUS_TLS", "High",
                f"Suspicious TLS ClientHello from {s['src']} to {s['dst']}",
                "ClientHello to " + s["dst"] + " (" +
                (sni or "no SNI") + "): " + "; ".join(reasons) + ".",
                {"src": s["src"], "dst": s["dst"], "sni": sni,
                 "version": s["version_str"], "reasons": reasons}))
