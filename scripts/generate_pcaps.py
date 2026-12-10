"""Packet generator: builds real .pcap files with scapy.

All traffic is generated in a lab. Hosts, IPs, domains and payloads are
invented; no production traffic is captured or replayed here. The .pcap
files themselves are real packet captures (libpcap format) produced by
scapy, so they open in Wireshark and parse with tshark/scapy.
"""

import os
import random
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "src"))

from scapy.all import (IP, TCP, UDP, ICMP, DNS, DNSQR, DNSRR, Raw, wrpcap)

from tlsutil import build_client_hello

BASE = int(time.mktime(time.strptime("2026-12-09 10:00:00", "%Y-%m-%d %H:%M:%S")))

WS1 = "10.0.0.20"      # workstation 1
WS2 = "10.0.0.21"      # workstation 2
SRV = "10.0.0.10"      # internal web server
DNS_SRV = "10.0.0.53"  # internal DNS resolver
ATTACKER = "203.0.113.45"
EXFIL_HOST = "198.51.100.77"

PCAP_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "pcaps")


def _stamp(pkts, start_offset=0.0, step=0.05):
    """Assign monotonically increasing timestamps starting at BASE."""
    t = BASE + start_offset
    for p in pkts:
        p.time = t
        t += step
    return pkts


def _tcp(src, dst, sport, dport, flags, payload=b"", seq=1000, ack=0):
    return IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags,
                                      seq=seq, ack=ack) / Raw(load=payload)


def _http_get(host, path="/"):
    return (f"GET {path} HTTP/1.1\r\nHost: {host}\r\n"
            f"User-Agent: Mozilla/5.0 (Lab)\r\nAccept: */*\r\n\r\n").encode()


def _http_post(host, path, body):
    return (f"POST {path} HTTP/1.1\r\nHost: {host}\r\n"
            f"Content-Type: application/octet-stream\r\n"
            f"Content-Length: {len(body)}\r\n\r\n").encode() + body


def _http_ok(body=b"OK"):
    return (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
            b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)


def _dns_query(src, dst, qname, qtype="A", sport=None):
    sport = sport or random.randint(40000, 60000)
    return IP(src=src, dst=dst) / UDP(sport=sport, dport=53) / \
        DNS(rd=1, qd=DNSQR(qname=qname, qtype=qtype))


def _dns_answer(src, dst, qname, qtype="A", rdata="93.184.216.34",
                sport=53, dport=None):
    dport = dport or random.randint(40000, 60000)
    return IP(src=src, dst=dst) / UDP(sport=sport, dport=dport) / \
        DNS(qr=1, qd=DNSQR(qname=qname, qtype=qtype),
            an=DNSRR(rrname=qname, type=qtype, rdata=rdata))


# ---------------------------------------------------------------- normal

def gen_normal():
    pkts = []
    t = 0.0
    # DNS + HTTP browsing from WS1
    for i, (domain, ip) in enumerate([
            ("example.com", "93.184.216.34"),
            ("www.example.com", "93.184.216.34"),
            ("mail.example.com", "93.184.216.34"),
            ("news.example.com", "93.184.216.34")]):
        q = _dns_query(WS1, DNS_SRV, domain)
        a = _dns_answer(DNS_SRV, WS1, domain, rdata=ip)
        pkts += [q, a]
        sport = 50000 + i
        syn = _tcp(WS1, ip, sport, 80, "S", seq=1000 + i)
        synack = _tcp(ip, WS1, 80, sport, "SA", seq=5000, ack=1001 + i)
        ack = _tcp(WS1, ip, sport, 80, "A", seq=1001 + i, ack=5001)
        get = _tcp(WS1, ip, sport, 80, "PA", payload=_http_get(domain),
                   seq=1001 + i, ack=5001)
        ok = _tcp(ip, WS1, 80, sport, "PA", payload=_http_ok(b"<html>hi</html>"),
                  seq=5001, ack=1001 + i + len(_http_get(domain)))
        fin = _tcp(WS1, ip, sport, 80, "FA", seq=1001 + i + len(_http_get(domain)),
                   ack=5001 + len(_http_ok(b"<html>hi</html>")))
        pkts += [syn, synack, ack, get, ok, fin]
    # TLS 1.2/1.3 sessions to well-known hosts
    for i, (sni, ver, ip) in enumerate([
            ("www.google.com", (3, 3), "142.250.80.78"),
            ("login.microsoftonline.com", (3, 4), "20.190.128.1")]):
        sport = 51000 + i
        hello = build_client_hello(ver, sni)
        pkts += [
            _tcp(WS1, ip, sport, 443, "S", seq=2000),
            _tcp(ip, WS1, 443, sport, "SA", seq=8000, ack=2001),
            _tcp(WS1, ip, sport, 443, "A", seq=2001, ack=8001),
            _tcp(WS1, ip, sport, 443, "PA", payload=hello, seq=2001, ack=8001),
            _tcp(ip, WS1, 443, sport, "PA",
                 payload=b"\x16\x03\x03\x00\x2e\x02\x00\x00\x2a\x03\x03" + bytes(40),
                 seq=8001, ack=2001 + len(hello)),
        ]
    # ICMP pings + a small internal file download (one small POST + GET)
    for i in range(6):
        pkts.append(IP(src=WS2, dst=SRV) / ICMP(type=8, id=1, seq=i) / Raw(load=b"ping"))
        pkts.append(IP(src=SRV, dst=WS2) / ICMP(type=0, id=1, seq=i) / Raw(load=b"ping"))
    pkts.append(_tcp(WS2, SRV, 52000, 80, "PA",
                     payload=_http_post("intranet.local", "/upload",
                                        b"small report"),
                     seq=3000, ack=9001))
    return _stamp(pkts, 0.0, 0.05)


# ---------------------------------------------------------------- port scan

def gen_port_scan():
    pkts = []
    ports = list(range(20, 62)) + [80, 443, 8080, 3306, 3389]
    for i, port in enumerate(ports):
        pkts.append(_tcp(ATTACKER, SRV, 40000 + i, port, "S", seq=1000 + i))
        pkts.append(_tcp(SRV, ATTACKER, port, 40000 + i, "RA",
                         seq=7000, ack=1001 + i))
    # a couple of open ports answer SYN-ACK (web + ssh)
    for port in (80, 443):
        pkts.append(_tcp(ATTACKER, SRV, 45000 + port, port, "S", seq=9000))
        pkts.append(_tcp(SRV, ATTACKER, port, 45000 + port, "SA",
                         seq=7000, ack=9001))
        pkts.append(_tcp(ATTACKER, SRV, 45000 + port, port, "R", seq=9001))
    return _stamp(pkts, 0.0, 0.02)


# ---------------------------------------------------------------- SYN flood

def gen_syn_flood():
    pkts = []
    rnd = random.Random(42)
    for i in range(320):
        src = f"203.0.113.{rnd.randint(2, 250)}"
        pkts.append(_tcp(src, SRV, rnd.randint(1024, 65535), 80, "S",
                         seq=rnd.randint(0, 2 ** 31)))
    # server manages a handful of SYN-ACKs; almost no handshakes complete
    for i in range(8):
        pkts.append(_tcp(SRV, f"203.0.113.{10 + i}", 80,
                         rnd.randint(1024, 65535), "SA", seq=7000, ack=1001))
    # a little legitimate traffic in the noise (2 completed flows)
    for i in range(2):
        sport = 53000 + i
        pkts += [_tcp(WS1, SRV, sport, 80, "S", seq=1000),
                 _tcp(SRV, WS1, 80, sport, "SA", seq=5000, ack=1001),
                 _tcp(WS1, SRV, sport, 80, "A", seq=1001, ack=5001)]
    return _stamp(pkts, 0.0, 0.03)


# ---------------------------------------------------------------- DNS tunneling

def gen_dns_tunneling():
    pkts = []
    rnd = random.Random(7)
    alphabet = "abcdefghijklmnopqrstuvwxyz234567"
    for i in range(90):
        # long base32-looking labels, 3 x 40-char labels per query
        labels = ["".join(rnd.choice(alphabet) for _ in range(40))
                  for _ in range(3)]
        qname = ".".join(labels) + ".tunnel.evil.example"
        q = _dns_query(WS1, "8.8.8.8", qname, qtype="TXT")
        a = _dns_answer("8.8.8.8", WS1, qname, qtype="TXT",
                        rdata="dGV4dC1yZXNwb25zZS1kYXRh")
        pkts += [q, a]
    # a few normal queries for contrast
    for domain in ("example.com", "www.example.com"):
        pkts.append(_dns_query(WS1, DNS_SRV, domain))
        pkts.append(_dns_answer(DNS_SRV, WS1, domain))
    return _stamp(pkts, 0.0, 0.05)


# ---------------------------------------------------------------- exfiltration

def gen_exfiltration():
    pkts = []
    rnd = random.Random(11)
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    # DNS exfiltration: 40 long-label queries
    for i in range(40):
        labels = ["".join(rnd.choice(alphabet) for _ in range(50))
                  for _ in range(2)]
        qname = ".".join(labels) + ".exfil.evil.example"
        pkts.append(_dns_query(WS2, "8.8.8.8", qname, qtype="A"))
        pkts.append(_dns_answer("8.8.8.8", WS2, qname, rdata="10.1.1.1"))
    # HTTP exfiltration: 12 POSTs of 5 KB each to an external host
    for i in range(12):
        sport = 54000 + i
        body = bytes(rnd.randint(0, 255) for _ in range(5000))
        pkts += [
            _tcp(WS2, EXFIL_HOST, sport, 80, "S", seq=1000),
            _tcp(EXFIL_HOST, WS2, 80, sport, "SA", seq=5000, ack=1001),
            _tcp(WS2, EXFIL_HOST, sport, 80, "A", seq=1001, ack=5001),
            _tcp(WS2, EXFIL_HOST, sport, 80, "PA",
                 payload=_http_post("upload.evil.example", "/collect", body),
                 seq=1001, ack=5001),
            _tcp(EXFIL_HOST, WS2, 80, sport, "PA", payload=_http_ok(b"ok"),
                 seq=5001, ack=1001 + len(_http_post("upload.evil.example", "/collect", body))),
        ]
    return _stamp(pkts, 0.0, 0.05)


# ---------------------------------------------------------------- suspicious TLS

def gen_suspicious_tls():
    pkts = []
    cases = [
        # (sni, version, dst ip) — old TLS, IP-literal SNI, shady TLD
        (None, (3, 1), "185.220.101.5"),                 # TLS 1.0, no SNI
        ("c2-node-77.xyz", (3, 1), "185.220.101.5"),     # TLS 1.0 + .xyz
        ("198.51.100.99", (3, 3), "198.51.100.99"),      # SNI is an IP literal
        ("update-secure-portal.top", (3, 2), "91.198.5.10"),  # TLS 1.1 + .top
        ("cdn-mirror-09.pw", (3, 3), "45.155.204.9"),    # .pw TLD
    ]
    for i, (sni, ver, ip) in enumerate(cases):
        sport = 55000 + i
        hello = build_client_hello(ver, sni)
        pkts += [
            _tcp(WS1, ip, sport, 443, "S", seq=2000),
            _tcp(ip, WS1, 443, sport, "SA", seq=8000, ack=2001),
            _tcp(WS1, ip, sport, 443, "A", seq=2001, ack=8001),
            _tcp(WS1, ip, sport, 443, "PA", payload=hello, seq=2001, ack=8001),
        ]
    # one normal TLS 1.3 session for contrast
    hello = build_client_hello((3, 4), "www.example.com")
    pkts += [
        _tcp(WS1, "93.184.216.34", 55100, 443, "S", seq=2000),
        _tcp("93.184.216.34", WS1, 443, 55100, "SA", seq=8000, ack=2001),
        _tcp(WS1, "93.184.216.34", 55100, 443, "A", seq=2001, ack=8001),
        _tcp(WS1, "93.184.216.34", 55100, 443, "PA", payload=hello,
             seq=2001, ack=8001),
    ]
    return _stamp(pkts, 0.0, 0.05)


GENERATORS = {
    "normal_traffic": gen_normal,
    "port_scan": gen_port_scan,
    "syn_flood": gen_syn_flood,
    "dns_tunneling": gen_dns_tunneling,
    "data_exfiltration": gen_exfiltration,
    "suspicious_tls": gen_suspicious_tls,
}


def main():
    os.makedirs(PCAP_DIR, exist_ok=True)
    for name, fn in GENERATORS.items():
        pkts = fn()
        path = os.path.join(PCAP_DIR, f"{name}.pcap")
        wrpcap(path, pkts)
        print(f"{name}.pcap: {len(pkts)} packets -> {path}")


if __name__ == "__main__":
    main()
