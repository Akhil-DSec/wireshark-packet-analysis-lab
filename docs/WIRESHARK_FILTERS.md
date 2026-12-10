# Wireshark display filters & tshark commands

Every finding in this lab has a matching Wireshark display filter and
a `tshark` command that reproduces it from the command line. The PCAPs
open directly in Wireshark on any PC — no extra setup. The `tshark`
commands below were run against the PCAPs in this repo; see
"Verified tshark output" at the end.

Lab network (all synthetic): workstations `10.0.0.20` / `10.0.0.21`,
internal server `10.0.0.10`, internal DNS `10.0.0.53`, attacker
`203.0.113.45`, exfil host `198.51.100.77`.

## 1. Port scan — `pcaps/port_scan.pcap`

**What to look for:** one source (`203.0.113.45`) sending SYN packets
to many different destination ports on `10.0.0.10`, most answered with
RST (closed ports).

Wireshark display filters:

```
# all SYNs with no ACK (connection attempts)
tcp.flags.syn == 1 && tcp.flags.ack == 0
# SYNs from the scanner only
ip.src == 203.0.113.45 && tcp.flags.syn == 1 && tcp.flags.ack == 0
# RST replies (closed ports)
tcp.flags.reset == 1
```

tshark:

```bash
# count distinct destination ports probed by the scanner
tshark -r pcaps/port_scan.pcap -Y "ip.src==203.0.113.45 && tcp.flags.syn==1 && tcp.flags.ack==0" \
  -T fields -e tcp.dstport | sort -n | uniq | wc -l
# expected: 47

# RST replies per port
tshark -r pcaps/port_scan.pcap -Y "tcp.flags.reset==1" -T fields -e tcp.srcport | sort | uniq -c | head
```

## 2. SYN flood — `pcaps/syn_flood.pcap`

**What to look for:** hundreds of SYNs to `10.0.0.10:80` from many
spoofed sources, almost no SYN-ACK replies, almost no completed
handshakes.

Wireshark display filters:

```
# SYNs to the victim
ip.dst == 10.0.0.10 && tcp.dstport == 80 && tcp.flags.syn == 1 && tcp.flags.ack == 0
# SYN-ACK replies from the victim (few)
ip.src == 10.0.0.10 && tcp.flags.syn == 1 && tcp.flags.ack == 1
# completed handshakes (ACK after SYN-ACK) — nearly absent
tcp.flags.ack == 1 && tcp.flags.syn == 0
```

tshark:

```bash
# SYN count vs SYN-ACK count
tshark -r pcaps/syn_flood.pcap -Y "tcp.flags.syn==1 && tcp.flags.ack==0 && ip.dst==10.0.0.10" | wc -l
# expected: 322
tshark -r pcaps/syn_flood.pcap -Y "tcp.flags.syn==1 && tcp.flags.ack==1 && ip.src==10.0.0.10" | wc -l
# expected: 10  (3.1% completion)
```

## 3. DNS tunneling — `pcaps/dns_tunneling.pcap`

**What to look for:** 90 TXT queries to `tunnel.evil.example` with
long, high-entropy base32-looking labels (3 × 40 chars per query).

Wireshark display filters:

```
# DNS queries to the tunnel domain
dns.qry.name contains "tunnel.evil.example"
# TXT queries only
dns.qry.type == 16
# long query names (Wireshark: filter on the query name length via frame length is approximate;
# use tshark for exact length checks)
dns && frame.len > 150
```

tshark:

```bash
# list query names
tshark -r pcaps/dns_tunneling.pcap -Y "dns.flags.response==0" -T fields -e dns.qry.name | head -3
# count queries to the tunnel domain (responses carry the query name too,
# so restrict to requests with dns.flags.response==0)
tshark -r pcaps/dns_tunneling.pcap -Y "dns.flags.response==0 && dns.qry.name contains \"tunnel.evil.example\"" | wc -l
# expected: 90
# average query-name length
tshark -r pcaps/dns_tunneling.pcap -Y "dns.flags.response==0" -T fields -e dns.qry.name \
  | awk '{ s+=length($0); n++ } END { print s/n }'
# expected: ~140
```

## 4. Data exfiltration — `pcaps/data_exfiltration.pcap`

**What to look for:** 40 long-label DNS queries to `exfil.evil.example`
plus 12 HTTP POSTs of 5 KB each to external host `198.51.100.77`.

Wireshark display filters:

```
# DNS exfiltration queries
dns.qry.name contains "exfil.evil.example"
# HTTP POSTs to the exfil host
http.request.method == "POST" && ip.dst == 198.51.100.77
# all HTTP POSTs
http.request.method == "POST"
```

tshark:

```bash
# POST count and total POST body bytes (Content-Length values)
tshark -r pcaps/data_exfiltration.pcap -Y "http.request.method==\"POST\"" \
  -T fields -e http.content_length | awk '{ s+=$1; n++ } END { print n " POSTs, " s " bytes" }'
# expected: 12 POSTs, 60000 bytes
tshark -r pcaps/data_exfiltration.pcap -Y "dns.flags.response==0 && dns.qry.name contains \"exfil.evil.example\"" | wc -l
# expected: 40
```

## 5. Suspicious TLS — `pcaps/suspicious_tls.pcap`

**What to look for:** ClientHellos with TLS 1.0/1.1, no SNI, an
IP-literal SNI, and high-risk TLDs (`.xyz`, `.top`, `.pw`).

Wireshark display filters:

```
# all TLS ClientHellos
tls.handshake.type == 1
# old TLS versions (1.0 = 0x0301, 1.1 = 0x0302)
tls.handshake.version == 0x0301 || tls.handshake.version == 0x0302
# ClientHellos without SNI (compare against the full ClientHello count)
tls.handshake.extensions_server_name == ""
# SNI on a high-risk TLD
tls.handshake.extensions_server_name contains ".xyz"
tls.handshake.extensions_server_name contains ".top"
tls.handshake.extensions_server_name contains ".pw"
```

tshark:

```bash
# ClientHello count and versions
tshark -r pcaps/suspicious_tls.pcap -Y "tls.handshake.type==1" \
  -T fields -e tls.handshake.version -e tls.handshake.extensions_server_name
# expected: 6 ClientHellos; versions 0x0301, 0x0301, 0x0303, 0x0302, 0x0303, 0x0304
```

## 6. Normal traffic — `pcaps/normal_traffic.pcap`

**What to look for:** short DNS names, TLS 1.2/1.3 with normal SNIs,
completed handshakes, small POSTs. None of the filters above should
match anything suspicious here.

```
# confirm no old TLS
tls.handshake.version == 0x0301 || tls.handshake.version == 0x0302
# expected: 0 packets
# confirm all SYNs get SYN-ACKs (compare counts)
tcp.flags.syn == 1 && tcp.flags.ack == 0
tcp.flags.syn == 1 && tcp.flags.ack == 1
```

## Verified tshark output

TShark (Wireshark) 4.2.2, run on this VM 2026-12-09 against the PCAPs
in this repo. All "expected" values in the sections above were confirmed.

```
$ tshark -r pcaps/port_scan.pcap -Y "ip.src==203.0.113.45 && tcp.flags.syn==1 && tcp.flags.ack==0" \
    -T fields -e tcp.dstport | sort -n | uniq | wc -l
47

$ tshark -r pcaps/syn_flood.pcap -Y "tcp.flags.syn==1 && tcp.flags.ack==0 && ip.dst==10.0.0.10" | wc -l
322
$ tshark -r pcaps/syn_flood.pcap -Y "tcp.flags.syn==1 && tcp.flags.ack==1 && ip.src==10.0.0.10" | wc -l
10

$ tshark -r pcaps/dns_tunneling.pcap -Y "dns.flags.response==0" -T fields -e dns.qry.name | head -3
ujzdegxdncf32epf3dhodzdocis2jhtlgmxgedn7.3u55xtplpft7v4seh2kvj72ceuvw75efr6edt4sy.wb5wkh7dnsipzz7fk4zri3r2wyojfljooa7lqsaj.tunnel.evil.example
2xuid5zzzzg6zdmen4khvdgajgxbenyjqwx6hh75.66tfjgvq6kbnxjbtfqxkwovompzom7wbbr6qmw4w.xfogo6mvn6a6wfhym6l3vfz5zfkkibj5j6wjibag.tunnel.evil.example
i3mnbqnspuq2idw52ijb4lajlj6hdu6gdpmrcg4b.e4umr46pqm4i2hz4uep3enthjxjqi5ogz7kok3zv.2mwufxbv54byvsehogfqrclri3qzj7ufrdl3erbf.tunnel.evil.example
$ tshark -r pcaps/dns_tunneling.pcap -Y "dns.flags.response==0" -T fields -e dns.qry.name \
    | awk '{ s+=length($0); n++ } END { print s/n }'
139.196

$ tshark -r pcaps/data_exfiltration.pcap -Y "http.request.method==\"POST\"" \
    -T fields -e http.content_length | awk '{ s+=$1; n++ } END { print n " POSTs, " s " bytes" }'
12 POSTs, 60000 bytes

$ tshark -r pcaps/suspicious_tls.pcap -Y "tls.handshake.type==1" \
    -T fields -e tls.handshake.version -e tls.handshake.extensions_server_name
0x0301
0x0301	c2-node-77.xyz
0x0303	198.51.100.99
0x0302	update-secure-portal.top
0x0303	cdn-mirror-09.pw
0x0304	www.example.com

$ tshark -r pcaps/normal_traffic.pcap -Y "tls.handshake.version==0x0301 || tls.handshake.version==0x0302" | wc -l
0
```

Note: a plain `dns.qry.name contains ...` filter matches responses as
well as queries (responses carry the query name), so the count commands
above add `dns.flags.response==0`. Without it, the tunneling count is
180 and the exfiltration count is 80 — double the query counts.
