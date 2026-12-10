"""Minimal TLS ClientHello builder / parser (raw bytes).

Scapy ships a TLS layer, but a hand-built ClientHello keeps the lab
PCAPs deterministic and easy to parse without a full TLS stack. The
bytes produced here are a structurally valid TLS record + handshake
message, so Wireshark dissects them as a ClientHello.
"""

import struct


def build_client_hello(version: tuple, sni: str | None = None,
                       cipher_suites: list[int] | None = None) -> bytes:
    """Build a TLS ClientHello record.

    version: (major, minor) e.g. (3, 3) = TLS 1.2, (3, 1) = TLS 1.0.
    sni: Server Name Indication hostname, or None for no SNI extension.
    """
    if cipher_suites is None:
        cipher_suites = [0x1301, 0x1302, 0x1303, 0xC02F, 0xC030, 0x009C]

    body = struct.pack(">BB", *version)
    body += bytes(range(32))  # deterministic "random" (lab traffic)
    body += b"\x00"  # session id length 0

    cs = b"".join(struct.pack(">H", c) for c in cipher_suites)
    body += struct.pack(">H", len(cs)) + cs
    body += b"\x01\x00"  # compression methods: length 1, null

    extensions = b""
    if sni is not None:
        name = sni.encode()
        server_name = b"\x00" + struct.pack(">H", len(name)) + name
        sni_ext = struct.pack(">HHH", 0x0000, len(server_name) + 2,
                              len(server_name)) + server_name
        extensions += sni_ext
    # supported_versions extension (0x002b)
    sv = struct.pack(">B", 2) + struct.pack(">BB", *version)
    extensions += struct.pack(">HH", 0x002B, len(sv)) + sv

    body += struct.pack(">H", len(extensions)) + extensions

    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    record = b"\x16" + struct.pack(">BBH", *version, len(handshake)) + handshake
    return record


def parse_client_hello(payload: bytes) -> dict | None:
    """Parse a TLS ClientHello record. Returns None if not a ClientHello."""
    try:
        if len(payload) < 6 or payload[0] != 0x16:
            return None
        rec_ver = (payload[1], payload[2])
        rec_len = struct.unpack(">H", payload[3:5])[0]
        hs = payload[5:5 + rec_len]
        if len(hs) < 4 or hs[0] != 0x01:
            return None
        hs_len = int.from_bytes(hs[1:4], "big")
        body = hs[4:4 + hs_len]
        if len(body) < 34:
            return None
        version = (body[0], body[1])
        pos = 34  # after version(2) + random(32)
        sess_len = body[pos]
        pos += 1 + sess_len
        cs_len = struct.unpack(">H", body[pos:pos + 2])[0]
        pos += 2
        suites = [struct.unpack(">H", body[pos + i:pos + i + 2])[0]
                  for i in range(0, cs_len, 2)]
        pos += cs_len
        comp_len = body[pos]
        pos += 1 + comp_len
        sni = None
        if pos + 2 <= len(body):
            ext_len = struct.unpack(">H", body[pos:pos + 2])[0]
            pos += 2
            ext_end = min(pos + ext_len, len(body))
            while pos + 4 <= ext_end:
                ext_type, elen = struct.unpack(">HH", body[pos:pos + 4])
                pos += 4
                ext = body[pos:pos + elen]
                if ext_type == 0x0000 and len(ext) >= 5:
                    list_len = struct.unpack(">H", ext[0:2])[0]
                    if len(ext) >= 2 + list_len and ext[2] == 0:
                        name_len = struct.unpack(">H", ext[3:5])[0]
                        sni = ext[5:5 + name_len].decode(errors="replace")
                pos += elen
        return {
            "record_version": rec_ver,
            "version": version,
            "version_str": {(3, 1): "TLS 1.0", (3, 2): "TLS 1.1",
                            (3, 3): "TLS 1.2", (3, 4): "TLS 1.3"}.get(
                version, f"TLS {version[0]}.{version[1]}"),
            "sni": sni,
            "cipher_suites": suites,
        }
    except Exception:
        return None
