"""
DNS module: full record lookup via a minimal built-in DNS client.

Only the standard library is used -- no dnspython dependency. A/AAAA are
resolved through the system resolver (socket.getaddrinfo); everything else
(MX, NS, TXT, CAA, SOA, CNAME) goes out as a raw UDP query to config.DNS_SERVER,
since socket.getaddrinfo can't give us those record types.
"""
from __future__ import annotations

import socket
import struct

import config
from utils.colors import bold, cyan, err, info, ok, warn
from utils.helpers import ask, save_report, timestamp

_QTYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28, "CAA": 257}


def _build_query(name: str, qtype: int) -> bytes:
    header = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    question = b"".join(
        bytes([len(part)]) + part.encode("ascii") for part in name.rstrip(".").split(".")
    ) + b"\x00"
    question += struct.pack(">HH", qtype, 1)  # QCLASS=IN
    return header + question


def _read_name(data: bytes, offset: int) -> tuple[str, int]:
    labels, start_offset, jumped = [], offset, False
    while True:
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:  # compression pointer
            pointer = struct.unpack(">H", data[offset:offset + 2])[0] & 0x3FFF
            if not jumped:
                start_offset = offset + 2
            offset, jumped = pointer, True
            continue
        offset += 1
        labels.append(data[offset:offset + length].decode("ascii", errors="replace"))
        offset += length
    return ".".join(labels), (start_offset if jumped else offset)


def raw_query(name: str, rtype: str, server: str | None = None, timeout: float | None = None) -> list:
    """Resolve one record type via a direct UDP query. Returns [] on any failure."""
    qtype = _QTYPES.get(rtype.upper())
    if qtype is None:
        return []
    query = _build_query(name, qtype)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout or config.TIMEOUT)
            sock.sendto(query, (server or config.DNS_SERVER, 53))
            data, _ = sock.recvfrom(4096)
    except OSError:
        return []

    try:
        qdcount = struct.unpack(">H", data[4:6])[0]
        ancount = struct.unpack(">H", data[6:8])[0]
        offset = 12
        for _ in range(qdcount):
            _, offset = _read_name(data, offset)
            offset += 4  # QTYPE + QCLASS
        results = []
        for _ in range(ancount):
            _, offset = _read_name(data, offset)
            rtype_num, _rclass, _ttl, rdlength = struct.unpack(">HHIH", data[offset:offset + 10])
            offset += 10
            rdata = data[offset:offset + rdlength]
            if rtype_num == 1:  # A
                results.append(socket.inet_ntoa(rdata))
            elif rtype_num == 28:  # AAAA
                results.append(socket.inet_ntop(socket.AF_INET6, rdata))
            elif rtype_num == 15:  # MX
                pref = struct.unpack(">H", rdata[:2])[0]
                exch, _ = _read_name(data, offset + 2)
                results.append(f"{pref} {exch}")
            elif rtype_num in (2, 5):  # NS, CNAME
                target, _ = _read_name(data, offset)
                results.append(target)
            elif rtype_num == 16:  # TXT
                pos, chunks = 0, []
                while pos < len(rdata):
                    seg_len = rdata[pos]
                    chunks.append(rdata[pos + 1:pos + 1 + seg_len].decode("utf-8", errors="replace"))
                    pos += 1 + seg_len
                results.append("".join(chunks))
            elif rtype_num == 6:  # SOA
                mname, name_end = _read_name(data, offset)
                rname, rname_end = _read_name(data, name_end)
                serial = struct.unpack(">I", data[rname_end:rname_end + 4])[0]
                results.append(f"{mname} {rname} serial={serial}")
            elif rtype_num == 257:  # CAA
                flags = rdata[0]
                tag_len = rdata[1]
                tag = rdata[2:2 + tag_len].decode("ascii", errors="replace")
                value = rdata[2 + tag_len:].decode("ascii", errors="replace")
                results.append(f"{flags} {tag} {value}")
            offset += rdlength
        return results
    except (struct.error, IndexError, UnicodeDecodeError):
        return []


def lookup_all(domain: str) -> dict:
    """Resolve the common record set for `domain` in one call."""
    result = {}
    try:
        result["A"] = sorted({info[4][0] for info in socket.getaddrinfo(domain, None, socket.AF_INET)})
    except socket.gaierror:
        result["A"] = []
    try:
        result["AAAA"] = sorted({info[4][0] for info in socket.getaddrinfo(domain, None, socket.AF_INET6)})
    except socket.gaierror:
        result["AAAA"] = []
    for rtype in ("MX", "NS", "TXT", "CAA", "SOA"):
        result[rtype] = raw_query(domain, rtype)
    return result


def run(domain: str, export: str | None = None) -> dict:
    """CLI entry: look up every record type for `domain`, print, optionally export."""
    print(info(f"Querying DNS records for {domain} via {config.DNS_SERVER} ..."))
    records = lookup_all(domain)

    print(bold(f"\nDNS records: {domain}"))
    print("-" * 50)
    any_found = False
    for rtype in ("A", "AAAA", "MX", "NS", "TXT", "CAA", "SOA"):
        values = records.get(rtype) or []
        if values:
            any_found = True
            print(cyan(f"  {rtype:<5}"), ":", "; ".join(values))
    if not any_found:
        print(err("  No records found -- domain may not exist, or the resolver could not be reached."))

    report = {"generated_at": timestamp(), "domain": domain, **records}
    if export:
        path = save_report(report, f"dns_{domain}.{export}", export)
        print(ok(f"Saved to {path}"))
    return report


def interactive() -> None:
    domain = ask("Domain to look up: ")
    if not domain:
        print(warn("No domain entered."))
        return
    fmt = ask("Export report? (json/csv/txt/Enter = skip): ").lower()
    run(domain, export=fmt if fmt in ("json", "csv", "txt") else None)
