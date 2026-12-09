"""
IP module: reverse DNS, geolocation/ASN lookup, and private/reserved-range
detection. Uses ip-api.com's free, no-API-key endpoint for geolocation --
the same public service many OSINT tools use for this.
"""
from __future__ import annotations

import ipaddress
import json
import socket

from utils.colors import bold, cyan, info, ok, warn
from utils.helpers import http_get, is_valid_ip, save_report, timestamp


def reverse_dns(ip: str, timeout: float = 5) -> str | None:
    socket.setdefaulttimeout(timeout)
    try:
        hostname, _aliases, _addrs = socket.gethostbyaddr(ip)
        return hostname
    except (socket.herror, socket.gaierror, OSError):
        return None
    finally:
        socket.setdefaulttimeout(None)


def classify_ip(ip: str) -> dict:
    addr = ipaddress.ip_address(ip)
    return {
        "version": addr.version,
        "is_private": addr.is_private,
        "is_loopback": addr.is_loopback,
        "is_multicast": addr.is_multicast,
        "is_reserved": addr.is_reserved,
        "is_link_local": addr.is_link_local,
    }


def geolocate(ip: str) -> dict | None:
    """Free, keyless geolocation/ASN lookup via ip-api.com. Returns None on failure
    or when the IP is private (ip-api can't -- and shouldn't -- resolve those)."""
    fields = "status,message,country,regionName,city,isp,org,as,lat,lon,query"
    status, _headers, body, _cookies = http_get(f"http://ip-api.com/json/{ip}?fields={fields}", timeout=6)
    if status != 200 or not body:
        return None
    try:
        data = json.loads(body.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        return None
    if data.get("status") != "success":
        return None
    return {
        "country": data.get("country"),
        "region": data.get("regionName"),
        "city": data.get("city"),
        "isp": data.get("isp"),
        "org": data.get("org"),
        "asn": data.get("as"),
        "lat": data.get("lat"),
        "lon": data.get("lon"),
    }


def gather(ip: str) -> dict:
    report = {"ip": ip, "generated_at": timestamp(), **classify_ip(ip)}
    report["reverse_dns"] = reverse_dns(ip)
    if not report["is_private"]:
        report["geolocation"] = geolocate(ip)
    else:
        report["geolocation"] = None
        report["note"] = "Private/internal address -- geolocation is meaningless for these."
    return report


def run(ip: str, export: str | None = None) -> dict:
    print(info(f"Looking up {ip} ..."))
    report = gather(ip)

    print(bold(f"\nIP report: {ip}"))
    print("-" * 45)
    print(f"  IP version      : {report['version']}")
    print(f"  Private/internal: {'yes' if report['is_private'] else 'no'}")
    print(f"  Reverse DNS     : {report['reverse_dns'] or '(none)'}")

    geo = report.get("geolocation")
    if geo:
        print(cyan("  Geolocation / ASN:"))
        print(f"    Location : {geo.get('city')}, {geo.get('region')}, {geo.get('country')}")
        print(f"    ISP      : {geo.get('isp')}")
        print(f"    Org      : {geo.get('org')}")
        print(f"    ASN      : {geo.get('asn')}")
    elif report.get("note"):
        print(warn(f"  {report['note']}"))
    else:
        print(warn("  Geolocation lookup failed (network issue or rate-limited)."))

    if export:
        path = save_report(report, f"ip_{ip}.{export}", export)
        print(ok(f"\nSaved to {path}"))
    return report


def interactive() -> None:
    from utils.helpers import ask
    raw = ask("IP address: ")
    if not raw:
        print(warn("No IP entered."))
        return
    if not is_valid_ip(raw):
        print(warn(f"'{raw}' is not a valid IP address."))
        return
    fmt = ask("Export report? (json/csv/txt/Enter = skip): ").lower()
    run(raw, export=fmt if fmt in ("json", "csv", "txt") else None)
