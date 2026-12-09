"""
Domain module: WHOIS registration data, certificate-transparency subdomain
discovery, HTTP security-header grading, security.txt, and a Wappalyzer-style
technology fingerprint -- all from public, read-only sources.

Scope: everything here is published by the domain owner or visible to any
visitor (WHOIS registry data, DNS-backed TLS certs, HTTP responses, page
source). Use only on domains you own or are authorized to assess.
"""
from __future__ import annotations

import json
import re
import socket

import config
from modules import dns as dns_module
from utils.colors import bold, cyan, info, ok, warn
from utils.helpers import clean_domain, http_get, is_valid_domain, save_report, timestamp

# ---------- WHOIS (raw socket client, no python-whois dependency) ----------

_WHOIS_REFERRAL_RE = re.compile(r"whois:\s*(\S+)", re.I)

_WHOIS_FIELDS = {
    "registrar": r"Registrar:\s*(.+)",
    "creation_date": r"Creation Date:\s*(.+)",
    "updated_date": r"Updated Date:\s*(.+)",
    "expiry_date": r"Registr(?:y|ar) Expiry Date:\s*(.+)",
    "domain_status": r"Domain Status:\s*(.+)",
    "dnssec": r"DNSSEC:\s*(.+)",
    "name_servers": r"Name Server:\s*(.+)",
}


def _whois_query(server: str, query: str, timeout: float) -> str:
    try:
        with socket.create_connection((server, 43), timeout=timeout) as sock:
            sock.sendall((query + "\r\n").encode("utf-8", errors="ignore"))
            chunks = []
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
        return b"".join(chunks).decode("utf-8", errors="replace")
    except OSError:
        return ""


def whois_lookup(domain: str, timeout: float | None = None) -> dict:
    """
    Looks up WHOIS data via a two-hop query: ask IANA which registry runs
    this TLD, then ask that registry about the domain itself. Returns a
    dict with parsed common fields plus the raw text (truncated).
    """
    timeout = timeout or config.WHOIS_TIMEOUT
    tld = domain.rsplit(".", 1)[-1]
    iana_text = _whois_query(config.WHOIS_IANA_SERVER, tld, timeout)
    referral_match = _WHOIS_REFERRAL_RE.search(iana_text)

    raw_text = iana_text
    if referral_match:
        referral_server = referral_match.group(1).strip()
        registry_text = _whois_query(referral_server, domain, timeout)
        if registry_text.strip():
            raw_text = registry_text

    parsed = {}
    for key, pattern in _WHOIS_FIELDS.items():
        matches = re.findall(pattern, raw_text, re.I)
        if not matches:
            continue
        if key == "name_servers":
            parsed[key] = sorted({m.strip().lower() for m in matches})
        else:
            parsed[key] = matches[0].strip()

    return {"raw": raw_text[:4000], "parsed": parsed}


# ---------- Certificate-transparency subdomain discovery ----------

def ct_subdomains(domain: str, limit: int = 40) -> list[str]:
    """Passive subdomain discovery via certificate-transparency logs (crt.sh)."""
    status, _headers, body, _cookies = http_get(f"https://crt.sh/?q=%25.{domain}&output=json", timeout=10)
    if status != 200 or not body:
        return []
    try:
        entries = json.loads(body.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        return []
    names = set()
    for entry in entries:
        for name in str(entry.get("name_value", "")).split("\n"):
            name = name.strip().lower().lstrip("*.")
            if name.endswith(domain) and name != domain:
                names.add(name)
    return sorted(names)[:limit]


# ---------- HTTP security headers ----------

SECURITY_HEADERS = {
    "strict-transport-security": "HSTS (forces HTTPS)",
    "content-security-policy": "CSP (limits script/injection sources)",
    "x-content-type-options": "stops MIME-sniffing",
    "x-frame-options": "clickjacking protection",
    "referrer-policy": "controls referrer leakage",
    "permissions-policy": "restricts browser features",
}


def grade_security_headers(headers: dict) -> tuple[dict, str]:
    lower = {k.lower(): v for k, v in headers.items()}
    present_count = sum(1 for name in SECURITY_HEADERS if name in lower)
    missing = [name for name in SECURITY_HEADERS if name not in lower]
    total = len(SECURITY_HEADERS)
    if present_count == total:
        grade = "A (all common security headers present)"
    elif present_count >= total * 0.6:
        grade = f"B ({present_count}/{total} present)"
    elif present_count >= total * 0.3:
        grade = f"C ({present_count}/{total} present)"
    else:
        grade = f"F ({present_count}/{total} present)"
    result = {name: lower.get(name, "(missing)") for name in SECURITY_HEADERS}
    return result, grade + (f" -- missing: {', '.join(missing)}" if missing else "")


def check_security_txt(domain: str) -> str | None:
    for path in ("/.well-known/security.txt", "/security.txt"):
        status, _headers, body, _cookies = http_get(f"https://{domain}{path}", timeout=5)
        if status == 200 and body:
            return body.decode("utf-8", errors="replace")[:1000]
    return None


# ---------- Technology fingerprint (Wappalyzer-style, condensed) ----------

_TECH_SIGNATURES = [
    # (name, category, headers{name: regex}, cookie_regexes, html_regexes, meta{key: regex})
    ("WordPress", "CMS", {}, (r"wordpress_", r"wp-settings-"), (r"wp-content/", r"wp-includes/"), {}),
    ("WooCommerce", "E-commerce", {}, (), (r"woocommerce",), {}),
    ("Joomla", "CMS", {}, (), (r"Joomla!",), {}),
    ("Drupal", "CMS", {"x-generator": r"Drupal"}, (), (r"Drupal\.settings",), {}),
    ("Shopify", "E-commerce", {"x-shopify-stage": r".*"}, (), (r"cdn\.shopify\.com",), {}),
    ("Magento", "E-commerce", {}, (r"frontend=",), (r"Mage\.Cookies", r"/skin/frontend/"), {}),
    ("Wix", "Website builder", {}, (), (r"static\.wixstatic\.com",), {}),
    ("Squarespace", "Website builder", {}, (), (r"squarespace\.com",), {}),
    ("Webflow", "Website builder", {}, (), (r"data-wf-site",), {}),
    ("React", "JS framework", {}, (), (r"data-reactroot", r"react-dom(\.min)?\.js"), {}),
    ("Next.js", "JS framework", {}, (), (r"/_next/static/", r"__NEXT_DATA__"), {}),
    ("Vue.js", "JS framework", {}, (), (r"data-v-[0-9a-f]{6,}", r"vue(\.min)?\.js"), {}),
    ("Angular", "JS framework", {}, (), (r"ng-version=",), {}),
    ("jQuery", "JS library", {}, (), (r"jquery(-[\d.]+)?(\.min)?\.js",), {}),
    ("Bootstrap", "CSS framework", {}, (), (r"bootstrap(\.min)?\.css",), {}),
    ("Tailwind CSS", "CSS framework", {}, (), (r"tailwindcss",), {}),
    ("Google Analytics", "Analytics", {}, (), (r"google-analytics\.com/analytics\.js", r"gtag\("), {}),
    ("Google Tag Manager", "Tag manager", {}, (), (r"googletagmanager\.com/gtm\.js",), {}),
    ("Cloudflare", "CDN / WAF", {"server": r"cloudflare"}, (), (), {}),
    ("Amazon CloudFront", "CDN", {"via": r"CloudFront"}, (), (), {}),
    ("Nginx", "Web server", {"server": r"nginx"}, (), (), {}),
    ("Apache", "Web server", {"server": r"Apache"}, (), (), {}),
    ("Microsoft IIS", "Web server", {"server": r"Microsoft-IIS"}, (), (), {}),
    ("PHP", "Programming language", {"x-powered-by": r"PHP"}, (r"PHPSESSID",), (), {}),
    ("ASP.NET", "Web framework", {"x-powered-by": r"ASP\.NET"}, (r"ASP\.NET_SessionId",), (), {}),
    ("Express", "Web framework", {"x-powered-by": r"Express"}, (), (), {}),
]


def detect_technologies(headers: dict, html: bytes, cookies: list) -> dict:
    lower_headers = {k.lower(): v for k, v in headers.items()}
    html_text = html.decode("utf-8", errors="replace") if html else ""
    cookie_names = " ".join(cookies)

    found: dict[str, set] = {}
    for name, category, header_patterns, cookie_patterns, html_patterns, _meta in _TECH_SIGNATURES:
        matched = any(
            lower_headers.get(h) and re.search(p, lower_headers[h], re.I) for h, p in header_patterns.items()
        ) or any(re.search(p, cookie_names, re.I) for p in cookie_patterns) \
          or any(re.search(p, html_text, re.I) for p in html_patterns)
        if matched:
            found.setdefault(category, set()).add(name)
    return {category: sorted(names) for category, names in sorted(found.items())}


def extract_title(html: bytes) -> str | None:
    text = html.decode("utf-8", errors="replace")
    match = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
    return re.sub(r"\s+", " ", match.group(1)).strip()[:200] if match else None


# ---------- Orchestration ----------

def gather(domain: str, do_whois: bool = True, do_ct: bool = True) -> dict:
    report = {"domain": domain, "generated_at": timestamp()}

    report["dns"] = dns_module.lookup_all(domain)

    if do_whois:
        report["whois"] = whois_lookup(domain)

    if do_ct:
        report["subdomains_ct"] = ct_subdomains(domain)

    status, headers, body, cookies = http_get(f"https://{domain}/")
    warnings = []
    if status is None:
        status, headers, body, cookies = http_get(f"http://{domain}/")
        if status is not None:
            warnings.append("Site only answered on plain HTTP, not HTTPS.")
    report["http_status"] = status
    if status is not None:
        report["title"] = extract_title(body)
        report["security_headers"], report["security_score"] = grade_security_headers(headers)
        report["technologies"] = detect_technologies(headers, body, cookies)
    else:
        warnings.append("Could not fetch the homepage over HTTP(S).")
    report["security_txt_found"] = check_security_txt(domain) is not None
    report["warnings"] = warnings
    return report


def run(domain: str, export: str | None = None) -> dict:
    print(info(f"Gathering domain intelligence for {domain} ..."))
    report = gather(domain)

    print(bold(f"\nDomain report: {domain}"))
    print("-" * 55)
    whois = report.get("whois", {}).get("parsed", {})
    if whois:
        print(cyan("  WHOIS:"))
        for key in ("registrar", "creation_date", "expiry_date", "domain_status", "dnssec"):
            if whois.get(key):
                print(f"    {key:<14}: {whois[key]}")
        if whois.get("name_servers"):
            print(f"    name_servers  : {', '.join(whois['name_servers'][:6])}")
    else:
        print(warn("  WHOIS: no data (server may not have answered)"))

    dns_records = report.get("dns", {})
    print(cyan("\n  DNS:"))
    for rtype in ("A", "AAAA", "MX", "NS"):
        values = dns_records.get(rtype) or []
        if values:
            print(f"    {rtype:<5}: {'; '.join(values[:6])}")

    if report.get("subdomains_ct"):
        print(cyan(f"\n  Subdomains (certificate transparency, {len(report['subdomains_ct'])}):"))
        for name in report["subdomains_ct"][:15]:
            print(f"    - {name}")

    if report.get("technologies"):
        print(cyan("\n  Technologies detected:"))
        for category, names in report["technologies"].items():
            print(f"    {category:<22}: {', '.join(names)}")

    if report.get("security_score"):
        print(cyan(f"\n  Security header grade: {report['security_score']}"))

    print(f"\n  HTTP status          : {report.get('http_status')}")
    print(f"  Page title           : {report.get('title')}")
    print(f"  security.txt found   : {'yes' if report.get('security_txt_found') else 'no'}")

    for warning in report.get("warnings", []):
        print(warn(f"  {warning}"))

    if export:
        path = save_report(report, f"domain_{domain}.{export}", export)
        print(ok(f"\nSaved to {path}"))
    return report


def interactive() -> None:
    from utils.helpers import ask
    raw = ask("Domain (e.g. example.com): ")
    if not raw:
        print(warn("No domain entered."))
        return
    domain = clean_domain(raw)
    if not is_valid_domain(domain):
        print(warn(f"'{domain}' does not look like a valid domain name."))
        return
    fmt = ask("Export report? (json/csv/txt/Enter = skip): ").lower()
    run(domain, export=fmt if fmt in ("json", "csv", "txt") else None)
