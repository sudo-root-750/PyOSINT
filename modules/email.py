"""
Email module: address validation, domain mail-setup checks (MX/SPF/DMARC),
free/disposable/corporate classification, Gravatar presence, an optional
SMTP-level mailbox existence probe, and an optional HaveIBeenPwned breach
check (requires your own API key).

Scope: reads only what the mail system and public services already expose.
Does not scrape account existence across social platforms by probing
password-reset forms (the "Holehe" technique) -- that approach is
unreliable without live testing against each site and edges toward
building a cross-platform profile of a person, so it is left out on
purpose. Use on your own addresses or authorized assessments.
"""
from __future__ import annotations

import hashlib
import json
import smtplib

import config
from modules import dns as dns_module
from utils.colors import bold, cyan, info, ok, warn
from utils.helpers import ask, http_get, is_valid_email, save_report, timestamp

FREE_PROVIDERS = {
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "icloud.com",
    "aol.com", "protonmail.com", "proton.me", "yandex.com", "mail.ru",
    "gmx.com", "zoho.com", "live.com", "msn.com", "me.com", "rocketmail.com",
}

DISPOSABLE_DOMAINS = {
    "mailinator.com", "tempmail.com", "temp-mail.org", "guerrillamail.com",
    "10minutemail.com", "trashmail.com", "yopmail.com", "throwawaymail.com",
    "fakeinbox.com", "sharklasers.com", "getnada.com", "maildrop.cc",
    "discard.email", "dispostable.com", "mohmal.com", "mailnesia.com",
}


def classify_domain(domain: str) -> str:
    if domain in DISPOSABLE_DOMAINS:
        return "disposable"
    if domain in FREE_PROVIDERS:
        return "free webmail"
    return "corporate / other"


def check_domain_mail_setup(domain: str) -> dict:
    mx_raw = dns_module.raw_query(domain, "MX")
    mx_hosts = sorted({entry.split(" ", 1)[1] for entry in mx_raw if " " in entry})
    txt_records = dns_module.raw_query(domain, "TXT")
    spf_found = any("v=spf1" in txt.lower() for txt in txt_records)
    dmarc_records = dns_module.raw_query(f"_dmarc.{domain}", "TXT")
    dmarc_found = any("v=dmarc1" in txt.lower() for txt in dmarc_records)
    return {"mx_hosts": mx_hosts, "spf_found": spf_found, "dmarc_found": dmarc_found}


def check_gravatar(email: str) -> dict:
    email_hash = hashlib.md5(email.strip().lower().encode("utf-8")).hexdigest()
    avatar_url = f"https://www.gravatar.com/avatar/{email_hash}?d=404"
    status, _headers, _body, _cookies = http_get(avatar_url, timeout=config.TIMEOUT)
    if status is None:
        return {"found": None, "url": avatar_url, "profile": None}
    found = status == 200
    profile = None
    if found:
        p_status, _h, p_body, _c = http_get(f"https://www.gravatar.com/{email_hash}.json", timeout=config.TIMEOUT)
        if p_status == 200 and p_body:
            try:
                entry = (json.loads(p_body).get("entry") or [{}])[0]
                profile = {"display_name": entry.get("displayName"), "profile_url": entry.get("profileUrl")}
            except Exception:
                profile = None
    return {"found": found, "url": avatar_url, "profile": profile}


def check_smtp_mailbox(local_part: str, domain: str, mx_hosts: list,
                        sender: str = "verify@example.org", timeout: float = 8) -> dict:
    """
    Connects to the domain's mail server and asks (via RCPT TO) whether it
    would accept mail for this address, without sending a message body.
    Many networks block outbound port 25; catch-all domains always accept
    and can't be told apart from a real mailbox this way -- both show up
    as caveats in the result, not as a false "exists".
    """
    if not mx_hosts:
        return {"result": "inconclusive", "detail": "no MX host to connect to"}
    target = f"{local_part}@{domain}"
    last_error = ""
    for host in mx_hosts[:3]:
        try:
            with smtplib.SMTP(timeout=timeout) as smtp:
                smtp.connect(host, 25)
                smtp.helo("verifier.local")
                smtp.mail(sender)
                code, message = smtp.rcpt(target)
                msg = message.decode(errors="replace") if isinstance(message, bytes) else message
                detail = f"{host} -> {code} {msg}"
                if code in (250, 251):
                    return {"result": "exists", "detail": detail}
                if code in (550, 551, 553):
                    return {"result": "not_found", "detail": detail}
                return {"result": "inconclusive", "detail": detail}
        except (smtplib.SMTPException, OSError, TimeoutError) as error:
            last_error = f"{host}: {error}"
            continue
    return {"result": "inconclusive", "detail": last_error or "could not reach any MX host"}


def check_hibp_breach(email: str, api_key: str, timeout: float = 10) -> dict:
    """Requires your own HaveIBeenPwned API key (set HIBP_API_KEY)."""
    url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}?truncateResponse=true"
    status, _headers, body, _cookies = http_get(
        url, timeout=timeout, extra_headers={"hibp-api-key": api_key}
    )
    if status == 200 and body:
        try:
            data = json.loads(body)
            return {"checked": True, "found": True, "names": [entry.get("Name", "?") for entry in data]}
        except json.JSONDecodeError:
            return {"checked": True, "found": None, "names": []}
    if status == 404:
        return {"checked": True, "found": False, "names": []}
    return {"checked": True, "found": None, "names": []}


def gather(email: str, do_smtp: bool = False, hibp_api_key: str | None = None) -> dict:
    parsed = is_valid_email(email)
    report = {"generated_at": timestamp(), "email": email, "valid_syntax": parsed is not None}
    if not parsed:
        report["warnings"] = ["Does not look like a valid email address."]
        return report

    local_part, domain = parsed
    report["local_part"], report["domain"] = local_part, domain
    report["domain_type"] = classify_domain(domain)
    warnings = []
    if report["domain_type"] == "disposable":
        warnings.append("This domain is a known disposable/temp-mail provider.")

    mail_setup = check_domain_mail_setup(domain)
    report.update(mail_setup)
    report["has_mx"] = bool(mail_setup["mx_hosts"])
    if not report["has_mx"]:
        warnings.append("Domain has no MX record -- it likely cannot receive mail at all.")

    report["gravatar"] = check_gravatar(email)

    if do_smtp:
        report["smtp"] = check_smtp_mailbox(local_part, domain, mail_setup["mx_hosts"])

    if hibp_api_key:
        report["breach"] = check_hibp_breach(email, hibp_api_key)
        if report["breach"].get("found") is None:
            warnings.append("Breach check failed (bad API key, rate limit, or network issue).")

    report["warnings"] = warnings
    return report


def run(email: str, do_smtp: bool = False, hibp_api_key: str | None = None, export: str | None = None) -> dict:
    hibp_api_key = hibp_api_key or config.HIBP_API_KEY or None
    print(info(f"Analyzing {email} ..."))
    report = gather(email, do_smtp=do_smtp, hibp_api_key=hibp_api_key)

    print(bold(f"\nEmail report: {email}"))
    print("-" * 55)
    if not report["valid_syntax"]:
        print(warn("  Invalid email syntax."))
        return report

    print(f"  Domain              : {report['domain']}  ({report['domain_type']})")
    print(f"  Has MX records      : {'yes' if report['has_mx'] else 'no'}")
    if report["mx_hosts"]:
        print(f"  Mail servers        : {', '.join(report['mx_hosts'][:5])}")
    print(f"  SPF record found    : {'yes' if report['spf_found'] else 'no'}")
    print(f"  DMARC record found  : {'yes' if report['dmarc_found'] else 'no'}")

    gravatar = report["gravatar"]
    if gravatar["found"] is None:
        print(warn("  Gravatar: could not check (network error)"))
    elif gravatar["found"]:
        print(cyan(f"  Gravatar FOUND      : {gravatar['url']}"))
        if gravatar["profile"] and gravatar["profile"].get("display_name"):
            print(f"    public display name: {gravatar['profile']['display_name']}")
    else:
        print("  Gravatar            : not found")

    if "smtp" in report:
        label = {"exists": "mailbox likely EXISTS", "not_found": "mailbox likely DOES NOT EXIST",
                  "inconclusive": "inconclusive"}.get(report["smtp"]["result"], report["smtp"]["result"])
        print(f"  SMTP mailbox check  : {label}  ({report['smtp']['detail']})")

    if "breach" in report:
        breach = report["breach"]
        if breach["found"] is True:
            print(cyan(f"  Known data breaches : YES -> {', '.join(breach['names'])}"))
        elif breach["found"] is False:
            print("  Known data breaches : none found (HIBP)")
        else:
            print(warn("  Known data breaches : could not check"))

    for warning in report.get("warnings", []):
        print(warn(f"  {warning}"))

    if export:
        safe_name = email.replace("@", "_at_").replace(".", "_")
        path = save_report(report, f"email_{safe_name}.{export}", export)
        print(ok(f"\nSaved to {path}"))
    return report


def interactive() -> None:
    raw = ask("Email address: ")
    if not raw:
        print(warn("No email entered."))
        return
    do_smtp = ask(
        "Also probe the mail server for mailbox existence (RCPT TO check)? "
        "Slower, sometimes blocked, unreliable on catch-all domains. (y/N): "
    ).lower() == "y"
    hibp_key = config.HIBP_API_KEY or ask("HaveIBeenPwned API key for a breach check [Enter = skip]: ")
    fmt = ask("Export report? (json/csv/txt/Enter = skip): ").lower()
    run(raw, do_smtp=do_smtp, hibp_api_key=hibp_key or None,
        export=fmt if fmt in ("json", "csv", "txt") else None)
