"""
Phone module: what can be learned from a phone number ITSELF -- whether it
is validly formed, which country/region issued it, which carrier range it
was originally allocated to, landline vs mobile vs VoIP, approximate
timezone, and standard formatting (E.164 / international / national).

Scope, on purpose: this does NOT try to resolve a number to a person's
name, address, social accounts, or any other personal record (no "reverse
lookup", no scraping of leaked databases, no people-search). That crosses
from analysing a number into profiling a person, which this toolkit does
not do. Use it to vet a suspicious number, sanity-check a contact list, or
as part of authorized recon.

Only the standard library is required. If the optional `phonenumbers`
package (Google's libphonenumber, pip install phonenumbers) is installed,
it is used automatically for far more accurate, worldwide validation,
carrier and timezone data; otherwise a built-in fallback covers Iran in
detail and every other country at a basic (country + validity) level.
"""
from __future__ import annotations

import csv
import re
from dataclasses import dataclass, field

import config
from utils.colors import bold, cyan, info, ok, warn
from utils.helpers import ask, save_report, timestamp

try:
    import phonenumbers  # type: ignore
    from phonenumbers import carrier as pn_carrier
    from phonenumbers import geocoder as pn_geocoder
    from phonenumbers import timezone as pn_timezone
    HAVE_PHONENUMBERS = True
except ImportError:
    HAVE_PHONENUMBERS = False


# --- Public numbering-plan data (ITU calling codes, publicly published
# operator block allocations, city area codes -- none of this is personal
# data about any individual) ---

CALLING_CODES: dict[str, str] = {
    "1": "United States / Canada", "7": "Russia / Kazakhstan", "20": "Egypt",
    "27": "South Africa", "30": "Greece", "31": "Netherlands", "32": "Belgium",
    "33": "France", "34": "Spain", "36": "Hungary", "39": "Italy", "40": "Romania",
    "41": "Switzerland", "43": "Austria", "44": "United Kingdom", "45": "Denmark",
    "46": "Sweden", "47": "Norway", "48": "Poland", "49": "Germany", "51": "Peru",
    "52": "Mexico", "53": "Cuba", "54": "Argentina", "55": "Brazil", "56": "Chile",
    "57": "Colombia", "58": "Venezuela", "60": "Malaysia", "61": "Australia",
    "62": "Indonesia", "63": "Philippines", "64": "New Zealand", "65": "Singapore",
    "66": "Thailand", "81": "Japan", "82": "South Korea", "84": "Vietnam",
    "86": "China", "90": "Turkey", "91": "India", "92": "Pakistan",
    "93": "Afghanistan", "94": "Sri Lanka", "95": "Myanmar", "98": "Iran",
    "211": "South Sudan", "212": "Morocco", "213": "Algeria", "216": "Tunisia",
    "218": "Libya", "220": "Gambia", "221": "Senegal", "233": "Ghana",
    "234": "Nigeria", "237": "Cameroon", "244": "Angola", "249": "Sudan",
    "251": "Ethiopia", "254": "Kenya", "255": "Tanzania", "256": "Uganda",
    "260": "Zambia", "263": "Zimbabwe", "264": "Namibia",
    "351": "Portugal", "352": "Luxembourg", "353": "Ireland", "354": "Iceland",
    "355": "Albania", "356": "Malta", "357": "Cyprus", "358": "Finland",
    "359": "Bulgaria", "370": "Lithuania", "371": "Latvia", "372": "Estonia",
    "373": "Moldova", "374": "Armenia", "375": "Belarus", "376": "Andorra",
    "380": "Ukraine", "381": "Serbia", "382": "Montenegro", "385": "Croatia",
    "386": "Slovenia", "387": "Bosnia and Herzegovina", "389": "North Macedonia",
    "420": "Czech Republic", "421": "Slovakia", "423": "Liechtenstein",
    "852": "Hong Kong", "853": "Macau", "855": "Cambodia", "856": "Laos",
    "880": "Bangladesh", "886": "Taiwan", "960": "Maldives", "961": "Lebanon",
    "962": "Jordan", "963": "Syria", "964": "Iraq", "965": "Kuwait",
    "966": "Saudi Arabia", "967": "Yemen", "968": "Oman", "970": "Palestine",
    "971": "United Arab Emirates", "972": "Israel", "973": "Bahrain",
    "974": "Qatar", "975": "Bhutan", "976": "Mongolia", "977": "Nepal",
    "992": "Tajikistan", "993": "Turkmenistan", "994": "Azerbaijan",
    "995": "Georgia", "996": "Kyrgyzstan", "998": "Uzbekistan",
}
_SORTED_CALLING_CODES = sorted(CALLING_CODES, key=len, reverse=True)

APPROX_TIMEZONE = {
    "98": "Asia/Tehran (UTC+03:30)", "1": "varies (UTC-10..-4, US/Canada)",
    "44": "Europe/London (UTC+00:00/+01:00 DST)", "49": "Europe/Berlin (UTC+01:00/+02:00)",
    "33": "Europe/Paris (UTC+01:00/+02:00)", "90": "Europe/Istanbul (UTC+03:00)",
    "971": "Asia/Dubai (UTC+04:00)", "91": "Asia/Kolkata (UTC+05:30)",
    "86": "Asia/Shanghai (UTC+08:00)", "81": "Asia/Tokyo (UTC+09:00)",
    "61": "varies (UTC+08:00..+11:00, Australia)", "7": "varies (UTC+02:00..+12:00)",
}

# Iran numbering plan -- Mobile Number Portability (MNP) means a prefix is
# only the ORIGINAL allocation, not proof of the current carrier.
IRAN_MOBILE_PREFIXES: dict[str, str] = {
    "910": "Hamrah-e-Avval (MCI)", "911": "Hamrah-e-Avval (MCI)", "912": "Hamrah-e-Avval (MCI)",
    "913": "Hamrah-e-Avval (MCI)", "914": "Hamrah-e-Avval (MCI)", "915": "Hamrah-e-Avval (MCI)",
    "916": "Hamrah-e-Avval (MCI)", "917": "Hamrah-e-Avval (MCI)", "918": "Hamrah-e-Avval (MCI)",
    "919": "Hamrah-e-Avval (MCI)", "990": "Hamrah-e-Avval (MCI)", "991": "Hamrah-e-Avval (MCI)",
    "992": "Hamrah-e-Avval (MCI)", "994": "Hamrah-e-Avval (MCI)",
    "901": "Irancell", "902": "Irancell", "903": "Irancell", "905": "Irancell",
    "930": "Irancell", "933": "Irancell", "934": "Irancell", "935": "Irancell",
    "936": "Irancell", "937": "Irancell", "938": "Irancell", "939": "Irancell", "941": "Irancell",
    "920": "RighTel", "921": "RighTel", "922": "RighTel",
    "932": "Taliya (fixed-mobile)", "931": "Spadan",
    "995": "Lotus Telecom", "996": "Samantel",
    "999": "Shatel Mobile", "993": "Azartel/Samantel block",
    "904": "Tamin Telecom", "909": "Tamin Telecom",
}
IRAN_AREA_CODES: dict[str, str] = {
    "21": "Tehran", "26": "Alborz (Karaj)", "25": "Qom", "28": "Qazvin",
    "24": "Zanjan", "31": "Isfahan", "32": "Chaharmahal and Bakhtiari (Shahrekord)",
    "34": "Kerman", "35": "Yazd", "38": "Semnan",
    "41": "East Azerbaijan (Tabriz)", "44": "West Azerbaijan (Urmia)", "45": "Ardabil",
    "51": "Khorasan Razavi (Mashhad)", "56": "South Khorasan (Birjand)",
    "58": "North Khorasan (Bojnourd)", "61": "Khuzestan (Ahvaz)",
    "66": "Lorestan (Khorramabad)", "71": "Fars (Shiraz)",
    "74": "Kohgiluyeh and Boyer-Ahmad (Yasuj)", "76": "Hormozgan / South Kerman",
    "77": "Bushehr", "81": "Hamadan", "83": "Kermanshah", "84": "Ilam",
    "86": "Markazi (Arak)", "87": "Kurdistan (Sanandaj)",
    "13": "Gilan (Rasht)", "11": "Mazandaran (Sari)", "17": "Golestan (Gorgan)",
}
VOIP_OR_TOLLFREE_HINTS = {"800": "toll-free range", "900": "premium-rate range"}


@dataclass
class PhoneReport:
    raw_input: str
    normalized_e164: str | None = None
    valid: bool = False
    country: str | None = None
    calling_code: str | None = None
    national_number: str | None = None
    line_type: str = "unknown"
    carrier_guess: str | None = None
    region_guess: str | None = None
    timezone_guess: str | None = None
    formats: dict = field(default_factory=dict)
    source: str = "builtin"
    reported_in_local_list: bool | None = None
    warnings: list = field(default_factory=list)


def normalize(raw: str) -> str:
    text = re.sub(r"[\s().\-]", "", raw.strip())
    if text.startswith("00"):
        text = "+" + text[2:]
    if text.startswith("+") or text.startswith("0"):
        return text
    return "+" + text


def _match_calling_code(digits: str) -> str | None:
    for code in _SORTED_CALLING_CODES:
        if digits.startswith(code):
            return code
    return None


def _enrich_iran(report: PhoneReport, national: str) -> None:
    if national.startswith("9") and len(national) == 10:
        prefix = national[:3]
        report.line_type = "mobile"
        report.carrier_guess = IRAN_MOBILE_PREFIXES.get(prefix, f"unknown/newer block ({prefix})")
        report.region_guess = "nationwide (mobile)"
        report.valid = True
        report.warnings.append(
            "Carrier is the ORIGINAL allocation only -- Mobile Number Portability (MNP) "
            "lets a subscriber move to another carrier and keep the number."
        )
    elif len(national) in (9, 10) and not national.startswith("9"):
        area = national[:2] if national[:2] in IRAN_AREA_CODES else None
        report.line_type = "landline"
        report.region_guess = IRAN_AREA_CODES.get(area, "unknown area code") if area else "unknown area code"
        report.valid = True
    else:
        report.warnings.append("Number length does not match a known Iranian mobile or landline pattern.")


def _analyze_builtin(raw: str, default_country_code: str | None) -> PhoneReport:
    report = PhoneReport(raw_input=raw, source="builtin")
    normalized = normalize(raw)

    if normalized.startswith("0") and default_country_code:
        normalized = "+" + default_country_code + normalized.lstrip("0")
    if not normalized.startswith("+"):
        report.warnings.append("No country code given and no default assumed.")
        report.normalized_e164 = normalized
        return report

    digits = normalized[1:]
    if not digits.isdigit() or not (6 <= len(digits) <= 15):
        report.warnings.append("Does not look like a valid phone number (wrong length or non-digit characters).")
        report.normalized_e164 = normalized
        return report

    code = _match_calling_code(digits)
    if code is None:
        report.warnings.append("Unrecognized country calling code.")
        report.normalized_e164 = normalized
        return report

    national = digits[len(code):]
    report.normalized_e164 = f"+{code}{national}"
    report.calling_code = code
    report.country = CALLING_CODES.get(code, "Unknown")
    report.national_number = national
    report.timezone_guess = APPROX_TIMEZONE.get(code, "unknown (not in lookup table)")
    report.formats = {
        "e164": f"+{code}{national}",
        "international": f"+{code} {national}",
        "national": ("0" + national) if code != "1" else national,
    }

    if code == "98":
        _enrich_iran(report, national)
    else:
        for hint_prefix, label in VOIP_OR_TOLLFREE_HINTS.items():
            if national.startswith(hint_prefix):
                report.line_type = "toll-free/premium (heuristic)"
                report.carrier_guess = label
        report.warnings.append(
            "Detailed carrier/line-type data is only built in for Iran; other countries only "
            "get country + basic validity (install 'phonenumbers' for full worldwide detail)."
        )
        report.valid = 6 <= len(national) <= 12
    return report


def _code_to_region(code: str | None) -> str | None:
    return {"98": "IR", "1": "US", "44": "GB", "49": "DE", "90": "TR"}.get(code or "")


def _analyze_with_phonenumbers(raw: str, default_country_code: str | None) -> PhoneReport:
    report = PhoneReport(raw_input=raw, source="phonenumbers")
    try:
        parsed = phonenumbers.parse(raw, _code_to_region(default_country_code))
    except phonenumbers.NumberParseException as error:
        report.warnings.append(f"Could not parse: {error}")
        return report

    report.valid = phonenumbers.is_valid_number(parsed)
    report.calling_code = str(parsed.country_code)
    report.country = pn_geocoder.description_for_number(parsed, "en") or CALLING_CODES.get(report.calling_code)
    report.national_number = str(parsed.national_number)
    report.normalized_e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
    report.formats = {
        "e164": report.normalized_e164,
        "international": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL),
        "national": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.NATIONAL),
    }
    type_map = {
        phonenumbers.PhoneNumberType.MOBILE: "mobile",
        phonenumbers.PhoneNumberType.FIXED_LINE: "landline",
        phonenumbers.PhoneNumberType.FIXED_LINE_OR_MOBILE: "landline or mobile",
        phonenumbers.PhoneNumberType.VOIP: "VoIP",
        phonenumbers.PhoneNumberType.TOLL_FREE: "toll-free",
        phonenumbers.PhoneNumberType.PREMIUM_RATE: "premium-rate",
        phonenumbers.PhoneNumberType.PERSONAL_NUMBER: "personal number service",
        phonenumbers.PhoneNumberType.PAGER: "pager",
        phonenumbers.PhoneNumberType.UAN: "UAN",
        phonenumbers.PhoneNumberType.UNKNOWN: "unknown",
    }
    report.line_type = type_map.get(phonenumbers.number_type(parsed), "unknown")
    report.carrier_guess = pn_carrier.name_for_number(parsed, "en") or None
    if not report.carrier_guess:
        report.warnings.append("No carrier name available (common for ported numbers or this region).")
    zones = pn_timezone.time_zones_for_number(parsed)
    report.timezone_guess = ", ".join(zones) if zones else "unknown"
    return report


def analyze(raw: str, default_country_code: str | None = "98") -> PhoneReport:
    if HAVE_PHONENUMBERS:
        return _analyze_with_phonenumbers(raw, default_country_code)
    return _analyze_builtin(raw, default_country_code)


def check_local_blocklist(e164_number: str) -> bool | None:
    """
    Checks a number against a CSV YOU maintain yourself (e.g. numbers you
    personally reported as spam) at config.PHONE_BLOCKLIST_PATH. Returns
    None if that file doesn't exist -- this never calls a third-party
    "who called me" service.
    """
    path = config.PHONE_BLOCKLIST_PATH
    if not path.exists():
        return None
    try:
        with open(path, newline="", encoding="utf-8") as handle:
            for row in csv.reader(handle):
                if row and normalize(row[0]) == e164_number:
                    return True
    except OSError:
        return None
    return False


def gather(raw: str, default_country_code: str | None = "98") -> dict:
    report = analyze(raw, default_country_code)
    if report.normalized_e164 and report.normalized_e164.startswith("+"):
        report.reported_in_local_list = check_local_blocklist(report.normalized_e164)
    return {
        "generated_at": timestamp(),
        "raw_input": report.raw_input,
        "normalized_e164": report.normalized_e164,
        "valid": report.valid,
        "country": report.country,
        "calling_code": report.calling_code,
        "line_type": report.line_type,
        "carrier_guess": report.carrier_guess,
        "region_guess": report.region_guess,
        "timezone_guess": report.timezone_guess,
        "formats": report.formats,
        "source": report.source,
        "reported_in_local_list": report.reported_in_local_list,
        "warnings": report.warnings,
    }


def run(raw: str, default_country_code: str | None = "98", export: str | None = None) -> dict:
    print(info(f"Analyzing {raw} ..."))
    report = gather(raw, default_country_code)

    print(bold(f"\nPhone report: {raw}"))
    print("-" * 55)

    def line(label, value):
        if value not in (None, ""):
            print(f"  {label:<24}: {value}")

    line("Valid-looking", "yes" if report["valid"] else "no")
    formats = report["formats"] or {}
    line("E.164", formats.get("e164") or report["normalized_e164"])
    line("International", formats.get("international"))
    line("National", formats.get("national"))
    line("Country", report["country"])
    line("Calling code", f"+{report['calling_code']}" if report["calling_code"] else None)
    line("Line type", report["line_type"])
    line("Original carrier", report["carrier_guess"])
    line("Region (within country)", report["region_guess"])
    line("Timezone (approx.)", report["timezone_guess"])
    if report["reported_in_local_list"] is not None:
        line("In your local report list", "YES" if report["reported_in_local_list"] else "no")
    line("Data source", "phonenumbers library (high accuracy)" if report["source"] == "phonenumbers"
         else "built-in table (Iran: detailed, elsewhere: basic)")

    if report["reported_in_local_list"]:
        print(cyan(f"  >> This number is in your local report list ({config.PHONE_BLOCKLIST_PATH})"))

    for warning in report["warnings"]:
        print(warn(f"  {warning}"))

    if export:
        safe_name = re.sub(r"[^0-9+]", "_", raw)
        path = save_report(report, f"phone_{safe_name}.{export}", export)
        print(ok(f"\nSaved to {path}"))
    return report


def interactive() -> None:
    raw = ask("Phone number (with or without country code): ")
    if not raw:
        print(warn("No number entered."))
        return
    default_cc = None
    if not normalize(raw).startswith("+"):
        default_cc = ask("No '+'/country code given -- assume which calling code? [98 = Iran, Enter = none]: ", "98") or None
    fmt = ask("Export report? (json/csv/txt/Enter = skip): ").lower()
    run(raw, default_country_code=default_cc, export=fmt if fmt in ("json", "csv", "txt") else None)
