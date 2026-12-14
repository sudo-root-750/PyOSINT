"""
Central configuration. Everything here can be overridden with an
environment variable of the same name, so nobody has to edit source to
change a timeout or plug in an API key.
"""
import os
from pathlib import Path

# --- Networking ---
TIMEOUT = float(os.environ.get("PYOSINT_TIMEOUT", "6"))
USER_AGENT = os.environ.get("PYOSINT_USER_AGENT", "Mozilla/5.0 (PyOSINT)")
MAX_WORKERS = int(os.environ.get("PYOSINT_MAX_WORKERS", "25"))

# --- DNS ---
DNS_SERVER = os.environ.get("PYOSINT_DNS_SERVER", "1.1.1.1")

# --- WHOIS ---
WHOIS_IANA_SERVER = "whois.iana.org"
WHOIS_TIMEOUT = float(os.environ.get("PYOSINT_WHOIS_TIMEOUT", "8"))

# --- Optional API keys (leave unset to skip the features that need them) ---
HIBP_API_KEY = os.environ.get("HIBP_API_KEY", "")

# --- Phone module ---
# A CSV YOU maintain yourself (one number per line) -- e.g. numbers you
# personally reported as spam/harassment. modules/phone.py only ever reads
# this local file; it never calls a third-party "who called me" service.
PHONE_BLOCKLIST_PATH = Path(os.environ.get("PYOSINT_PHONE_BLOCKLIST", "phone_blocklist.csv"))

# --- File module ---
# How many characters of a text file's content to scan for embedded
# emails/IPs/URLs/credential-mentions. Keeps huge files from being read
# into memory in full just to report a few matches.
FILE_TEXT_SCAN_LIMIT = int(os.environ.get("PYOSINT_FILE_TEXT_SCAN_LIMIT", str(2_000_000)))

# --- Output ---
# Disable ANSI colors (e.g. when piping to a file, or on a dumb terminal)
# by setting PYOSINT_NO_COLOR=1, or the universal NO_COLOR convention.
NO_COLOR = bool(os.environ.get("PYOSINT_NO_COLOR") or os.environ.get("NO_COLOR"))

REPORTS_DIR = os.environ.get("PYOSINT_REPORTS_DIR", ".")
