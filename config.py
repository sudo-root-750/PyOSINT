"""
Central configuration. Everything here can be overridden with an
environment variable of the same name, so nobody has to edit source to
change a timeout or plug in an API key.
"""
import os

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

# --- Output ---
# Disable ANSI colors (e.g. when piping to a file, or on a dumb terminal)
# by setting PYOSINT_NO_COLOR=1, or the universal NO_COLOR convention.
NO_COLOR = bool(os.environ.get("PYOSINT_NO_COLOR") or os.environ.get("NO_COLOR"))

REPORTS_DIR = os.environ.get("PYOSINT_REPORTS_DIR", ".")
