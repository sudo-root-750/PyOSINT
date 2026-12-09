"""Shared helpers: input validation, a lazy-imported HTTP GET, and report export.
Kept dependency-free (standard library only) so every module can lean on it."""
from __future__ import annotations

import csv
import ipaddress
import json
import re
from datetime import datetime, timezone
from pathlib import Path

import config

_urlrequest = None
_urlerror = None


def _lazy_urllib():
    """Import urllib lazily -- most CLI invocations only need a subset of
    modules, and this keeps start-up fast (urllib.request pulls in a fair
    amount on import)."""
    global _urlrequest, _urlerror
    if _urlrequest is None:
        import urllib.error as urlerror
        import urllib.request as urlrequest
        _urlrequest, _urlerror = urlrequest, urlerror
    return _urlrequest, _urlerror


DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63}(?<!-))+$")
EMAIL_RE = re.compile(r"^(?P<local>[^@\s]{1,64})@(?P<domain>[^@\s]{1,253})$")
USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,39}$")


def is_valid_domain(domain: str) -> bool:
    return bool(DOMAIN_RE.match(domain))


def is_valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def is_valid_email(value: str) -> tuple[str, str] | None:
    """Returns (local_part, domain) if valid, else None."""
    match = EMAIL_RE.match(value.strip())
    if not match:
        return None
    domain = match.group("domain").lower()
    if not is_valid_domain(domain):
        return None
    return match.group("local"), domain


def is_valid_username(value: str) -> bool:
    return bool(USERNAME_RE.match(value))


def clean_domain(raw: str) -> str:
    """Strip a scheme, path, port and trailing dot so users can paste a full URL."""
    text = raw.strip()
    text = re.sub(r"^[a-zA-Z]+://", "", text)
    text = text.split("/", 1)[0]
    text = text.split(":", 1)[0]
    return text.strip(".").lower()


def http_get(url: str, timeout: float | None = None, max_bytes: int = 500_000, extra_headers: dict | None = None):
    """
    GET a URL. Returns (status, headers_dict, body_bytes, set_cookie_list).
    On any network failure returns (None, {}, b"", []) rather than raising,
    so callers can treat "couldn't check" as just another result state.
    """
    urlrequest, urlerror = _lazy_urllib()
    headers = {"User-Agent": config.USER_AGENT}
    if extra_headers:
        headers.update(extra_headers)
    request = urlrequest.Request(url, headers=headers)
    try:
        with urlrequest.urlopen(request, timeout=timeout or config.TIMEOUT) as response:
            cookies = response.headers.get_all("Set-Cookie") or []
            return response.status, dict(response.headers), response.read(max_bytes), cookies
    except urlerror.HTTPError as error:
        try:
            body = error.read(max_bytes)
        except Exception:
            body = b""
        resp_headers = error.headers
        cookies = resp_headers.get_all("Set-Cookie") if resp_headers and hasattr(resp_headers, "get_all") else []
        return error.code, dict(resp_headers or {}), body, cookies or []
    except (urlerror.URLError, TimeoutError, OSError):
        return None, {}, b"", []


def save_report(data: dict, path: str | Path, fmt: str) -> Path:
    """Write `data` (a flat-ish dict) to `path` as json/csv/txt. Returns the Path written."""
    path = Path(path).expanduser()
    fmt = fmt.lower()
    if fmt == "json":
        path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    elif fmt == "csv":
        with open(path, "w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow(["field", "value"])
            for key, value in data.items():
                cell = json.dumps(value, ensure_ascii=False) if isinstance(value, (list, dict)) else value
                writer.writerow([key, cell])
    else:  # txt
        lines = [f"{key}: {value}" for key, value in data.items()]
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def timestamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def ask(prompt: str, default: str = "") -> str:
    value = input(prompt).strip()
    return value or default


def ask_yes(prompt: str, default: bool = False) -> bool:
    hint = "Y/n" if default else "y/N"
    raw = input(f"{prompt} ({hint}): ").strip().lower()
    return default if not raw else raw in ("y", "yes")
