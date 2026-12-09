"""Tiny ANSI color helper. No third-party dependency (no colorama needed);
falls back to plain text automatically when stdout isn't a real terminal
or when NO_COLOR/PYOSINT_NO_COLOR is set, so piped output stays clean."""
import sys

try:
    from config import NO_COLOR as _CONFIG_NO_COLOR
except ImportError:
    _CONFIG_NO_COLOR = False

_CODES = {
    "reset": "0", "bold": "1", "dim": "2",
    "red": "31", "green": "32", "yellow": "33", "blue": "34",
    "magenta": "35", "cyan": "36", "white": "37", "grey": "90",
}


def _supports_color() -> bool:
    if _CONFIG_NO_COLOR:
        return False
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


def colorize(text: str, *styles: str) -> str:
    """Wrap `text` in ANSI codes for each style name (e.g. 'green', 'bold')."""
    if not _supports_color() or not styles:
        return text
    codes = ";".join(_CODES[s] for s in styles if s in _CODES)
    if not codes:
        return text
    return f"\033[{codes}m{text}\033[0m"


def red(text: str) -> str:
    return colorize(text, "red")


def green(text: str) -> str:
    return colorize(text, "green")


def yellow(text: str) -> str:
    return colorize(text, "yellow")


def cyan(text: str) -> str:
    return colorize(text, "cyan")


def bold(text: str) -> str:
    return colorize(text, "bold")


def grey(text: str) -> str:
    return colorize(text, "grey")


def ok(text: str) -> str:
    """A '[+] message' line, green."""
    return green(f"[+] {text}")


def warn(text: str) -> str:
    """A '[!] message' line, yellow."""
    return yellow(f"[!] {text}")


def err(text: str) -> str:
    """A '[-] message' line, red."""
    return red(f"[-] {text}")


def info(text: str) -> str:
    """A '[*] message' line, cyan."""
    return cyan(f"[*] {text}")
