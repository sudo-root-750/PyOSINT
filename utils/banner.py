"""The startup banner. Kept in its own file so it's trivial to re-skin."""
from utils.colors import cyan, grey
from version import __version__

_ART = r"""
 ____        ___  ____ ___ _   _ _____
|  _ \ _   _ / _ \/ ___|_ _| \ | |_   _|
| |_) | | | | | | \___ \| ||  \| | | |
|  __/| |_| | |_| |___) | || |\  | | |
|_|    \__, |\___/|____/___|_| \_| |_|
       |___/
"""


def print_banner() -> None:
    print(cyan(_ART))
    print(grey(f"  Passive OSINT toolkit (domain / ip / dns / username / email / phone / file)  v{__version__}"))
    print(grey("  Use only on targets you own or are authorized to assess.\n"))
