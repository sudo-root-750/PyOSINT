#!/usr/bin/env python3
"""
PyOSINT -- a small, dependency-free passive OSINT toolkit.

Usage:
    python main.py                     interactive menu
    python main.py -d example.com      domain report (WHOIS, DNS, tech, headers)
    python main.py --dns example.com   DNS records only
    python main.py -i 8.8.8.8          IP geolocation / reverse DNS
    python main.py -u someuser         username presence across platforms
    python main.py -e user@example.com email mail-setup / Gravatar / breach check

Add -o/--export json|csv|txt to save any of the above to a file.

Everything here reads only public, already-published information (DNS,
WHOIS, HTTP responses, public Gravatar profiles, certificate-transparency
logs). Use it only on targets you own or are authorized to assess.
"""
import argparse
import sys

from utils.banner import print_banner
from utils.colors import bold, cyan, warn
from utils.helpers import ask, clean_domain, is_valid_domain, is_valid_email, is_valid_ip, is_valid_username


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="PyOSINT",
        description="A small, dependency-free passive OSINT toolkit.",
    )
    parser.add_argument("-d", "--domain", metavar="DOMAIN", help="full domain report (WHOIS, DNS, tech, headers)")
    parser.add_argument("--dns", metavar="DOMAIN", help="DNS records only")
    parser.add_argument("-i", "--ip", metavar="IP", help="IP geolocation / reverse DNS")
    parser.add_argument("-u", "--username", metavar="USERNAME", help="check username across platforms")
    parser.add_argument("-e", "--email", metavar="EMAIL", help="email mail-setup / Gravatar / breach check")
    parser.add_argument("--smtp", action="store_true", help="with -e: also probe the mailbox via SMTP RCPT TO")
    parser.add_argument("--hibp-key", metavar="KEY", help="with -e: HaveIBeenPwned API key for a breach check")
    parser.add_argument("-o", "--export", choices=("json", "csv", "txt"), help="save the report to a file")
    parser.add_argument("-v", "--version", action="store_true", help="show version and exit")
    return parser


def run_cli(args: argparse.Namespace) -> bool:
    """Returns True if a direct-mode action was taken (so main() can skip the menu)."""
    if args.version:
        from version import __version__
        print(f"PyOSINT v{__version__}")
        return True

    if args.domain:
        from modules import domain as domain_module
        target = clean_domain(args.domain)
        if not is_valid_domain(target):
            print(warn(f"'{target}' does not look like a valid domain name."))
            return True
        domain_module.run(target, export=args.export)
        return True

    if args.dns:
        from modules import dns as dns_module
        target = clean_domain(args.dns)
        if not is_valid_domain(target):
            print(warn(f"'{target}' does not look like a valid domain name."))
            return True
        dns_module.run(target, export=args.export)
        return True

    if args.ip:
        from modules import ip as ip_module
        if not is_valid_ip(args.ip):
            print(warn(f"'{args.ip}' is not a valid IP address."))
            return True
        ip_module.run(args.ip, export=args.export)
        return True

    if args.username:
        from modules import username as username_module
        if not is_valid_username(args.username):
            print(warn("Invalid username: only letters, digits, '.', '_' and '-' are allowed."))
            return True
        username_module.run(args.username, export=args.export)
        return True

    if args.email:
        from modules import email as email_module
        if not is_valid_email(args.email):
            print(warn(f"'{args.email}' does not look like a valid email address."))
            return True
        email_module.run(args.email, do_smtp=args.smtp, hibp_api_key=args.hibp_key, export=args.export)
        return True

    return False


MENU_OPTIONS = {
    "1": ("Domain report (WHOIS, DNS, tech, security headers)", "domain"),
    "2": ("DNS records only", "dns"),
    "3": ("IP geolocation / reverse DNS", "ip"),
    "4": ("Username across platforms", "username"),
    "5": ("Email mail-setup / Gravatar / breach check", "email"),
}


def interactive_menu() -> None:
    while True:
        print(bold("\nPyOSINT menu"))
        for key, (label, _mod) in MENU_OPTIONS.items():
            print(f"  {key}. {label}")
        print("  0. exit")

        choice = ask("\n>>> ").strip()
        if choice == "0":
            print(cyan("bye"))
            return
        option = MENU_OPTIONS.get(choice)
        if not option:
            print(warn("Invalid choice."))
            continue

        _label, mod_name = option
        try:
            if mod_name == "domain":
                from modules import domain as mod
            elif mod_name == "dns":
                from modules import dns as mod
            elif mod_name == "ip":
                from modules import ip as mod
            elif mod_name == "username":
                from modules import username as mod
            else:
                from modules import email as mod
            mod.interactive()
        except KeyboardInterrupt:
            print(warn("\nCancelled."))
        except Exception as error:  # keep the menu alive if one module crashes
            print(warn(f"The tool stopped because of an error: {type(error).__name__}: {error}"))


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    if run_cli(args):
        return

    print_banner()
    try:
        interactive_menu()
    except KeyboardInterrupt:
        print(warn("\nInterrupted."))
        sys.exit(130)


if __name__ == "__main__":
    main()
