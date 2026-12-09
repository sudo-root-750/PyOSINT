"""
Username module: checks whether a username is registered across a set of
well-known platforms, the way Sherlock/WhatsMyName do. Standard library
only (urllib + concurrent.futures for parallel checks).

Scope: answers one narrow question per site -- "does an account with this
username exist?". It does not scrape profile content, resolve a username
to a real name/address, or build any other kind of dossier on a person.
Use it on your own usernames or authorized recon, not to track someone.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field

import config
from utils.colors import bold, cyan, grey, green, info, ok, red, warn, yellow
from utils.helpers import ask, http_get, is_valid_username, save_report, timestamp


@dataclass
class Site:
    name: str
    url: str                      # "{u}" is replaced with the username
    found_status: tuple = (200,)
    missing_markers: tuple = ()   # strings whose presence means "not found"


SITES: list[Site] = [
    Site("GitHub", "https://github.com/{u}"),
    Site("GitLab", "https://gitlab.com/{u}"),
    Site("Reddit", "https://www.reddit.com/user/{u}/about.json",
         missing_markers=('"error": 404', '"error":404')),
    Site("Instagram", "https://www.instagram.com/{u}/",
         missing_markers=("Sorry, this page isn't available",)),
    Site("Twitter / X", "https://x.com/{u}",
         missing_markers=("doesn’t exist",)),
    Site("TikTok", "https://www.tiktok.com/@{u}",
         missing_markers=("Couldn't find this account",)),
    Site("YouTube", "https://www.youtube.com/@{u}"),
    Site("Telegram", "https://t.me/{u}",
         missing_markers=("If you have Telegram, you can contact",)),
    Site("Pinterest", "https://www.pinterest.com/{u}/"),
    Site("Twitch", "https://www.twitch.tv/{u}",
         missing_markers=("Sorry. Unless you've got a time machine",)),
    Site("Steam", "https://steamcommunity.com/id/{u}",
         missing_markers=("The specified profile could not be found",)),
    Site("Medium", "https://medium.com/@{u}"),
    Site("DeviantArt", "https://www.deviantart.com/{u}",
         missing_markers=("not found on DeviantArt",)),
    Site("SoundCloud", "https://soundcloud.com/{u}"),
    Site("Vimeo", "https://vimeo.com/{u}"),
    Site("Flickr", "https://www.flickr.com/people/{u}"),
    Site("Dev.to", "https://dev.to/{u}"),
    Site("HackerNews", "https://news.ycombinator.com/user?id={u}",
         missing_markers=("No such user.",)),
    Site("Keybase", "https://keybase.io/{u}",
         missing_markers=("User not found",)),
    Site("Docker Hub", "https://hub.docker.com/u/{u}"),
    Site("npm", "https://www.npmjs.com/~{u}"),
    Site("PyPI", "https://pypi.org/user/{u}/"),
    Site("Replit", "https://replit.com/@{u}"),
    Site("Product Hunt", "https://www.producthunt.com/@{u}"),
    Site("Letterboxd", "https://letterboxd.com/{u}/"),
    Site("Spotify", "https://open.spotify.com/user/{u}"),
    Site("Facebook", "https://www.facebook.com/{u}"),
    Site("Codeforces", "https://codeforces.com/profile/{u}",
         missing_markers=("said that user", "currently not found")),
    Site("LeetCode", "https://leetcode.com/{u}/"),
    Site("Kaggle", "https://www.kaggle.com/{u}"),
    Site("Linktree", "https://linktr.ee/{u}",
         missing_markers=("This link doesn't exist",)),
    Site("BitBucket", "https://bitbucket.org/{u}/"),
    Site("SourceForge", "https://sourceforge.net/u/{u}/profile/"),
    Site("Quora", "https://www.quora.com/profile/{u}"),
    Site("Tumblr", "https://{u}.tumblr.com/",
         missing_markers=("there's nothing here",)),
    Site("Blogger", "https://{u}.blogspot.com/"),
]


@dataclass
class SiteResult:
    site: str
    url: str
    status: str   # "found" | "not_found" | "error"
    detail: str = ""


def _check_one(site: Site, username: str) -> SiteResult:
    url = site.url.format(u=username)
    status, _headers, body, _cookies = http_get(url, timeout=config.TIMEOUT, max_bytes=400_000)
    if status is None:
        return SiteResult(site.name, url, "error", "network error / timeout")
    text = body.decode("utf-8", errors="ignore") if body else ""
    if site.missing_markers and any(marker in text for marker in site.missing_markers):
        return SiteResult(site.name, url, "not_found", "marker matched")
    if status == 404:
        return SiteResult(site.name, url, "not_found", "HTTP 404")
    if status in site.found_status:
        return SiteResult(site.name, url, "found", f"HTTP {status}")
    return SiteResult(site.name, url, "not_found", f"HTTP {status}")


def scan(username: str, sites: list[Site] = SITES, max_workers: int | None = None) -> list[SiteResult]:
    results: dict[str, SiteResult] = {}
    with ThreadPoolExecutor(max_workers=max_workers or config.MAX_WORKERS) as pool:
        future_map = {pool.submit(_check_one, site, username): site.name for site in sites}
        for future in as_completed(future_map):
            name = future_map[future]
            try:
                results[name] = future.result()
            except Exception as error:
                results[name] = SiteResult(name, "", "error", str(error))
    return [results[site.name] for site in sites]


def run(username: str, export: str | None = None) -> dict:
    print(info(f"Checking {len(SITES)} platforms for '{username}' ..."))
    results = scan(username)

    found = [r for r in results if r.status == "found"]
    not_found = [r for r in results if r.status == "not_found"]
    errors = [r for r in results if r.status == "error"]

    print(bold(f"\nUsername results: {username}"))
    print("-" * 55)
    for r in results:
        if r.status == "found":
            mark = green("[+] FOUND    ")
        elif r.status == "not_found":
            mark = grey("[-] not found")
        else:
            mark = yellow("[?] error    ")
        line = f"{mark} {r.site:<16}"
        if r.status == "found":
            line += f" {r.url}"
        print(line)

    print("-" * 55)
    print(f"Found: {len(found)}   Not found: {len(not_found)}   Errors: {len(errors)}")
    if errors:
        print(warn("Some sites could not be reached (network block, rate limit, or page changed)."))

    report = {
        "generated_at": timestamp(),
        "username": username,
        "found": [r.site for r in found],
        "results": [{"site": r.site, "url": r.url, "status": r.status, "detail": r.detail} for r in results],
    }
    if export:
        path = save_report(report, f"username_{username}.{export}", export)
        print(ok(f"\nSaved to {path}"))
    return report


def interactive() -> None:
    username = ask("Username to check: ")
    if not username:
        print(warn("No username entered."))
        return
    if not is_valid_username(username):
        print(warn("Invalid username: only letters, digits, '.', '_' and '-' are allowed."))
        return
    fmt = ask("Export report? (json/csv/txt/Enter = skip): ").lower()
    run(username, export=fmt if fmt in ("json", "csv", "txt") else None)
