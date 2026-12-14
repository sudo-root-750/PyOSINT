# PyOSINT

A small, dependency-free passive OSINT toolkit in Python. Everything uses
only the standard library — no `requirements.txt` installs needed.

> Use this only on domains, IPs, usernames, email addresses, phone numbers
> and files you own or are authorized to assess. Every network module is
> read-only and uses information that is already public (DNS, WHOIS, HTTP
> responses, certificate logs, public Gravatar profiles); the phone module
> reads only publicly published numbering-plan data (never a third-party
> reverse-lookup service); the file module reads only the metadata already
> embedded in a file you point it at.

## Install

```bash
git clone <this repo>
cd PyOSINT
python3 main.py
```

No `pip install` is required. `requirements.txt` is kept only to document
that nothing third-party is needed (and to note one optional package for
future phone-number support).

## Usage

Interactive menu:

```bash
python main.py
```

Direct commands:

```bash
python main.py -d example.com          # full domain report
python main.py --dns example.com       # DNS records only
python main.py -i 8.8.8.8              # IP geolocation / reverse DNS
python main.py -u someuser             # username presence across platforms
python main.py -e user@example.com     # email mail-setup / Gravatar / breach check
python main.py -e user@example.com --smtp --hibp-key YOUR_KEY
python main.py -p +989123456789        # phone number intelligence
python main.py -p 09123456789 --default-cc 98   # local-format number, assume a country
python main.py -f photo.jpg            # image/video/text file metadata (EXIF, GPS, MP4 tags, ...)
python main.py -d example.com -o json  # export any report (json/csv/txt)
```

Or just run `python main.py` for the interactive menu, grouped into **Network** (domain/DNS/IP), **People** (username/email/phone), and **Files** (image/video/text metadata).

## Modules

| Module              | What it does |
|---------------------|--------------|
| `modules/domain.py`  | WHOIS (registrar, creation/expiry dates, name servers), certificate-transparency subdomain discovery, HTTP security-header grading, `security.txt` check, and a Wappalyzer-style technology fingerprint (CMS, JS framework, CDN, web server, ...). |
| `modules/dns.py`     | A/AAAA/MX/NS/TXT/CAA/SOA records, via a minimal built-in DNS client (no `dnspython` dependency). |
| `modules/ip.py`      | Reverse DNS, free keyless geolocation/ASN lookup (ip-api.com), and private/reserved-range detection. |
| `modules/username.py`| Checks a username against ~35 well-known platforms (GitHub, Reddit, Instagram, Telegram, ...) in parallel. Only reports "exists / doesn't exist" — no profile scraping. |
| `modules/email.py`   | Validates syntax, classifies the domain (free / disposable / corporate), checks MX/SPF/DMARC, checks Gravatar, optionally probes the mail server (SMTP `RCPT TO`) for mailbox existence, and optionally checks HaveIBeenPwned (your own API key required). |
| `modules/phone.py`   | What the number *itself* says: validity, country, original carrier/region (Iran: detailed; elsewhere: basic unless `phonenumbers` is installed), line type, approximate timezone, and standard E.164/international/national formatting. Also checks a number against a **local** CSV you maintain yourself — never a third-party "who called me" service. |
| `modules/file_osint.py` | Reads the metadata already embedded in one image/video/text file: JPEG/PNG EXIF (camera make/model, timestamps, **GPS coordinates**), MP4/MOV container metadata (creation time, duration, dimensions, device make/model/software, and the same embedded **GPS** that iPhones write into videos), and for text files, a scan for embedded emails/IPs/URLs and lines that look like a leaked credential. |

## Configuration

Everything in `config.py` can be overridden with an environment variable
of the same name — nothing to edit in source:

| Variable | Default | Purpose |
|---|---|---|
| `PYOSINT_TIMEOUT` | `6` | Network timeout (seconds) for most requests |
| `PYOSINT_MAX_WORKERS` | `25` | Parallel workers for the username scan |
| `PYOSINT_DNS_SERVER` | `1.1.1.1` | DNS resolver used for raw UDP queries (MX/TXT/CAA/...) |
| `HIBP_API_KEY` | *(unset)* | HaveIBeenPwned API key for the email breach check |
| `PYOSINT_NO_COLOR` / `NO_COLOR` | *(unset)* | Disable ANSI colors |
| `PYOSINT_REPORTS_DIR` | `.` | Where exported reports are written |
| `PYOSINT_PHONE_BLOCKLIST` | `phone_blocklist.csv` | Your own local CSV of numbers to flag (one number per line) |
| `PYOSINT_FILE_TEXT_SCAN_LIMIT` | `2000000` | Max bytes of a text file scanned for emails/IPs/URLs/credential mentions |

## Exporting reports

Every module can save its report with `-o json`, `-o csv`, or `-o txt`
(or interactively, when asked). Reports include a `generated_at` UTC
timestamp.

## What this deliberately does NOT do

- No brute-forcing, exploitation, or anything beyond a single read-only request per check.
- No scraping of a person's name, address, or phone number from a username or email.
- No cross-platform "Holehe"-style account enumeration via password-reset probing for email — that technique needs per-site reverse engineering to stay accurate and edges toward building a profile of a person, so it's left out on purpose.
- The SMTP mailbox check only sends `HELO`/`MAIL FROM`/`RCPT TO` and disconnects — it never sends an actual message.
- The phone module never resolves a number to a person's name/address/social accounts (no reverse lookup, no third-party "who called me" service) — only what the number's own structure publicly indicates, plus your own local report list if you keep one.
- The file module only reads metadata that is already embedded in the file you give it — it doesn't look anything up online, doesn't identify people in a photo, and doesn't touch EXE/DOCX/PDF or other formats outside image/video/text.

## Limitations (so you don't get surprised)

- The username scan depends on ~35 sites' current page structure; a site
  redesign can make its result wrong until the signature is updated.
- SMTP mailbox probing is blocked by many networks (outbound port 25) and
  is unreliable against catch-all mail domains — these show up as
  `inconclusive`, not a false positive.
- WHOIS output format varies a lot by TLD/registry; common fields are
  parsed, but the raw response is always included too.
- `ip-api.com`'s free tier is rate-limited (45 requests/minute); heavy use
  will eventually get throttled.
- The phone module's detailed carrier/region data only covers Iran out of
  the box; everywhere else gets country + basic validity unless you
  `pip install phonenumbers`, after which it's used automatically.
- Carrier is the number's *original* allocation, never the current one —
  Mobile Number Portability lets a subscriber switch carriers and keep
  their number.
- The image/video metadata readers are small, hand-written EXIF/TIFF, PNG-
  chunk and MP4-box parsers (no Pillow/exifread/ffprobe) covering the tags
  that matter for OSINT, not a full implementation of any of these
  formats — an exotic encoder or a corrupted file may yield partial or no
  metadata rather than an error.
- A file stripped of its metadata (most social platforms strip EXIF/GPS on
  upload) will correctly show nothing to find — that's not a bug, it's the
  point of checking.
