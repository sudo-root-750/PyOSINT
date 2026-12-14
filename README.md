# 🕵️ PyOSINT

**A lightweight, dependency-free passive OSINT toolkit, written entirely in Python.**

PyOSINT gathers publicly available intelligence on domains, IP addresses, usernames, email addresses, and phone numbers, and extracts hidden metadata from image, video, and text files — all using only the Python standard library.

**Current version:** `1.1.0`

---

## ⚠️ Responsible Use

> PyOSINT is intended for authorized security research, digital-footprint audits, and personal due diligence.
> Use it only on domains, IP addresses, usernames, email addresses, phone numbers, and files that **you own or are explicitly authorized to assess.**

Every network module is strictly **read-only** and relies solely on information that is already public (DNS, WHOIS, HTTP responses, Certificate Transparency logs, public Gravatar profiles). The phone module reads only publicly published numbering-plan data — never a third-party reverse-lookup service. The file module reads only the metadata already embedded in the file you point it at.

---

## ✨ Features

| Module | Description |
|---|---|
| 🌐 **Domain** | WHOIS lookup, Certificate Transparency subdomain discovery, HTTP security-header grading, `security.txt` detection, and Wappalyzer-style technology fingerprinting (CMS, JS framework, CDN, web server, and more). |
| 🧬 **DNS** | A / AAAA / MX / NS / TXT / CAA / SOA record lookups via a self-contained, hand-written DNS client — no `dnspython` dependency. |
| 📍 **IP Address** | Reverse DNS, free keyless geolocation & ASN lookup, and private/reserved-range detection. |
| 👤 **Username** | Checks a username's presence across ~35 well-known platforms (GitHub, Reddit, Instagram, Telegram, and more) concurrently. Reports existence only — no profile scraping. |
| 📧 **Email** | Syntax validation, domain classification (free / disposable / corporate), MX/SPF/DMARC verification, Gravatar lookup, optional SMTP mailbox probing, and optional HaveIBeenPwned breach check. |
| 📞 **Phone Number** *(new in 1.1.0)* | Validity, country of origin, original carrier/region, line type, approximate timezone, and standard E.164/international/national formatting. Detailed carrier data for Iran; worldwide coverage improves automatically if `phonenumbers` is installed. |
| 🖼️ **File Metadata** *(new in 1.1.0)* | Extracts embedded metadata from images, videos, and text files — including EXIF data and **GPS coordinates** from photos, MP4/MOV container metadata (device make/model, timestamps, dimensions, and embedded GPS), and a scan of text files for emails, IPs, URLs, and possible leaked credentials. |

---

## 📦 Installation

```bash
git clone <this repository>
cd PyOSINT
python3 main.py
```

No `pip install` is required — PyOSINT runs entirely on the Python standard library (3.9+). `requirements.txt` documents this and notes one *optional* package.

**Optional enhancement:**

```bash
pip install phonenumbers
```

If installed, the phone module automatically switches to Google's `libphonenumber` for high-accuracy, worldwide carrier/timezone/validation data.

---

## 🚀 Usage

### Interactive Menu

```bash
python main.py
```

Launches a categorized menu:

```
 Network
   1. Domain report
   2. DNS records only
   3. IP geolocation / reverse DNS

 People
   4. Username across platforms
   5. Email mail-setup / Gravatar / breach check
   6. Phone number intelligence

 Files
   7. File metadata — image / video / text
```

### Direct Commands

```bash
python main.py -d example.com                      # Full domain report
python main.py --dns example.com                   # DNS records only
python main.py -i 8.8.8.8                           # IP geolocation / reverse DNS
python main.py -u someuser                          # Username check across platforms
python main.py -e user@example.com                  # Email intelligence
python main.py -e user@example.com --smtp --hibp-key YOUR_KEY
python main.py -p +989123456789                     # Phone number intelligence
python main.py -p 09123456789 --default-cc 98       # Local-format number, assumed country
python main.py -f photo.jpg                         # Image/video/text metadata
python main.py -d example.com -o json               # Export any report (json / csv / txt)
```

---

## ⚙️ Configuration

All settings in `config.py` can be overridden via environment variables — no source edits required:

| Variable | Default | Purpose |
|---|---|---|
| `PYOSINT_TIMEOUT` | `6` | Network timeout (seconds) for most requests |
| `PYOSINT_MAX_WORKERS` | `25` | Parallel worker threads for the username scan |
| `PYOSINT_DNS_SERVER` | `1.1.1.1` | DNS resolver used for raw UDP queries |
| `HIBP_API_KEY` | *(unset)* | HaveIBeenPwned API key for the email breach check |
| `PYOSINT_NO_COLOR` / `NO_COLOR` | *(unset)* | Disable ANSI terminal colors |
| `PYOSINT_REPORTS_DIR` | `.` | Directory where exported reports are written |
| `PYOSINT_PHONE_BLOCKLIST` | `phone_blocklist.csv` | Your own local CSV of flagged numbers |
| `PYOSINT_FILE_TEXT_SCAN_LIMIT` | `2000000` | Max bytes of a text file scanned for emails/IPs/URLs/credentials |

---

## 📤 Exporting Reports

Every module supports exporting its findings with `-o json`, `-o csv`, or `-o txt` (or interactively, when prompted). All exported reports include a `generated_at` UTC timestamp.

---

## 🚫 What PyOSINT Deliberately Does *Not* Do

- ❌ No brute-forcing, exploitation, or intrusive requests — every check is a single, read-only lookup.
- ❌ No scraping of a person's real name, address, or phone number from a username or email.
- ❌ No cross-platform "Holehe"-style account enumeration via password-reset probing — this technique is unreliable and edges toward profiling a person, so it is intentionally excluded.
- ❌ The SMTP mailbox check only sends `HELO` / `MAIL FROM` / `RCPT TO` and disconnects — it never sends an actual message.
- ❌ The phone module never resolves a number to a person's identity, address, or social accounts — only what the number's structure publicly indicates, plus your own local report list, if you keep one.
- ❌ The file module never looks anything up online, never identifies people in a photo, and does not process executable, document, or archive formats — image, video, and text only.

---

## 📌 Known Limitations

- The username scan depends on each site's current page structure; a redesign may require a signature update.
- SMTP mailbox probing is blocked on many networks (outbound port 25) and is unreliable against catch-all domains — these report as `inconclusive`, not a false positive.
- WHOIS output format varies significantly by TLD/registry; common fields are parsed, and the raw response is always included.
- `ip-api.com`'s free tier is rate-limited (45 requests/minute).
- Detailed phone carrier/region data currently covers Iran only; install `phonenumbers` for full worldwide detail.
- Reported carrier is always the number's *original* allocation — Mobile Number Portability (MNP) lets a subscriber switch carriers while keeping their number.
- Image/video metadata readers are small, hand-written EXIF/TIFF, PNG-chunk, and MP4-box parsers (no Pillow/exifread/ffprobe); they cover the tags relevant to OSINT, not the full specification of any format.
- A file that has already been stripped of its metadata (as most social platforms do on upload) will correctly report nothing — that is expected behavior, not a bug.

---

## 📁 Project Structure

```
PyOSINT/
├── main.py                 # CLI entry point & interactive menu
├── config.py                # Central, environment-overridable configuration
├── version.py
├── requirements.txt
├── modules/
│   ├── domain.py
│   ├── dns.py
│   ├── ip.py
│   ├── username.py
│   ├── email.py
│   ├── phone.py
│   └── file_osint.py
└── utils/
    ├── banner.py
    ├── colors.py
    └── helpers.py
```

---

## 📜 License

Add your preferred license here before distributing this project.

---

<p align="center"><sub>Built for authorized security research and digital-footprint awareness only.</sub></p>
