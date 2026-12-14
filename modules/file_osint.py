"""
File module: what a single image, video, or text file reveals about
itself -- camera/device make & model, software, embedded GPS coordinates,
capture/creation timestamps (images: EXIF; video: the MP4/MOV container's
own metadata atoms), and for text files, a scan for emails/IPs/URLs and
lines that look like a leaked credential.

Why this matters for OSINT: phones routinely embed exact GPS coordinates
in both photos (EXIF GPSInfo) and videos (the QuickTime/MP4 container's
own location atom) -- this is the single most common way people
unintentionally reveal where they were. This module reads that data back
out, the same way any photo you post publicly can be read by anyone else.

Only the standard library is used -- no Pillow/exifread/ffprobe. The
EXIF/TIFF, PNG-chunk and MP4-box parsers here are small, best-effort
binary readers, not a full implementation of any of these formats: they
cover the tags/atoms that matter for OSINT and are written to fail
quietly (return what they found, say what they couldn't) rather than
crash on an exotic or corrupted file.
"""
from __future__ import annotations

import re
import struct
from datetime import datetime, timezone
from pathlib import Path

import config
from utils.colors import bold, cyan, info, ok, warn
from utils.helpers import ask, save_report, timestamp

# --------------------------------------------------------------------- #
# Shared TIFF/EXIF reader (used by both JPEG's APP1 segment and PNG's
# eXIf chunk -- both carry the exact same raw TIFF structure).
# --------------------------------------------------------------------- #

_TIFF_TYPE_SIZES = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8}


def _parse_tiff(data: bytes) -> dict:
    if len(data) < 8 or data[:2] not in (b"II", b"MM"):
        return {}
    endian = "<" if data[:2] == b"II" else ">"
    try:
        magic, = struct.unpack(endian + "H", data[2:4])
        if magic != 42:
            return {}
        ifd_offset, = struct.unpack(endian + "I", data[4:8])
    except struct.error:
        return {}

    def decode_value(typ: int, count: int, raw: bytes):
        if typ == 2:  # ASCII
            return raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
        if typ == 3:  # SHORT
            vals = struct.unpack(endian + ("H" * count), raw[:2 * count])
            return vals[0] if count == 1 else list(vals)
        if typ == 4:  # LONG
            vals = struct.unpack(endian + ("I" * count), raw[:4 * count])
            return vals[0] if count == 1 else list(vals)
        if typ == 5:  # RATIONAL: pairs of (numerator, denominator) LONGs
            vals = []
            for i in range(count):
                try:
                    num, den = struct.unpack(endian + "II", raw[i * 8:i * 8 + 8])
                    vals.append(num / den if den else 0.0)
                except struct.error:
                    vals.append(0.0)
            return vals[0] if count == 1 else vals
        return raw

    def read_ifd(offset: int) -> dict:
        entries = {}
        if offset < 0 or offset + 2 > len(data):
            return entries
        try:
            count, = struct.unpack(endian + "H", data[offset:offset + 2])
        except struct.error:
            return entries
        pos = offset + 2
        for _ in range(count):
            if pos + 12 > len(data):
                break
            try:
                tag, typ, cnt = struct.unpack(endian + "HHI", data[pos:pos + 8])
            except struct.error:
                break
            raw_inline = data[pos + 8:pos + 12]
            size = _TIFF_TYPE_SIZES.get(typ, 1) * cnt
            if size <= 4:
                value_bytes = raw_inline
            else:
                try:
                    value_offset, = struct.unpack(endian + "I", raw_inline)
                except struct.error:
                    pos += 12
                    continue
                if value_offset < 0 or value_offset + size > len(data):
                    pos += 12
                    continue
                value_bytes = data[value_offset:value_offset + size]
            entries[tag] = decode_value(typ, cnt, value_bytes)
            pos += 12
        return entries

    ifd0 = read_ifd(ifd_offset)
    result = {
        "make": ifd0.get(0x010F),
        "model": ifd0.get(0x0110),
        "software": ifd0.get(0x0131),
        "datetime": ifd0.get(0x0132),
        "orientation": ifd0.get(0x0112),
    }

    exif_ptr = ifd0.get(0x8769)
    if isinstance(exif_ptr, int):
        exif_ifd = read_ifd(exif_ptr)
        result["datetime_original"] = exif_ifd.get(0x9003)
        result["lens_model"] = exif_ifd.get(0xA434)

    gps_ptr = ifd0.get(0x8825)
    if isinstance(gps_ptr, int):
        gps_ifd = read_ifd(gps_ptr)
        lat, lat_ref = gps_ifd.get(0x0002), gps_ifd.get(0x0001)
        lon, lon_ref = gps_ifd.get(0x0004), gps_ifd.get(0x0003)
        if isinstance(lat, list) and len(lat) == 3 and isinstance(lon, list) and len(lon) == 3:
            lat_dec = lat[0] + lat[1] / 60 + lat[2] / 3600
            lon_dec = lon[0] + lon[1] / 60 + lon[2] / 3600
            if lat_ref == "S":
                lat_dec = -lat_dec
            if lon_ref == "W":
                lon_dec = -lon_dec
            result["gps_latitude"] = round(lat_dec, 6)
            result["gps_longitude"] = round(lon_dec, 6)
            result["gps_maps_url"] = f"https://maps.google.com/?q={lat_dec:.6f},{lon_dec:.6f}"

    return {k: v for k, v in result.items() if v not in (None, "", b"")}


# --------------------------------------------------------------------- #
# Image readers
# --------------------------------------------------------------------- #

def parse_jpeg(data: bytes) -> dict:
    if data[:2] != b"\xff\xd8":
        return {}
    pos = 2
    while pos + 2 <= len(data):
        if data[pos] != 0xFF:
            break
        marker = data[pos + 1]
        if marker in (0xD8, 0xD9, 0x01) or 0xD0 <= marker <= 0xD7:
            pos += 2
            continue
        if marker == 0xDA:  # start of scan -- compressed image data follows
            break
        if pos + 4 > len(data):
            break
        try:
            seg_len, = struct.unpack(">H", data[pos + 2:pos + 4])
        except struct.error:
            break
        seg_start, seg_end = pos + 4, pos + 2 + seg_len
        if marker == 0xE1 and data[seg_start:seg_start + 6] == b"Exif\x00\x00":
            return _parse_tiff(data[seg_start + 6:seg_end])
        pos = seg_end
    return {}


def parse_png(data: bytes) -> dict:
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        return {}
    pos = 8
    text_chunks: dict = {}
    exif: dict = {}
    while pos + 8 <= len(data):
        try:
            length, = struct.unpack(">I", data[pos:pos + 4])
        except struct.error:
            break
        ctype = data[pos + 4:pos + 8].decode("ascii", errors="replace")
        payload = data[pos + 8:pos + 8 + length]
        if ctype == "tEXt" and b"\x00" in payload:
            key, _, value = payload.partition(b"\x00")
            text_chunks[key.decode("latin-1", errors="replace")] = value.decode("latin-1", errors="replace")
        elif ctype == "iTXt":
            parts = payload.split(b"\x00", 4)
            if len(parts) == 5:
                text_chunks[parts[0].decode("utf-8", errors="replace")] = parts[4].decode("utf-8", errors="replace")
        elif ctype == "eXIf":
            exif = _parse_tiff(payload)
        elif ctype == "IEND":
            break
        pos += 8 + length + 4  # header + payload + 4-byte CRC
    result = dict(exif)
    if text_chunks:
        result["png_text_chunks"] = text_chunks
    return result


# --------------------------------------------------------------------- #
# MP4 / MOV (QuickTime) box reader
# --------------------------------------------------------------------- #

# Boxes known to hold raw sample/codec data, never further boxes -- every
# other box type is tried as a container. A non-container type that slips
# through just yields no useful children; it can't corrupt anything else.
_LEAF_BOX_TYPES = {
    "mvhd", "tkhd", "mdhd", "hdlr", "vmhd", "smhd", "dref", "stsd",
    "stts", "stsc", "stsz", "stz2", "stco", "co64", "stss", "ctts",
    "elst", "esds", "avcC", "hvcC", "data", "keys", "free", "skip",
    "ftyp", "mdat", "pasp", "colr", "btrt", "uuid",
}
_QT_EPOCH_OFFSET = 2082844800  # seconds between 1904-01-01 and the Unix epoch


def _walk_mp4_boxes(data: bytes, start: int, end: int, max_depth: int = 8) -> list:
    boxes = []
    if max_depth <= 0:
        return boxes
    pos = start
    while pos + 8 <= end:
        try:
            size, = struct.unpack(">I", data[pos:pos + 4])
        except struct.error:
            break
        btype = data[pos + 4:pos + 8].decode("latin-1", errors="replace")
        header_size = 8
        if size == 1:
            if pos + 16 > end:
                break
            try:
                size, = struct.unpack(">Q", data[pos + 8:pos + 16])
            except struct.error:
                break
            header_size = 16
        elif size == 0:
            size = end - pos
        if size < header_size or pos + size > end:
            break
        payload_start, payload_end = pos + header_size, pos + size
        payload = data[payload_start:payload_end]
        children = []
        if btype not in _LEAF_BOX_TYPES and len(payload) >= 8:
            # 'meta' is a "full box": 4 extra version/flags bytes before its children.
            inner_start = payload_start + 4 if btype == "meta" else payload_start
            children = _walk_mp4_boxes(data, inner_start, payload_end, max_depth - 1)
        boxes.append({"type": btype, "payload": payload, "children": children})
        pos = payload_end
    return boxes


def _find_box(boxes: list, type_name: str) -> dict | None:
    for box in boxes:
        if box["type"] == type_name:
            return box
    return None


def _find_all_boxes(boxes: list, type_name: str) -> list:
    return [b for b in boxes if b["type"] == type_name]


_ISO6709_RE = re.compile(r"^([+\-]\d+\.?\d*)([+\-]\d+\.?\d*)([+\-]\d+\.?\d*)?/?$")


def _parse_iso6709(text: str) -> dict:
    match = _ISO6709_RE.match(text.strip())
    if not match:
        return {}
    lat, lon, alt = match.groups()
    result = {"gps_latitude": float(lat), "gps_longitude": float(lon)}
    if alt:
        result["gps_altitude_m"] = float(alt)
    result["gps_maps_url"] = f"https://maps.google.com/?q={result['gps_latitude']},{result['gps_longitude']}"
    return result


def _parse_mvhd(payload: bytes) -> dict:
    if len(payload) < 4:
        return {}
    version = payload[0]
    try:
        if version == 1:
            creation, modification, timescale, duration = struct.unpack(">QQII", payload[4:28])
        else:
            creation, modification, timescale, duration = struct.unpack(">IIII", payload[4:20])
    except struct.error:
        return {}
    result = {}
    for raw_time, key in ((creation, "creation_time"), (modification, "modification_time")):
        if raw_time:
            try:
                result[key] = datetime.fromtimestamp(raw_time - _QT_EPOCH_OFFSET, tz=timezone.utc).isoformat()
            except (OverflowError, OSError, ValueError):
                pass
    if timescale:
        result["duration_seconds"] = round(duration / timescale, 2)
    return result


def _parse_tkhd_dimensions(payload: bytes) -> tuple | None:
    if len(payload) < 4:
        return None
    version = payload[0]
    try:
        offset = (4 + 8 + 8 + 4 + 4 + 8) if version == 1 else (4 + 4 + 4 + 4 + 4 + 4)
        offset += 8 + 2 + 2 + 2 + 2 + 36  # reserved, layer, alt_group, volume, reserved, matrix
        width_raw, height_raw = struct.unpack(">II", payload[offset:offset + 8])
    except struct.error:
        return None
    width, height = width_raw / 65536.0, height_raw / 65536.0
    return (width, height) if width > 0 and height > 0 else None


def _parse_keys(payload: bytes) -> list:
    if len(payload) < 8:
        return []
    try:
        entry_count, = struct.unpack(">I", payload[4:8])
    except struct.error:
        return []
    names, pos = [], 8
    for _ in range(entry_count):
        if pos + 8 > len(payload):
            break
        try:
            key_size, = struct.unpack(">I", payload[pos:pos + 4])
        except struct.error:
            break
        if key_size < 8 or pos + key_size > len(payload):
            break
        names.append(payload[pos + 8:pos + key_size].decode("utf-8", errors="replace"))
        pos += key_size
    return names


def _parse_ilst(items: list) -> dict:
    values = {}
    for item in items:
        try:
            index, = struct.unpack(">I", item["type"].encode("latin-1"))
        except (struct.error, UnicodeEncodeError):
            continue
        data_box = _find_box(item["children"], "data")
        if not data_box or len(data_box["payload"]) < 8:
            continue
        try:
            type_indicator, = struct.unpack(">I", data_box["payload"][:4])
        except struct.error:
            continue
        if type_indicator == 1:  # UTF-8 string
            values[index] = data_box["payload"][8:].decode("utf-8", errors="replace")
    return values


def _parse_udta(udta_box: dict) -> dict:
    result = {}
    simple_names = {
        "\xa9xyz": ("location_iso6709", True), "\xa9day": ("creation_date_tag", False),
        "\xa9swr": ("software", False), "\xa9mak": ("device_make", False),
        "\xa9mod": ("device_model", False),
    }
    for child in udta_box["children"]:
        mapping = simple_names.get(child["type"])
        if mapping and len(child["payload"]) > 4:
            key, is_location = mapping
            try:
                text_len, = struct.unpack(">H", child["payload"][:2])
            except struct.error:
                continue
            text = child["payload"][4:4 + text_len].decode("utf-8", errors="replace")
            if is_location:
                result.update(_parse_iso6709(text))
            else:
                result[key] = text

    meta = _find_box(udta_box["children"], "meta")
    if meta:
        keys_box, ilst_box = _find_box(meta["children"], "keys"), _find_box(meta["children"], "ilst")
        if keys_box and ilst_box:
            key_names = _parse_keys(keys_box["payload"])
            for index, value in _parse_ilst(ilst_box["children"]).items():
                if not (1 <= index <= len(key_names)):
                    continue
                name = key_names[index - 1]
                if "location.ISO6709" in name:
                    result.update(_parse_iso6709(value))
                elif name.endswith(".make"):
                    result["device_make"] = value
                elif name.endswith(".model"):
                    result["device_model"] = value
                elif name.endswith(".software"):
                    result["software"] = value
                elif name.endswith(".creationdate"):
                    result["creation_date_tag"] = value
    return result


def parse_mp4(data: bytes) -> dict:
    if len(data) < 12 or data[4:8] != b"ftyp":
        return {}
    boxes = _walk_mp4_boxes(data, 0, len(data))
    result: dict = {}

    moov = _find_box(boxes, "moov")
    if not moov:
        return result

    mvhd = _find_box(moov["children"], "mvhd")
    if mvhd:
        result.update(_parse_mvhd(mvhd["payload"]))

    dimensions = []
    for trak in _find_all_boxes(moov["children"], "trak"):
        tkhd = _find_box(trak["children"], "tkhd")
        if tkhd:
            dims = _parse_tkhd_dimensions(tkhd["payload"])
            if dims:
                dimensions.append(dims)
    if dimensions:
        width, height = max(dimensions, key=lambda wh: wh[0] * wh[1])
        result["dimensions"] = f"{int(width)}x{int(height)}"

    udta = _find_box(moov["children"], "udta")
    if udta:
        result.update(_parse_udta(udta))

    return result


# --------------------------------------------------------------------- #
# Text files: content scan, not binary metadata (plain text has none)
# --------------------------------------------------------------------- #

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_URL_RE = re.compile(r"https?://[^\s\"'<>]+")
_CRED_HINT_RE = re.compile(r"(password|passwd|secret|api[_-]?key|token|auth)\s*[:=]", re.IGNORECASE)


def analyze_text(data: bytes) -> dict:
    sample = data[:config.FILE_TEXT_SCAN_LIMIT]
    text, encoding_used = None, None
    for enc in ("utf-8", "utf-8-sig", "cp1256", "latin-1"):
        try:
            text = sample.decode(enc)
            encoding_used = enc
            break
        except UnicodeDecodeError:
            continue
    if text is None:
        text = sample.decode("latin-1", errors="replace")
        encoding_used = "latin-1 (forced -- could not confirm the real encoding)"

    lines = text.splitlines()
    return {
        "size_bytes": len(data),
        "encoding_guess": encoding_used,
        "line_count": len(lines),
        "word_count": len(text.split()),
        "char_count": len(text),
        "truncated_scan": len(data) > config.FILE_TEXT_SCAN_LIMIT,
        "emails_found": sorted(set(_EMAIL_RE.findall(text)))[:50],
        "ips_found": sorted(set(_IP_RE.findall(text)))[:50],
        "urls_found": sorted(set(_URL_RE.findall(text)))[:50],
        "possible_credential_mentions_at_lines": [
            i + 1 for i, line in enumerate(lines) if _CRED_HINT_RE.search(line)
        ][:50],
    }


# --------------------------------------------------------------------- #
# Dispatch + presentation
# --------------------------------------------------------------------- #

_IMAGE_EXTS = {".jpg", ".jpeg", ".png"}
_VIDEO_EXTS = {".mp4", ".mov", ".m4v", ".3gp", ".3g2", ".qt"}
_TEXT_EXTS = {".txt", ".log", ".md", ".csv", ".json", ".ini", ".cfg", ".yaml", ".yml"}


def _sniff_kind(path: Path, head: bytes) -> str:
    if head[:2] == b"\xff\xd8" or head[:8] == b"\x89PNG\r\n\x1a\n":
        return "image"
    if len(head) >= 12 and head[4:8] == b"ftyp":
        return "video"
    ext = path.suffix.lower()
    if ext in _IMAGE_EXTS:
        return "image"
    if ext in _VIDEO_EXTS:
        return "video"
    if ext in _TEXT_EXTS:
        return "text"
    try:
        head.decode("utf-8")
        return "text"
    except UnicodeDecodeError:
        return "unknown"


def gather(path_str: str) -> dict:
    path = Path(path_str).expanduser()
    report: dict = {"generated_at": timestamp(), "path": str(path)}
    if not path.is_file():
        report["error"] = "File not found."
        return report

    try:
        data = path.read_bytes()
    except OSError as error:
        report["error"] = f"Could not read file: {error}"
        return report

    report["size_bytes"] = len(data)
    kind = _sniff_kind(path, data[:65536])
    report["detected_kind"] = kind

    if kind == "image":
        if data[:2] == b"\xff\xd8":
            report["image_format"] = "JPEG"
            report["metadata"] = parse_jpeg(data)
        elif data[:8] == b"\x89PNG\r\n\x1a\n":
            report["image_format"] = "PNG"
            report["metadata"] = parse_png(data)
        else:
            report["warnings"] = ["Looks like an image by its name, but isn't a JPEG/PNG this tool can parse."]
            report["metadata"] = {}
    elif kind == "video":
        report["metadata"] = parse_mp4(data)
    elif kind == "text":
        report["metadata"] = analyze_text(data)
    else:
        report["warnings"] = ["Could not determine the file type (not a recognized image/video, nor decodable as text)."]
        report["metadata"] = {}

    meta = report.get("metadata", {})
    if kind in ("image", "video") and "gps_latitude" in meta and "gps_longitude" in meta:
        report["gps_warning"] = (
            "This file embeds GPS coordinates -- sharing it as-is reveals where it was "
            "taken/recorded. Strip metadata first if that isn't intended."
        )
    return report


def run(path_str: str, export: str | None = None) -> dict:
    print(info(f"Inspecting {path_str} ..."))
    report = gather(path_str)

    print(bold(f"\nFile report: {report['path']}"))
    print("-" * 55)
    if report.get("error"):
        print(warn(f"  {report['error']}"))
        return report

    kind = report["detected_kind"]
    print(f"  Size                : {report['size_bytes']:,} bytes")
    label = kind + (f" ({report['image_format']})" if report.get("image_format") else "")
    print(f"  Detected kind       : {label}")

    meta = report.get("metadata", {})
    if kind in ("image", "video"):
        if not meta:
            print("  No embedded metadata found (stripped, or none was ever written).")
        for key, label in (
            ("device_make", "Device/camera make"), ("make", "Device/camera make"),
            ("device_model", "Device/camera model"), ("model", "Device/camera model"),
            ("software", "Software"), ("lens_model", "Lens model"),
            ("datetime", "File timestamp (EXIF)"), ("datetime_original", "Original capture time"),
            ("creation_time", "Creation time (container)"),
            ("modification_time", "Modification time (container)"),
            ("creation_date_tag", "Creation date (tag)"),
            ("dimensions", "Dimensions"), ("duration_seconds", "Duration (seconds)"),
        ):
            if meta.get(key) not in (None, ""):
                print(f"  {label:<24}: {meta[key]}")
        if "gps_latitude" in meta and "gps_longitude" in meta:
            print(cyan(f"  GPS location        : {meta['gps_latitude']}, {meta['gps_longitude']}"))
            if meta.get("gps_maps_url"):
                print(cyan(f"    -> {meta['gps_maps_url']}"))
        if meta.get("png_text_chunks"):
            print("  PNG text chunks     :")
            for chunk_key, chunk_value in meta["png_text_chunks"].items():
                print(f"    {chunk_key}: {chunk_value}")
        if report.get("gps_warning"):
            print(warn(f"  {report['gps_warning']}"))
        for warning in report.get("warnings", []):
            print(warn(f"  {warning}"))

    elif kind == "text":
        print(f"  Encoding guess      : {meta.get('encoding_guess')}")
        print(f"  Lines / words / chars: {meta.get('line_count')} / {meta.get('word_count')} / {meta.get('char_count')}")
        if meta.get("truncated_scan"):
            print(warn(f"  File exceeds the scan limit ({config.FILE_TEXT_SCAN_LIMIT:,} bytes) -- only the start was scanned."))
        for found_key, found_label in (("emails_found", "Emails"), ("ips_found", "IPs"), ("urls_found", "URLs")):
            items = meta.get(found_key) or []
            if items:
                shown = ", ".join(items[:10])
                more = " ..." if len(items) > 10 else ""
                print(cyan(f"  {found_label} found ({len(items)}): ") + shown + more)
        if meta.get("possible_credential_mentions_at_lines"):
            print(warn(f"  Possible credential/secret mentions at line(s): {meta['possible_credential_mentions_at_lines']}"))

    else:
        for warning in report.get("warnings", []):
            print(warn(f"  {warning}"))

    if export:
        safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", Path(report["path"]).name)
        out_path = save_report(report, f"file_{safe_name}.{export}", export)
        print(ok(f"\nSaved to {out_path}"))
    return report


def interactive() -> None:
    raw = ask("Path to the image/video/text file: ")
    if not raw:
        print(warn("No path entered."))
        return
    fmt = ask("Export report? (json/csv/txt/Enter = skip): ").lower()
    run(raw, export=fmt if fmt in ("json", "csv", "txt") else None)
