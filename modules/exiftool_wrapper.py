"""
exiftool_wrapper.py — Wraps Phil Harvey's ExifTool for deep/advanced metadata
extraction across 180+ file formats, including video (MP4/MOV/AVI), RAW camera
formats (CR2/NEF/ARW/DNG...), and embedded maker-notes that Pillow/exifread
don't expose.

Why this matters for the toolkit:
  - Camera SERIAL NUMBERS: maker-note tags like SerialNumber/InternalSerialNumber
    can link an image back to a specific physical device — huge for
    attribution in an investigation. Pillow/exifread generally don't surface these.
  - VIDEO metadata: phones embed GPS/timestamps in MP4/MOV containers the same
    way they do in JPEGs, but Pillow can't touch video at all.
  - GROUP-TAGGED output (-G flag): ExifTool labels every tag with which
    metadata segment it came from (EXIF, XMP, IPTC, ICC, MakerNotes, File...).
    This is exactly what we need to detect *selective* scrubbing — e.g. EXIF
    wiped but XMP or MakerNotes left intact.
  - "FileModifyDate" etc. from the same tool call as the embedded tags means
    one consistent timestamp source instead of juggling stat() separately.

We shell out to the actual `exiftool` binary (industry standard, used
in real investigations) rather than reimplementing tag parsing — the point
of this module is to plug the real tool into the pipeline, not fake it.
"""
import json
import shutil
import subprocess


EXIFTOOL_PATH = shutil.which("exiftool")


def is_available():
    return EXIFTOOL_PATH is not None


def run_exiftool(filepath, extra_args=None):
    """Run exiftool with grouped, JSON output. Returns parsed dict (first
    element of exiftool's JSON array) or an error dict."""
    if not is_available():
        return {"error": "exiftool binary not found on PATH. Install with: "
                          "apt-get install libimage-exiftool-perl (Linux) or "
                          "see https://exiftool.org for other platforms."}

    args = [EXIFTOOL_PATH, "-j", "-G1", "-a", "-u", "-n"]
    # -j        JSON output
    # -G1       group tags by category (EXIF, XMP, MakerNotes, File, IPTC...)
    # -a        allow duplicate tag names (different groups can share a name)
    # -u        show unknown tags too — don't hide anything from an examiner
    # -n        numeric output for GPS etc. (we convert/format ourselves)
    if extra_args:
        args.extend(extra_args)
    args.append(filepath)

    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=30)
        if result.returncode not in (0, 1):  # exiftool uses 1 for warnings, still usable
            return {"error": f"exiftool exited with code {result.returncode}: {result.stderr.strip()}"}
        data = json.loads(result.stdout)
        return data[0] if data else {"error": "No metadata returned"}
    except subprocess.TimeoutExpired:
        return {"error": "exiftool timed out after 30s (corrupt or unusually large file?)"}
    except json.JSONDecodeError:
        return {"error": "Could not parse exiftool output", "raw_stderr": result.stderr.strip()}
    except Exception as e:
        return {"error": str(e)}


def group_by_segment(raw_tags):
    """ExifTool with -G1 prefixes each key like 'EXIF:Make' or
    'MakerNotes:SerialNumber'. Reorganize into {segment: {tag: value}} so the
    report can show which metadata segment each fact came from — this is the
    key structure for spotting selective scrubbing."""
    segments = {}
    for key, value in raw_tags.items():
        if ":" in key:
            segment, tag = key.split(":", 1)
        else:
            segment, tag = "Other", key
        segments.setdefault(segment, {})[tag] = value
    return segments


SERIAL_TAG_CANDIDATES = [
    "SerialNumber", "InternalSerialNumber", "CameraSerialNumber",
    "LensSerialNumber", "BodySerialNumber", "DeviceSerialNumber",
]

GPS_TAG_CANDIDATES = ["GPSLatitude", "GPSLongitude", "GPSAltitude", "GPSDateTime", "GPSPosition"]


def extract_deep_metadata(filepath):
    """Top-level entry point. Returns a structured summary plus the full
    grouped raw dump for the report's raw-data appendix."""
    raw = run_exiftool(filepath)
    if "error" in raw and len(raw) == 1:
        return {"available": False, "error": raw["error"]}

    grouped = group_by_segment(raw)

    # Hunt for serial numbers across whichever segment they landed in
    # (MakerNotes / EXIF / QuickTime, depending on manufacturer/format)
    serials = {}
    for segment, tags in grouped.items():
        for candidate in SERIAL_TAG_CANDIDATES:
            if candidate in tags:
                serials[f"{segment}:{candidate}"] = tags[candidate]

    # Hunt for GPS across segments too — videos often carry it under
    # QuickTime/Keys rather than the classic EXIF:GPS group
    gps = {}
    for segment, tags in grouped.items():
        for candidate in GPS_TAG_CANDIDATES:
            if candidate in tags:
                gps[f"{segment}:{candidate}"] = tags[candidate]

    present_segments = sorted(grouped.keys())

    return {
        "available": True,
        "file_type": raw.get("File", {}).get("FileType") if "File" in grouped else grouped.get("File", {}).get("FileType"),
        "mime_type": grouped.get("File", {}).get("MIMEType"),
        "present_segments": present_segments,
        "serial_numbers_found": serials,
        "gps_found": gps,
        "grouped_metadata": grouped,
        "tag_count": sum(len(v) for v in grouped.values()),
    }
