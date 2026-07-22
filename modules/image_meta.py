"""
image_meta.py — EXIF / GPS metadata extraction for OSINT-style image forensics.

Pulls camera make/model, software used, timestamps, and GPS coordinates
(converted from EXIF's DMS format to decimal degrees). No live reverse-geocoding
API call is made by default (keeps the tool offline-friendly and avoids
leaking evidence file details to a third-party service) — but a Google Maps
link is generated so the investigator can manually verify the location.
"""
import exifread
from PIL import Image
from PIL.ExifTags import TAGS, GPSTAGS


def _dms_to_decimal(dms, ref):
    """Convert EXIF degrees/minutes/seconds to signed decimal degrees."""
    degrees = float(dms[0])
    minutes = float(dms[1])
    seconds = float(dms[2])
    decimal = degrees + (minutes / 60.0) + (seconds / 3600.0)
    if ref in ("S", "W"):
        decimal = -decimal
    return round(decimal, 6)


def extract_gps(exif_data):
    """Extract and convert GPS info from a Pillow EXIF dict, if present."""
    gps_info = {}
    for tag_id, value in exif_data.items():
        tag = TAGS.get(tag_id, tag_id)
        if tag == "GPSInfo":
            for gps_tag_id in value:
                sub_tag = GPSTAGS.get(gps_tag_id, gps_tag_id)
                gps_info[sub_tag] = value[gps_tag_id]

    if not gps_info:
        return None

    try:
        lat = _dms_to_decimal(gps_info["GPSLatitude"], gps_info.get("GPSLatitudeRef", "N"))
        lon = _dms_to_decimal(gps_info["GPSLongitude"], gps_info.get("GPSLongitudeRef", "E"))
        return {
            "latitude": lat,
            "longitude": lon,
            "maps_link": f"https://www.google.com/maps?q={lat},{lon}",
            "altitude": gps_info.get("GPSAltitude"),
            "timestamp": gps_info.get("GPSTimeStamp"),
            "raw": {k: str(v) for k, v in gps_info.items()},
        }
    except (KeyError, ZeroDivisionError, TypeError):
        return {"error": "GPS tags present but malformed/incomplete", "raw": {k: str(v) for k, v in gps_info.items()}}


def extract_exif(filepath):
    """Full EXIF dump via Pillow, human-readable tag names."""
    result = {}
    try:
        img = Image.open(filepath)
        exif_data = img._getexif()
        if not exif_data:
            return {"present": False}

        for tag_id, value in exif_data.items():
            tag = TAGS.get(tag_id, tag_id)
            if tag == "GPSInfo":
                continue  # handled separately
            # Skip large binary blobs (thumbnails etc.)
            if isinstance(value, bytes):
                value = f"<binary, {len(value)} bytes>"
            result[tag] = value

        result["present"] = True
        result["gps"] = extract_gps(exif_data)
        return result
    except Exception as e:
        return {"present": False, "error": str(e)}


def extract_exifread(filepath):
    """Secondary extraction pass with exifread — catches maker-notes and
    some tags Pillow misses. Useful for cross-validating (a mismatch between
    the two libraries' reads can itself indicate a corrupted/edited header)."""
    with open(filepath, "rb") as f:
        tags = exifread.process_file(f, details=True)
    return {str(k): str(v) for k, v in tags.items()}


def analyze_image(filepath):
    """Top-level entry point: returns combined EXIF + GPS + software trace."""
    exif = extract_exif(filepath)
    exifread_tags = extract_exifread(filepath)

    software = exif.get("Software", exifread_tags.get("Image Software"))
    datetime_original = exif.get("DateTimeOriginal")
    datetime_modified = exif.get("DateTime")

    return {
        "exif_present": exif.get("present", False),
        "camera_make": exif.get("Make"),
        "camera_model": exif.get("Model"),
        "software": software,
        "datetime_original": datetime_original,
        "datetime_modified": datetime_modified,
        "gps": exif.get("gps"),
        "full_exif_pillow": {k: v for k, v in exif.items() if k not in ("gps", "present")},
        "full_exif_exifread": exifread_tags,
    }
