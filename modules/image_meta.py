"""EXIF/GPS extraction plus bounded image triage features."""
from __future__ import annotations

import exifread
from PIL import Image, ExifTags
from PIL.ExifTags import TAGS, GPSTAGS

try:
    import pillow_heif
    pillow_heif.register_heif_opener()
except ImportError:
    pillow_heif = None


def _as_float(value) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        numerator = getattr(value, "numerator", None)
        denominator = getattr(value, "denominator", None)
        if numerator is not None and denominator:
            return float(numerator) / float(denominator)
        raise


def _dms_to_decimal(dms, ref):
    """Convert EXIF degrees/minutes/seconds to signed decimal degrees."""
    degrees, minutes, seconds = (_as_float(part) for part in dms)
    if not (0 <= minutes < 60 and 0 <= seconds < 60):
        raise ValueError("GPS minutes/seconds are outside valid ranges")
    decimal = degrees + (minutes / 60.0) + (seconds / 3600.0)
    if ref in ("S", "W"):
        decimal = -decimal
    return round(decimal, 6)


def extract_gps(gps_info):
    """Convert a Pillow GPS IFD mapping into normalized coordinates."""
    if not gps_info:
        return None
    try:
        lat_ref = str(gps_info.get("GPSLatitudeRef", "N")).upper()
        lon_ref = str(gps_info.get("GPSLongitudeRef", "E")).upper()
        if lat_ref not in {"N", "S"} or lon_ref not in {"E", "W"}:
            raise ValueError("Invalid GPS reference direction")
        lat = _dms_to_decimal(gps_info["GPSLatitude"], lat_ref)
        lon = _dms_to_decimal(gps_info["GPSLongitude"], lon_ref)
        if not (-90 <= lat <= 90 and -180 <= lon <= 180):
            raise ValueError("GPS coordinates are outside valid ranges")
        return {
            "latitude": lat,
            "longitude": lon,
            "maps_link": f"https://www.google.com/maps?q={lat},{lon}",
            "altitude": str(gps_info.get("GPSAltitude")) if gps_info.get("GPSAltitude") is not None else None,
            "timestamp": str(gps_info.get("GPSTimeStamp")) if gps_info.get("GPSTimeStamp") is not None else None,
            "raw": {key: str(value) for key, value in gps_info.items()},
        }
    except (KeyError, TypeError, ValueError, ZeroDivisionError) as exc:
        return {
            "error": f"GPS tags present but malformed/incomplete: {exc}",
            "raw": {key: str(value) for key, value in gps_info.items()},
        }


def extract_exif(filepath):
    """Extract the main EXIF IFD and GPS IFD using Pillow's public API."""
    try:
        with Image.open(filepath) as img:
            if img.width * img.height > 40_000_000:
                return {"present": False, "error": "Image exceeds the 40-million-pixel metadata inspection limit."}
            exif_data = img.getexif()
            if not exif_data:
                return {"present": False}
            result = {}
            for tag_id, value in exif_data.items():
                tag = TAGS.get(tag_id, tag_id)
                if tag == "GPSInfo":
                    continue
                if isinstance(value, bytes):
                    value = f"<binary, {len(value)} bytes>"
                result[tag] = str(value) if not isinstance(value, (int, float, str)) else value

            gps_ifd = {}
            try:
                gps_ifd = exif_data.get_ifd(ExifTags.IFD.GPSInfo)
            except (AttributeError, KeyError, TypeError):
                gps_ifd = {}
            gps_named = {
                GPSTAGS.get(tag_id, tag_id): value
                for tag_id, value in gps_ifd.items()
            }
            result["present"] = True
            result["gps"] = extract_gps(gps_named)
            result["image_format"] = img.format
            result["image_size"] = list(img.size)
            result["image_mode"] = img.mode
            return result
    except Exception as exc:
        return {"present": False, "error": f"{type(exc).__name__}: {exc}"}


def extract_exifread(filepath):
    """Independent metadata parser used for cross-reference."""
    try:
        with open(filepath, "rb") as stream:
            tags = exifread.process_file(stream, details=True)
        return {str(key): str(value) for key, value in tags.items()}
    except Exception as exc:
        return {"_extraction_error": f"{type(exc).__name__}: {exc}"}


def analyze_image(filepath):
    """Return EXIF, GPS, parser cross-reference, and advanced screening data."""
    exif = extract_exif(filepath)
    exifread_tags = extract_exifread(filepath)
    software = exif.get("Software", exifread_tags.get("Image Software"))

    from modules.advanced_image import analyze_advanced_image

    return {
        "exif_present": exif.get("present", False),
        "exif_error": exif.get("error"),
        "camera_make": exif.get("Make"),
        "camera_model": exif.get("Model"),
        "software": software,
        "datetime_original": exif.get("DateTimeOriginal"),
        "datetime_modified": exif.get("DateTime"),
        "gps": exif.get("gps"),
        "image_format": exif.get("image_format"),
        "image_size": exif.get("image_size"),
        "image_mode": exif.get("image_mode"),
        "full_exif_pillow": {key: value for key, value in exif.items() if key not in ("gps", "present")},
        "full_exif_exifread": exifread_tags,
        "advanced_image": analyze_advanced_image(filepath),
    }
