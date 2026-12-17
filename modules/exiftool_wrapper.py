"""Safe subprocess wrapper for Phil Harvey's ExifTool."""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path


def is_available():
    """Resolve ExifTool at call time so PATH changes are respected."""
    return shutil.which("exiftool") is not None


def run_exiftool(filepath, extra_args=None):
    """Return ExifTool's first JSON record, or a structured error."""
    executable = shutil.which("exiftool")
    if not executable:
        return {"error": "ExifTool not found on PATH. Install it from https://exiftool.org."}

    path = Path(filepath)
    try:
        resolved = path.resolve(strict=True)
        if not resolved.is_file():
            return {"error": "Evidence source is not a regular file."}
        args = [
            executable, "-j", "-G1", "-a", "-u", "-n",
            "-charset", "filename=UTF8",
        ]
        if extra_args:
            # This hook is for trusted internal callers only, never web input.
            args.extend(str(item) for item in extra_args)
        args.extend(["--", str(resolved)])
        result = subprocess.run(
            args,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
            check=False,
        )
        if result.returncode not in (0, 1):
            return {
                "error": f"ExifTool exited with code {result.returncode}.",
                "stderr": result.stderr.strip()[:2000],
            }
        data = json.loads(result.stdout or "[]")
        if not data:
            return {"error": "ExifTool returned no metadata record."}
        return data[0]
    except subprocess.TimeoutExpired:
        return {"error": "ExifTool timed out after 60 seconds."}
    except json.JSONDecodeError:
        return {"error": "Could not parse ExifTool JSON output."}
    except OSError as exc:
        return {"error": f"ExifTool execution failed: {type(exc).__name__}: {exc}"}


def group_by_segment(raw_tags):
    segments = {}
    for key, value in raw_tags.items():
        if ":" in key:
            segment, tag = key.split(":", 1)
        else:
            segment, tag = "Other", key
        segments.setdefault(segment, {})[tag] = value
    return segments


SERIAL_TAG_CANDIDATES = {
    "SerialNumber", "InternalSerialNumber", "CameraSerialNumber",
    "LensSerialNumber", "BodySerialNumber", "DeviceSerialNumber",
}
GPS_TAG_CANDIDATES = {
    "GPSLatitude", "GPSLongitude", "GPSAltitude", "GPSDateTime", "GPSPosition",
}


def extract_deep_metadata(filepath):
    raw = run_exiftool(filepath)
    if "error" in raw and len(raw) <= 2:
        return {"available": False, "error": raw["error"], "stderr": raw.get("stderr")}

    grouped = group_by_segment(raw)
    serials = {}
    gps = {}
    for segment, tags in grouped.items():
        for candidate in SERIAL_TAG_CANDIDATES:
            if candidate in tags:
                serials[f"{segment}:{candidate}"] = tags[candidate]
        for candidate in GPS_TAG_CANDIDATES:
            if candidate in tags:
                gps[f"{segment}:{candidate}"] = tags[candidate]

    return {
        "available": True,
        "file_type": grouped.get("File", {}).get("FileType"),
        "mime_type": grouped.get("File", {}).get("MIMEType"),
        "present_segments": sorted(grouped),
        "serial_numbers_found": serials,
        "gps_found": gps,
        "grouped_metadata": grouped,
        "tag_count": sum(len(values) for values in grouped.values()),
    }
