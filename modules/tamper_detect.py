"""
tamper_detect.py — Heuristic engine for:
  1. Timeline manipulation (embedded metadata vs filesystem vs internal
     consistency checks)
  2. Anti-forensic metadata SCRUBBING detection (the "ExifTool wipe" case) —
     the insight here is that scrubbing tools remove metadata VALUES but
     rarely restructure the file to remove metadata FIELDS/segments entirely,
     and they almost never touch filesystem-level timestamps to match.
     That mismatch is the tell.

Each check returns a finding dict: {check, severity, detail}.
Severity: info | low | medium | high
"""
from datetime import datetime
import re


def _parse_dt(value):
    """Best-effort parse of the many timestamp formats these files use."""
    if not value:
        return None
    if isinstance(value, datetime):
        return value
    value = str(value)
    formats = [
        "%Y:%m:%d %H:%M:%S",          # EXIF
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%d %H:%M:%S%z",
        "%Y-%m-%d %H:%M:%S",
        "D:%Y%m%d%H%M%S",             # raw PDF date format e.g. D:20240102153000
    ]
    cleaned = value.strip()
    # PDF dates sometimes have trailing +05'00' offset notation — normalize
    cleaned_pdf = re.sub(r"D:(\d{14}).*", r"D:\1", cleaned)
    for fmt in formats:
        try:
            dt = datetime.strptime(cleaned_pdf if fmt.startswith("D:") else cleaned, fmt)
            # Preserve naive timestamps: EXIF/Office local times often have no
            # timezone. Do not silently reinterpret them as UTC.
            return dt
        except ValueError:
            continue
    return None


def _is_earlier(left, right):
    """Compare timestamps only when their timezone-awareness is compatible."""
    if (left.tzinfo is None) != (right.tzinfo is None):
        return False
    return left < right


def _delta_seconds(left, right):
    """Return an absolute delta, or None when timezone context is unknown."""
    if (left.tzinfo is None) != (right.tzinfo is None):
        return None
    return abs((left - right).total_seconds())


def check_image_tampering(image_analysis, fs_meta):
    findings = []

    exif_present = image_analysis.get("exif_present")
    if not exif_present:
        findings.append({
            "check": "EXIF presence",
            "severity": "low",
            "detail": "No EXIF data found. Modern camera/phone photos almost always "
                      "carry EXIF — its total absence in an otherwise normal-looking "
                      "photo is a classic sign of metadata stripping (e.g. re-saved "
                      "via an editor, run through exiftool -all=, or uploaded through "
                      "a platform that strips it — note social media auto-strips too, "
                      "so this alone isn't conclusive)."
        })
    else:
        findings.append({
            "check": "EXIF presence",
            "severity": "info",
            "detail": "EXIF metadata is present."
        })

        software = image_analysis.get("software")
        if software:
            editors = ["photoshop", "gimp", "lightroom", "snapseed", "affinity", "paint.net"]
            if any(e in str(software).lower() for e in editors):
                findings.append({
                    "check": "Editing software signature",
                    "severity": "low",
                    "detail": f"Software tag indicates the image may have passed through an editor: '{software}'. "
                              "Editing software is common in legitimate workflows and is not evidence "
                              "of malicious manipulation by itself; consider independent pixel-level review."
                })

        dt_orig = _parse_dt(image_analysis.get("datetime_original"))
        dt_mod = _parse_dt(image_analysis.get("datetime_modified"))
        if dt_orig and dt_mod and _is_earlier(dt_mod, dt_orig):
            findings.append({
                "check": "Internal timestamp consistency",
                "severity": "medium",
                "detail": f"DateTime ({dt_mod}) predates DateTimeOriginal ({dt_orig}). This is a timestamp "
                          "anomaly; clock settings, tag semantics, timezone context, or metadata "
                          "rewriting may explain it. Corroborate with independent evidence."
            })

        fs_modified = _parse_dt(fs_meta.get("fs_modified"))
        if dt_mod and fs_modified:
            delta = _delta_seconds(fs_modified, dt_mod)
            if delta is not None and delta > 300:  # >5 min drift
                findings.append({
                    "check": "Embedded vs filesystem timestamp drift",
                    "severity": "medium",
                    "detail": f"Embedded DateTime ({dt_mod}) differs from the filesystem "
                              f"modified time ({fs_modified}) by {int(delta)} seconds. "
                              "Large drift can indicate the file was copied/transferred "
                              "(benign) OR that embedded metadata was edited after the "
                              "last real file write (suspicious) — check transfer history."
                })

        if not image_analysis.get("gps"):
            findings.append({
                "check": "GPS data",
                "severity": "info",
                "detail": "No GPS data embedded. Could mean location services were off, "
                          "the device doesn't support GPS tagging, or GPS tags were "
                          "specifically stripped while other EXIF was left intact — the "
                          "latter is a common selective-scrubbing pattern worth noting."
            })

    return findings


def check_document_tampering(doc_analysis, fs_meta):
    findings = []
    props = doc_analysis.get("core_properties", {})

    if doc_analysis.get("type") == "pdf":
        docinfo_empty = not props or all(v in (None, "", "None") for v in props.values())
        xmp_present = doc_analysis.get("xmp_present")
        if docinfo_empty and xmp_present:
            findings.append({
                "check": "Dual-metadata-stream mismatch",
                "severity": "medium",
                "detail": "PDF DocInfo dictionary is empty/scrubbed but an XMP metadata "
                          "stream is still present. Most scrubbing tools clear only one "
                          "of the two metadata locations PDFs carry — this asymmetry is "
                          "a strong anti-forensic scrubbing indicator."
            })
        elif docinfo_empty and not xmp_present:
            findings.append({
                "check": "Metadata presence",
                "severity": "low",
                "detail": "Both DocInfo and XMP metadata are empty/absent. Could be a "
                          "cleanly-generated file from certain tools, or a fully scrubbed "
                          "document — cross-check against filesystem timestamps and "
                          "producer/creator application norms."
            })

        created = _parse_dt(props.get("CreationDate") or props.get("/CreationDate"))
        modified = _parse_dt(props.get("ModDate") or props.get("/ModDate"))
        if created and modified and _is_earlier(modified, created):
            findings.append({
                "check": "Internal timestamp consistency",
                "severity": "medium",
                "detail": f"ModDate ({modified}) predates CreationDate ({created}). This is an anomaly that "
                          "requires validation against document history, timezone context, and source clocks."
            })

    elif doc_analysis.get("type") in ("docx", "xlsx"):
        mismatch = doc_analysis.get("author_vs_last_modified_by_mismatch")
        if mismatch:
            findings.append({
                "check": "Author / Last-Modified-By mismatch",
                "severity": "low",
                "detail": f"Author ('{props.get('author') or props.get('creator')}') differs "
                          f"from Last Modified By ('{props.get('last_modified_by')}'). "
                          "Normal in collaborative documents, but relevant if sole "
                          "authorship is being claimed or disputed."
            })

        created = _parse_dt(props.get("created"))
        modified = _parse_dt(props.get("modified"))
        if created and modified and _is_earlier(modified, created):
            findings.append({
                "check": "Internal timestamp consistency",
                "severity": "medium",
                "detail": f"Modified date ({modified}) predates Created date ({created}). Clock differences, "
                          "timezone handling, file migration, or direct metadata changes may explain it."
            })

        if doc_analysis.get("type") == "docx":
            rsid_count = doc_analysis.get("distinct_rsid_count")
            if rsid_count is not None:
                if rsid_count <= 1:
                    findings.append({
                        "check": "Revision session count (rsid)",
                        "severity": "low",
                        "detail": "Only one distinct rsid found — the document's Word-level "
                                  "internal structure shows it was effectively built/saved in "
                                  "a single editing session. Worth noting if a multi-day "
                                  "drafting history is claimed elsewhere (e.g. in testimony)."
                    })
                else:
                    findings.append({
                        "check": "Revision session count (rsid)",
                        "severity": "info",
                        "detail": f"{rsid_count} distinct rsid values found, consistent with "
                                  "multiple editing sessions across the document's history."
                    })

        if not props.get("created") and not props.get("modified"):
            findings.append({
                "check": "Metadata presence",
                "severity": "low",
                "detail": "Created/Modified core properties are both empty — unusual for "
                          "natively-produced Office files and consistent with metadata "
                          "having been programmatically cleared."
            })

    # Cross-check against filesystem, common to all document types
    fs_modified = _parse_dt(fs_meta.get("fs_modified"))
    embedded_modified = _parse_dt(props.get("modified") or props.get("ModDate") or props.get("/ModDate"))
    if fs_modified and embedded_modified:
        delta = _delta_seconds(fs_modified, embedded_modified)
        if delta is not None and delta > 300:
            findings.append({
                "check": "Embedded vs filesystem timestamp drift",
                "severity": "medium",
                "detail": f"Embedded modified date ({embedded_modified}) differs from "
                          f"filesystem mtime ({fs_modified}) by {int(delta)} seconds. "
                          "May indicate a file copy (benign) or post-hoc metadata edit "
                          "without a matching resave (suspicious)."
            })

    return findings


# Segments that legitimate camera/phone photos and videos almost always carry
# together. If some are present and others are conspicuously and completely
# absent, that's a stronger scrubbing signal than any single missing field —
# selective wipers (e.g. `exiftool -exif:all=`) clear one segment cleanly
# while leaving others (XMP, MakerNotes, File) untouched.
EXPECTED_COOCCURRING_SEGMENTS = {"EXIF", "MakerNotes", "XMP"}


def check_exiftool_tampering(deep_meta):
    """Inspect ExifTool groups without assuming optional segments must exist.

    ExifTool group names vary by format, camera vendor, and metadata family.
    EXIF, MakerNotes, and XMP are not universally co-occurring; absence alone
    must never be labelled evidence of a scrub operation.
    """
    findings = []
    if not deep_meta.get("available"):
        findings.append({
            "check": "ExifTool deep scan",
            "severity": "info",
            "detail": f"Deep scan unavailable: {deep_meta.get('error', 'unknown reason')}. "
                      "The file was not evaluated by ExifTool.",
        })
        return findings

    groups = deep_meta.get("grouped_metadata", {})
    segments = set(deep_meta.get("present_segments", []))
    normalized = set()
    for segment in segments:
        upper = str(segment).upper()
        if upper.startswith("XMP"):
            normalized.add("XMP")
        elif upper in {"IFD0", "IFD1", "EXIFIFD", "GPS", "INTEROPIFD", "SUBIFD", "EXIF"}:
            normalized.add("EXIF")
        elif "MAKERNOTE" in upper:
            normalized.add("MakerNotes")

    if not segments:
        findings.append({
            "check": "Metadata segment presence",
            "severity": "info",
            "detail": "No grouped metadata segments were returned. This may be normal "
                      "for screenshots, transcoded media, or formats with sparse metadata; "
                      "segment absence is not proof of scrubbing.",
        })

    # Compare repeated capture/creation timestamps across containers. Conflicts
    # are useful leads, but differing semantics/timezones may explain them.
    timestamp_tags = {
        "DateTimeOriginal", "CreateDate", "MediaCreateDate", "TrackCreateDate",
        "CreationDate", "DateTimeDigitized",
    }
    timestamp_values = []
    for segment, tags in groups.items():
        for tag, value in tags.items():
            if tag in timestamp_tags and value not in (None, ""):
                parsed = _parse_dt(value)
                if parsed is not None:
                    timestamp_values.append((f"{segment}:{tag}", parsed))
    conflicts = []
    for index, (left_name, left_value) in enumerate(timestamp_values):
        for right_name, right_value in timestamp_values[index + 1:]:
            delta = _delta_seconds(left_value, right_value)
            if delta is not None and delta > 120:
                conflicts.append(f"{left_name} vs {right_name}: {int(delta)} seconds")
    if conflicts:
        findings.append({
            "check": "Cross-segment timestamp disagreement",
            "severity": "medium",
            "detail": "ExifTool returned capture/creation timestamps that differ by more "
                      "than two minutes: " + "; ".join(conflicts[:8]) + ". Confirm tag "
                      "semantics, timezone context, and device behavior before drawing conclusions.",
        })

    serials = deep_meta.get("serial_numbers_found", {})
    if serials:
        detail = "; ".join(f"{key} = {value}" for key, value in serials.items())
        findings.append({
            "check": "Device identifier metadata recovered",
            "severity": "info",
            "detail": f"Device-identifying tag(s) found: {detail}. Treat serials as "
                      "potential leads and corroborate against a known reference device.",
        })

    gps = deep_meta.get("gps_found", {})
    if gps:
        findings.append({
            "check": "GPS metadata recovered across containers",
            "severity": "info",
            "detail": f"GPS-related values were recovered from {len(gps)} tag(s). "
                      "Container-specific GPS may be missed by tools that inspect only EXIF.",
        })
    return findings

SEVERITY_ORDER = {"high": 3, "medium": 2, "low": 1, "info": 0}


def summarize(findings):
    """Roll findings up into an overall risk rating for the report header."""
    if not findings:
        return "info", "No metadata anomalies detected."
    top = max(findings, key=lambda f: SEVERITY_ORDER.get(f["severity"], 0))
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    summary = ", ".join(f"{v} {k}" for k, v in sorted(counts.items(), key=lambda x: -SEVERITY_ORDER.get(x[0], 0)))
    return top["severity"], f"{summary} finding(s). Highest severity: {top['severity'].upper()}."
