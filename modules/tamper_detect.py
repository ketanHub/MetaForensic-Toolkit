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
from datetime import datetime, timezone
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
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        except ValueError:
            continue
    return None


def check_image_tampering(image_analysis, fs_meta):
    findings = []

    exif_present = image_analysis.get("exif_present")
    if not exif_present:
        findings.append({
            "check": "EXIF presence",
            "severity": "medium",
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
                    "severity": "high",
                    "detail": f"Software tag indicates the image passed through an editor: '{software}'. "
                              "Does not by itself prove malicious tampering, but flags the file for "
                              "closer pixel-level forensic review (ELA, clone detection, etc.)."
                })

        dt_orig = _parse_dt(image_analysis.get("datetime_original"))
        dt_mod = _parse_dt(image_analysis.get("datetime_modified"))
        if dt_orig and dt_mod and dt_mod < dt_orig:
            findings.append({
                "check": "Internal timestamp consistency",
                "severity": "high",
                "detail": f"DateTimeModified ({dt_mod}) is EARLIER than DateTimeOriginal "
                          f"({dt_orig}). This is logically impossible under normal "
                          "camera operation and strongly suggests manual metadata editing."
            })

        fs_modified = _parse_dt(fs_meta.get("fs_modified"))
        if dt_mod and fs_modified:
            delta = abs((fs_modified - dt_mod).total_seconds())
            if delta > 300:  # >5 min drift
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
                "severity": "high",
                "detail": "PDF DocInfo dictionary is empty/scrubbed but an XMP metadata "
                          "stream is still present. Most scrubbing tools clear only one "
                          "of the two metadata locations PDFs carry — this asymmetry is "
                          "a strong anti-forensic scrubbing indicator."
            })
        elif docinfo_empty and not xmp_present:
            findings.append({
                "check": "Metadata presence",
                "severity": "medium",
                "detail": "Both DocInfo and XMP metadata are empty/absent. Could be a "
                          "cleanly-generated file from certain tools, or a fully scrubbed "
                          "document — cross-check against filesystem timestamps and "
                          "producer/creator application norms."
            })

        created = _parse_dt(props.get("CreationDate") or props.get("/CreationDate"))
        modified = _parse_dt(props.get("ModDate") or props.get("/ModDate"))
        if created and modified and modified < created:
            findings.append({
                "check": "Internal timestamp consistency",
                "severity": "high",
                "detail": f"ModDate ({modified}) predates CreationDate ({created}) — "
                          "logically inconsistent, indicates manual metadata editing."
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
        if created and modified and modified < created:
            findings.append({
                "check": "Internal timestamp consistency",
                "severity": "high",
                "detail": f"Modified date ({modified}) predates Created date ({created}) — "
                          "logically inconsistent, suggests direct metadata field editing "
                          "(e.g. via a script or hex editor) rather than normal app usage."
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
                "severity": "medium",
                "detail": "Created/Modified core properties are both empty — unusual for "
                          "natively-produced Office files and consistent with metadata "
                          "having been programmatically cleared."
            })

    # Cross-check against filesystem, common to all document types
    fs_modified = _parse_dt(fs_meta.get("fs_modified"))
    embedded_modified = _parse_dt(props.get("modified") or props.get("ModDate") or props.get("/ModDate"))
    if fs_modified and embedded_modified:
        delta = abs((fs_modified - embedded_modified).total_seconds())
        if delta > 300:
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
    """Heuristics specific to ExifTool's grouped/segmented output — this is
    where selective anti-forensic scrubbing (wiping one metadata segment but
    not others) gets caught, which single-library extraction can't see."""
    findings = []

    if not deep_meta.get("available"):
        findings.append({
            "check": "ExifTool deep scan",
            "severity": "info",
            "detail": f"ExifTool deep scan unavailable: {deep_meta.get('error', 'unknown reason')}"
        })
        return findings

    raw_segments = set(deep_meta.get("present_segments", []))
    # ExifTool's -G1 splits XMP into namespace sub-groups (XMP-dc, XMP-xmp,
    # XMP-x, XMP-photoshop, ...) rather than one flat "XMP" group. Normalize
    # those down to "XMP" so the co-occurrence check isn't fooled by that
    # sub-grouping into thinking XMP is absent when it's actually present.
    segments = set()
    for seg in raw_segments:
        segments.add("XMP" if seg.startswith("XMP") else seg)

    relevant = EXPECTED_COOCCURRING_SEGMENTS & segments
    missing = EXPECTED_COOCCURRING_SEGMENTS - segments

    if relevant and missing:
        findings.append({
            "check": "Selective metadata segment scrubbing",
            "severity": "high",
            "detail": f"Metadata segment(s) present: {', '.join(sorted(relevant))}. "
                      f"Segment(s) completely absent: {', '.join(sorted(missing))}. "
                      "Camera/phone-originated files typically carry EXIF, MakerNotes, "
                      "and often XMP together. A clean total absence of only some "
                      "segments — rather than the file having none at all — is "
                      "consistent with a targeted scrub of specific metadata "
                      "(e.g. 'exiftool -exif:all=') rather than natural absence."
        })

    if not segments:
        findings.append({
            "check": "Metadata segment presence",
            "severity": "medium",
            "detail": "No recognizable metadata segments found at all via deep scan. "
                      "Could indicate a fully stripped file, a screenshot, or a "
                      "format that never carries rich metadata — cross-check file "
                      "type expectations."
        })

    serials = deep_meta.get("serial_numbers_found", {})
    if serials:
        detail = "; ".join(f"{k} = {v}" for k, v in serials.items())
        findings.append({
            "check": "Device serial number recovered",
            "severity": "info",
            "detail": f"Serial number tag(s) found: {detail}. This can be used to "
                      "attribute the file to a specific physical device if a "
                      "reference device is later seized/examined for comparison."
        })

    gps = deep_meta.get("gps_found", {})
    non_exif_gps = {k: v for k, v in gps.items() if not k.startswith("EXIF:") and not k.startswith("GPS:")}
    if non_exif_gps:
        detail = "; ".join(f"{k} = {v}" for k, v in non_exif_gps.items())
        findings.append({
            "check": "GPS data in non-standard segment",
            "severity": "medium",
            "detail": f"GPS data found outside the classic EXIF:GPS segment: {detail}. "
                      "Common in video containers (QuickTime/Keys) — tools that scrub "
                      "only EXIF GPS tags will miss this, so it's worth checking "
                      "specifically when EXIF-level GPS looks absent."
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
