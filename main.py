#!/usr/bin/env python3
"""
MetaForensic Toolkit — automated metadata forensics CLI

Covers three CHFI-aligned investigation angles in one tool:
  1. EXIF/GPS extraction from images (OSINT-style geolocation investigations)
  2. Document metadata tampering detection (Office/PDF authorship & timeline)
  3. Anti-forensic metadata scrubbing detection (dual-stream mismatches,
     missing fields, timestamp inconsistencies)

Every run first hashes the evidence file (MD5/SHA1/SHA256) and snapshots
filesystem timestamps BEFORE touching it, for chain-of-custody integrity —
then extracts metadata, runs the tamper-detection heuristics, and produces
a court-presentable HTML report plus a machine-readable JSON export.

USAGE:
    python3 main.py <file_or_directory> [-o OUTPUT_DIR] [--case CASE_ID] [--examiner NAME] [--json]

Examples:
    python3 main.py evidence/photo.jpg
    python3 main.py evidence/contract.pdf --case CASE-2026-014 --examiner "J. Sharma"
    python3 main.py evidence_folder/ -o reports/
"""
import argparse
import json
import os
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from modules import hashing, image_meta, doc_meta, tamper_detect, report, exiftool_wrapper

# Pillow/exifread handle these directly (fast path).
IMAGE_EXTS = {"jpg", "jpeg", "tiff", "tif", "png", "heic"}
DOC_EXTS = {"pdf", "docx", "xlsx", "xlsm"}
# ExifTool-only formats: video and RAW camera formats Pillow/exifread can't
# read at all. These get classified as "media" and go straight to the deep
# scan since there's no fast-path library extraction available for them.
VIDEO_RAW_EXTS = {"mp4", "mov", "avi", "mkv", "3gp", "m4v",
                   "cr2", "cr3", "nef", "arw", "dng", "raf", "rw2", "orf"}


def classify(filepath):
    ext = filepath.lower().rsplit(".", 1)[-1] if "." in filepath else ""
    if ext in IMAGE_EXTS:
        return "image", ext
    elif ext in DOC_EXTS:
        return "document", ext
    elif ext in VIDEO_RAW_EXTS:
        return "media", ext
    return None, ext


def analyze_file(filepath, case_id, examiner):
    """Run full pipeline on a single file. Returns (html_report, json_summary)."""
    file_type, ext = classify(filepath)
    if file_type is None:
        print(f"  [skip] Unsupported file type: {filepath}")
        return None, None

    print(f"  [+] Acquiring evidence record & hashes for {os.path.basename(filepath)} ...")
    evidence_record = hashing.acquisition_record(filepath)

    # ExifTool deep scan runs on every file — it's the only path for video/RAW
    # and, for images, it's a third cross-validation source (grouped by
    # metadata segment) layered on top of the Pillow/exifread fast path.
    print("  [+] Running ExifTool deep scan (segmented metadata, serials, video/RAW support) ...")
    deep_meta = exiftool_wrapper.extract_deep_metadata(filepath)
    findings = tamper_detect.check_exiftool_tampering(deep_meta)

    if file_type == "image":
        print("  [+] Extracting EXIF/GPS metadata (Pillow/exifread pass) ...")
        analysis = image_meta.analyze_image(filepath)
        analysis["exiftool_deep_scan"] = deep_meta
        print("  [+] Running tamper/anti-forensic heuristics ...")
        findings = tamper_detect.check_image_tampering(analysis, evidence_record["filesystem"]) + findings
    elif file_type == "document":
        print("  [+] Extracting document metadata ...")
        analysis = doc_meta.analyze_document(filepath)
        analysis["exiftool_deep_scan"] = deep_meta
        print("  [+] Running tamper/anti-forensic heuristics ...")
        findings = tamper_detect.check_document_tampering(analysis, evidence_record["filesystem"]) + findings
    else:  # media: video / RAW — ExifTool is the primary (only) source
        analysis = {
            "type": ext,
            "camera_make": deep_meta.get("grouped_metadata", {}).get("EXIF", {}).get("Make")
                or deep_meta.get("grouped_metadata", {}).get("QuickTime", {}).get("Make"),
            "camera_model": deep_meta.get("grouped_metadata", {}).get("EXIF", {}).get("Model")
                or deep_meta.get("grouped_metadata", {}).get("QuickTime", {}).get("Model"),
            "gps": deep_meta.get("gps_found"),
            "exiftool_deep_scan": deep_meta,
        }
        # Report generator's "image" layout (EXIF summary + GPS block) fits
        # video/RAW metadata display well enough to reuse, so tag module_type
        # as "image" for these at the report-rendering step below.
        file_type = "image"

    severity, summary = tamper_detect.summarize(findings)
    print(f"  [=] Assessment: {severity.upper()} — {summary}")

    html_report = report.generate_report(
        evidence_record, file_type, analysis, findings, severity, summary,
        examiner=examiner, case_id=case_id
    )

    json_summary = {
        "evidence": evidence_record,
        "file_type": file_type,
        "analysis": analysis,
        "findings": findings,
        "overall_severity": severity,
        "overall_summary": summary,
        "case_id": case_id,
        "examiner": examiner,
        "report_generated_at": datetime.now(timezone.utc).isoformat(),
    }

    return html_report, json_summary


def collect_targets(path):
    if os.path.isfile(path):
        return [path]
    targets = []
    for root, _, files in os.walk(path):
        for fname in files:
            ftype, _ = classify(fname)
            if ftype:
                targets.append(os.path.join(root, fname))
    return sorted(targets)


def main():
    parser = argparse.ArgumentParser(
        description="MetaForensic Toolkit — automated EXIF/GPS, document metadata, "
                    "and anti-forensic scrubbing detection for CHFI-style investigations."
    )
    parser.add_argument("target", help="Path to a single evidence file or a directory of evidence files")
    parser.add_argument("-o", "--output", default="reports", help="Output directory for reports (default: ./reports)")
    parser.add_argument("--case", default="", help="Case ID to embed in the report header")
    parser.add_argument("--examiner", default="", help="Examiner name to embed in the report header")
    parser.add_argument("--json", action="store_true", help="Also write raw JSON alongside the HTML report")
    args = parser.parse_args()

    if not os.path.exists(args.target):
        print(f"Error: target path does not exist: {args.target}")
        sys.exit(1)

    os.makedirs(args.output, exist_ok=True)
    targets = collect_targets(args.target)

    if not targets:
        print("No supported evidence files found (images: jpg/jpeg/tiff/png/heic, "
              "documents: pdf/docx/xlsx).")
        sys.exit(0)

    print(f"MetaForensic Toolkit — {len(targets)} file(s) queued for analysis\n")

    index_entries = []
    for filepath in targets:
        print(f"Analyzing: {filepath}")
        html_report, json_summary = analyze_file(filepath, args.case, args.examiner)
        if html_report is None:
            continue

        base = os.path.splitext(os.path.basename(filepath))[0]
        html_path = os.path.join(args.output, f"{base}_report.html")
        with open(html_path, "w", encoding="utf-8") as f:
            f.write(html_report)
        print(f"  [✓] Report written: {html_path}")

        if args.json:
            json_path = os.path.join(args.output, f"{base}_report.json")
            with open(json_path, "w", encoding="utf-8") as f:
                json.dump(json_summary, f, indent=2, default=str)
            print(f"  [✓] JSON written: {json_path}")

        index_entries.append({
            "file": os.path.basename(filepath),
            "severity": json_summary["overall_severity"],
            "summary": json_summary["overall_summary"],
            "report": os.path.basename(html_path),
        })
        print()

    # Build a simple index.html when analyzing a directory of multiple files
    if len(index_entries) > 1:
        rows = "".join(
            f'<tr><td>{e["file"]}</td><td style="color:{report.SEVERITY_COLOR.get(e["severity"],"#999")};font-weight:600;">'
            f'{e["severity"].upper()}</td><td>{e["summary"]}</td>'
            f'<td><a href="{e["report"]}">Open report</a></td></tr>'
            for e in index_entries
        )
        index_html = f"""<!DOCTYPE html><html><head><meta charset="UTF-8">
<title>MetaForensic Batch Index</title>
<style>body{{font-family:Arial,sans-serif;padding:30px;background:#f4f5f7}}
table{{border-collapse:collapse;width:100%;background:#fff}}
td,th{{padding:8px 12px;border-bottom:1px solid #eee;text-align:left}}</style>
</head><body><h1>MetaForensic Batch Analysis Index</h1>
<p>{len(index_entries)} evidence files analyzed on {datetime.now(timezone.utc).isoformat()}</p>
<table><tr><th>File</th><th>Severity</th><th>Summary</th><th></th></tr>{rows}</table>
</body></html>"""
        index_path = os.path.join(args.output, "index.html")
        with open(index_path, "w", encoding="utf-8") as f:
            f.write(index_html)
        print(f"Batch index written: {index_path}")

    print(f"\nDone. {len(index_entries)}/{len(targets)} file(s) processed successfully.")


if __name__ == "__main__":
    main()
