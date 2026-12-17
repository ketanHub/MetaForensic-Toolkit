#!/usr/bin/env python3
"""MetaForensic Toolkit: evidence acquisition, metadata examination, and reporting."""
from __future__ import annotations

import argparse
import html
import json
import os
import re
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from modules import (
    hashing, image_meta, doc_meta, tamper_detect, report,
    exiftool_wrapper, signatures,
)

IMAGE_EXTS = {"jpg", "jpeg", "tiff", "tif", "png", "heic"}
DOC_EXTS = {"pdf", "docx", "xlsx", "xlsm"}
VIDEO_RAW_EXTS = {
    "mp4", "mov", "avi", "mkv", "3gp", "m4v",
    "cr2", "cr3", "nef", "arw", "dng", "raf", "rw2", "orf",
}


def classify(filepath):
    extension = Path(filepath).suffix.lower().lstrip(".")
    if extension in IMAGE_EXTS:
        return "image", extension
    if extension in DOC_EXTS:
        return "document", extension
    if extension in VIDEO_RAW_EXTS:
        return "media", extension
    return None, extension


def _add_finding(findings, check, severity, detail):
    findings.append({"check": check, "severity": severity, "detail": detail})


def analyze_file(filepath, case_id="", examiner="", original_filename=None):
    """Analyze one evidence item and return an HTML report plus JSON record."""
    file_category, extension = classify(filepath)
    if file_category is None:
        return None, None

    evidence_record = hashing.acquisition_record(filepath, original_filename=original_filename)
    findings = []

    signature = signatures.inspect_signature(filepath)
    if signature["extension_matches_signature"] is False:
        _add_finding(
            findings,
            "File extension / signature mismatch",
            "medium",
            "The filename extension does not match the detected file signature "
            f"({signature.get('detected_format')}). Treat the extension as untrusted "
            "and confirm the format using an independent forensic parser.",
        )

    deep_meta = exiftool_wrapper.extract_deep_metadata(filepath)
    findings.extend(tamper_detect.check_exiftool_tampering(deep_meta))

    if file_category == "image":
        analysis = image_meta.analyze_image(filepath)
        analysis["exiftool_deep_scan"] = deep_meta
        findings.extend(tamper_detect.check_image_tampering(
            analysis, evidence_record["filesystem"]
        ))
        ela = analysis.get("advanced_image", {}).get("ela", {})
        if ela.get("available"):
            _add_finding(
                findings,
                "JPEG ELA screening metrics",
                "info",
                "ELA was computed as a descriptive screening metric "
                f"(quality {ela['recompression_quality']}, mean absolute difference "
                f"{ela['mean_absolute_difference']}). This value is not a manipulation "
                "score; interpret the spatial pattern and encoding history manually.",
            )
    elif file_category == "document":
        analysis = doc_meta.analyze_document(filepath)
        analysis["exiftool_deep_scan"] = deep_meta
        findings.extend(tamper_detect.check_document_tampering(
            analysis, evidence_record["filesystem"]
        ))
        if analysis.get("error"):
            _add_finding(
                findings, "Document parser error", "medium",
                "The document parser could not complete the examination: "
                + str(analysis["error"]),
            )
    else:
        grouped = deep_meta.get("grouped_metadata", {})
        analysis = {
            "type": extension,
            "camera_make": grouped.get("EXIF", {}).get("Make")
                or grouped.get("IFD0", {}).get("Make")
                or grouped.get("QuickTime", {}).get("Make"),
            "camera_model": grouped.get("EXIF", {}).get("Model")
                or grouped.get("IFD0", {}).get("Model")
                or grouped.get("QuickTime", {}).get("Model"),
            "gps": deep_meta.get("gps_found"),
            "exiftool_deep_scan": deep_meta,
        }

    analysis["file_signature"] = signature

    # Re-hash after every parser has finished. A mismatch means the source
    # changed during examination and must be treated as an integrity failure.
    integrity = hashing.verify_hashes(filepath, evidence_record["hashes"])
    analysis["integrity_verification"] = integrity
    if not integrity["matches"]:
        _add_finding(
            findings, "Evidence integrity verification", "high",
            "The post-analysis digest does not match the acquisition digest. "
            "Do not rely on this examination record until the discrepancy is investigated.",
        )
    else:
        _add_finding(
            findings, "Evidence integrity verification", "info",
            "SHA-256 and SHA-512 (plus legacy interoperability digests) matched "
            "between acquisition and post-analysis verification.",
        )

    severity, summary = tamper_detect.summarize(findings)
    report_type = "image" if file_category == "media" else file_category
    html_report = report.generate_report(
        evidence_record, report_type, analysis, findings, severity, summary,
        examiner=examiner, case_id=case_id, integrity_check=integrity,
    )

    json_summary = {
        "schema_version": "1.0",
        "evidence": evidence_record,
        "file_type": file_category,
        "signature": signature,
        "analysis": analysis,
        "integrity_verification": integrity,
        "findings": findings,
        "overall_severity": severity,
        "overall_summary": summary,
        "case_id": case_id,
        "examiner": examiner,
        "report_generated_at": datetime.now(timezone.utc).isoformat(),
        "limitations": [
            "Automated findings are triage indicators, not expert conclusions.",
            "Filesystem timestamps can change during acquisition and may be altered by transfers.",
            "Timezone-naive metadata timestamps are not compared against timezone-aware filesystem times.",
            "A matching digest establishes bit-level consistency for the checked interval, not provenance or authenticity.",
        ],
    }
    return html_report, json_summary


def collect_targets(path):
    """Collect supported regular files deterministically without following symlinks."""
    target = Path(path)
    if target.is_file() and not target.is_symlink():
        return [str(target)]
    targets = []
    for root, directories, filenames in os.walk(target, followlinks=False):
        directories[:] = sorted(
            name for name in directories
            if not (Path(root) / name).is_symlink()
        )
        for filename in filenames:
            candidate = Path(root) / filename
            if candidate.is_symlink() or not candidate.is_file():
                continue
            if classify(candidate.name)[0]:
                targets.append(str(candidate))
    return sorted(targets)


def _safe_stem(filename):
    stem = Path(filename).stem
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", stem).strip("._-")
    return (cleaned[:64] or "evidence")


def _atomic_write(path, content):
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=f".{output.name}.", dir=str(output.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, output)
    except Exception:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def verify_manifest(manifest_path):
    """Re-hash the original evidence paths recorded in a case manifest."""
    with open(manifest_path, "r", encoding="utf-8") as stream:
        manifest = json.load(stream)
    entries = manifest.get("evidence", [])
    if not isinstance(entries, list) or not entries:
        raise ValueError("Manifest has no evidence entries.")
    failures = 0
    for entry in entries:
        evidence = entry.get("evidence", {})
        filepath = evidence.get("full_path")
        expected = evidence.get("hashes", {})
        if not filepath or not expected:
            failures += 1
            print(f"[INVALID] {entry.get('filename', 'unknown')}: missing path or hashes")
            continue
        try:
            result = hashing.verify_hashes(filepath, expected)
        except Exception as exc:
            failures += 1
            print(f"[ERROR] {filepath}: {type(exc).__name__}: {exc}")
            continue
        label = "MATCH" if result["matches"] else "MISMATCH"
        print(f"[{label}] {filepath}")
        if not result["matches"]:
            failures += 1
    print(f"Verification complete: {len(entries) - failures}/{len(entries)} matched.")
    return 2 if failures else 0


def main():
    parser = argparse.ArgumentParser(
        description="Metadata forensics, evidence integrity, document analysis, and image screening."
    )
    parser.add_argument("target", nargs="?", help="Evidence file or directory")
    parser.add_argument("-o", "--output", default="reports", help="Report output directory")
    parser.add_argument("--case", default="", help="Case ID")
    parser.add_argument("--examiner", default="", help="Examiner name")
    parser.add_argument("--json", action="store_true", help="Write detailed JSON per evidence item")
    parser.add_argument(
        "--verify-manifest", metavar="PATH",
        help="Re-hash evidence paths from a previously generated case_manifest.json",
    )
    args = parser.parse_args()

    if args.verify_manifest:
        try:
            return verify_manifest(args.verify_manifest)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"Manifest verification failed: {exc}", file=sys.stderr)
            return 2

    if not args.target:
        parser.error("target is required unless --verify-manifest is used")
    if not os.path.exists(args.target):
        print(f"Error: target path does not exist: {args.target}", file=sys.stderr)
        return 2

    targets = collect_targets(args.target)
    if not targets:
        print("No supported regular evidence files found.")
        return 0

    os.makedirs(args.output, exist_ok=True)
    print(f"MetaForensic Toolkit — {len(targets)} evidence item(s) queued\n")
    manifest = {
        "schema_version": "1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "case_id": args.case,
        "examiner": args.examiner,
        "evidence": [],
        "errors": [],
    }

    for filepath in targets:
        print(f"Analyzing: {filepath}")
        try:
            html_report, result = analyze_file(filepath, args.case, args.examiner)
            if html_report is None:
                continue
            evidence = result["evidence"]
            stem = _safe_stem(evidence["filename"])
            acquisition_id = evidence["acquisition_id"][:12]
            report_name = f"{stem}_{acquisition_id}_report.html"
            _atomic_write(Path(args.output) / report_name, html_report)
            print(f"  [OK] HTML report: {report_name}")

            json_name = None
            if args.json:
                json_name = f"{stem}_{acquisition_id}_report.json"
                _atomic_write(
                    Path(args.output) / json_name,
                    json.dumps(result, indent=2, ensure_ascii=False, default=str),
                )
                print(f"  [OK] JSON record: {json_name}")

            manifest["evidence"].append({
                "filename": evidence["filename"],
                "evidence": evidence,
                "file_type": result["file_type"],
                "overall_severity": result["overall_severity"],
                "integrity_verification": result["integrity_verification"],
                "html_report": report_name,
                "json_report": json_name,
            })
        except Exception as exc:
            message = f"{type(exc).__name__}: {exc}"
            manifest["errors"].append({"path": filepath, "error": message})
            print(f"  [ERROR] {message}", file=sys.stderr)

    manifest_path = Path(args.output) / "case_manifest.json"
    _atomic_write(manifest_path, json.dumps(manifest, indent=2, ensure_ascii=False))

    rows = []
    for entry in manifest["evidence"]:
        filename = html.escape(str(entry["filename"]))
        severity_value = str(entry["overall_severity"])
        severity = html.escape(severity_value.upper())
        report_name = html.escape(str(entry["html_report"]), quote=True)
        summary = html.escape(str(entry.get("integrity_verification", {}).get("matches", "unknown")))
        rows.append(
            f"<tr><td>{filename}</td><td>{severity}</td><td>{summary}</td>"
            f'<td><a href="{report_name}">Open report</a></td></tr>'
        )
    error_rows = "".join(
        f"<li>{html.escape(str(item.get('path', 'unknown')))}: "
        f"{html.escape(str(item.get('error', 'unknown error')))}</li>"
        for item in manifest["errors"]
    )
    index_html = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>MetaForensic Case Index</title><meta name="viewport" content="width=device-width, initial-scale=1">
<style>body{font:14px system-ui,Arial;margin:32px;background:#f4f5f7;color:#18212b}
main{max-width:1100px;margin:auto;background:white;padding:24px;border:1px solid #ddd;border-radius:8px}
table{border-collapse:collapse;width:100%}td,th{text-align:left;padding:10px;border-bottom:1px solid #eee;word-break:break-word}
th{background:#f7f8fa}a{color:#245f83}</style></head><body><main>
<h1>MetaForensic Case Index</h1>
<p>Generated: """ + html.escape(manifest["generated_at"]) + "</p>" +         "<p>Case: " + html.escape(manifest["case_id"] or "not specified") + "</p>" +         "<table><thead><tr><th>Evidence</th><th>Highest severity</th><th>Integrity match</th><th>Report</th></tr></thead><tbody>" +         "".join(rows) + "</tbody></table>" +         ("<h2>Processing errors</h2><ul>" + error_rows + "</ul>" if error_rows else "") +         "<p><a href=\"case_manifest.json\">Download case manifest (JSON)</a></p></main></body></html>"
    _atomic_write(Path(args.output) / "index.html", index_html)
    print(f"\nCase manifest: {manifest_path}")
    print(
        f"Done. {len(manifest['evidence'])}/{len(targets)} evidence item(s) processed; "
        f"{len(manifest['errors'])} error(s)."
    )
    return 1 if manifest["errors"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
