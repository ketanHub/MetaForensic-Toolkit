"""
report.py — Renders a self-contained HTML forensic report per analyzed file.
Designed to be printed to PDF by the investigator for case files (browser
Print > Save as PDF gives a clean, court-presentable document).
"""
import json
import html
from datetime import datetime, timezone

SEVERITY_COLOR = {
    "high": "#c0392b",
    "medium": "#d68910",
    "low": "#2980b9",
    "info": "#7f8c8d",
}

CSS = """
body { font-family: 'Segoe UI', Arial, sans-serif; margin: 0; padding: 0; background: #f4f5f7; color: #1a1a1a; }
.container { max-width: 960px; margin: 0 auto; padding: 32px; }
.report-header { background: #1a2634; color: #fff; padding: 28px 32px; }
.report-header h1 { margin: 0 0 4px 0; font-size: 22px; }
.report-header .sub { color: #9fb3c8; font-size: 13px; }
.case-block { background: #fff; border: 1px solid #e1e4e8; border-radius: 6px; padding: 20px; margin: 20px 0; }
.case-block h2 { margin-top: 0; font-size: 16px; border-bottom: 2px solid #eee; padding-bottom: 8px; }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
td, th { text-align: left; padding: 6px 8px; border-bottom: 1px solid #eee; vertical-align: top; }
th { color: #555; width: 30%; }
.hash { font-family: 'Consolas', monospace; font-size: 12px; word-break: break-all; }
.finding { border-left: 4px solid #ccc; padding: 10px 14px; margin: 10px 0; background: #fafbfc; border-radius: 3px; }
.finding .sev { font-weight: 700; text-transform: uppercase; font-size: 11px; letter-spacing: 0.5px; }
.badge { display: inline-block; padding: 3px 10px; border-radius: 12px; color: #fff; font-size: 12px; font-weight: 600; }
.footer { text-align: center; color: #999; font-size: 11px; margin-top: 30px; }
.gps-link { color: #2980b9; }
.raw-toggle { cursor: pointer; color: #2980b9; font-size: 12px; }
pre { background: #f6f8fa; padding: 10px; border-radius: 4px; font-size: 11px; overflow-x: auto; }
"""


def _table(d):
    rows = ""
    for k, v in d.items():
        if v is None or v == "":
            continue
        v_disp = html.escape(str(v))
        rows += f"<tr><th>{html.escape(str(k))}</th><td>{v_disp}</td></tr>"
    return f"<table>{rows}</table>" if rows else "<p><em>No values present.</em></p>"


def _findings_html(findings):
    if not findings:
        return "<p><em>No findings recorded.</em></p>"
    out = ""
    for f in findings:
        color = SEVERITY_COLOR.get(f["severity"], "#999")
        out += (
            f'<div class="finding" style="border-left-color:{color}">'
            f'<div class="sev" style="color:{color}">{html.escape(str(f["severity"]))}</div>'
            f'<strong>{html.escape(f["check"])}</strong>'
            f'<p style="margin:6px 0 0 0;">{html.escape(f["detail"])}</p>'
            f'</div>'
        )
    return out


def generate_report(evidence_record, module_type, module_analysis, findings, overall_severity, overall_summary, examiner="", case_id="", integrity_check=None):
    """Build the full HTML report string for one evidence file."""
    color = SEVERITY_COLOR.get(overall_severity, "#999")
    generated_at = datetime.now(timezone.utc).isoformat()

    gps_block = ""
    if module_type == "image" and module_analysis.get("gps"):
        gps = module_analysis["gps"]
        if "latitude" in gps:
            gps_block = f"""
            <div class="case-block">
              <h2>GPS / Geolocation</h2>
              {_table({"Latitude": gps.get("latitude"), "Longitude": gps.get("longitude"), "Altitude": gps.get("altitude")})}
              <p>Map reference: <a class="gps-link" href="{html.escape(str(gps['maps_link']), quote=True)}" target="_blank" rel="noopener noreferrer">{html.escape(str(gps['maps_link']))}</a></p>
            </div>"""

    core_props_block = ""
    if module_type == "document":
        core_props_block = f"""
        <div class="case-block">
          <h2>Core Document Properties</h2>
          {_table(module_analysis.get("core_properties", {}))}
        </div>"""
        if module_analysis.get("type") == "pdf":
            core_props_block += f"""
            <div class="case-block">
              <h2>XMP Metadata Stream</h2>
              {_table(module_analysis.get("xmp", {}))}
            </div>"""

    image_props_block = ""
    if module_type == "image":
        image_props_block = f"""
        <div class="case-block">
          <h2>Image / EXIF Summary</h2>
          {_table({
              "Camera Make": module_analysis.get("camera_make"),
              "Camera Model": module_analysis.get("camera_model"),
              "Software": module_analysis.get("software"),
              "Date/Time Original": module_analysis.get("datetime_original"),
              "Date/Time Modified": module_analysis.get("datetime_modified"),
          })}
        </div>"""

    advanced = module_analysis.get("advanced_image", {})
    ela = advanced.get("ela", {}) if isinstance(advanced, dict) else {}
    perceptual = advanced.get("perceptual_hash", {}) if isinstance(advanced, dict) else {}
    advanced_block = ""
    if ela.get("available") or perceptual.get("available"):
        advanced_block = f"""
        <div class="case-block">
          <h2>Advanced Image Screening</h2>
          {_table({
              "Perceptual Hash": perceptual.get("value") if perceptual.get("available") else None,
              "Hash Algorithm": perceptual.get("algorithm"),
              "ELA Method": ela.get("method"),
              "ELA Recompression Quality": ela.get("recompression_quality"),
              "ELA Mean Absolute Difference": ela.get("mean_absolute_difference"),
              "ELA RGB Mean Difference": ela.get("mean_absolute_difference_rgb"),
              "Image Dimensions": f"{ela.get('width')} × {ela.get('height')}" if ela.get("available") else None,
          })}
          <p style="font-size:12px;color:#777;">{html.escape(str(ela.get('interpretation', 'Perceptual hashes are similarity triage aids, not identity proofs.')))}</p>
        </div>"""

    signature = module_analysis.get("file_signature", {})
    signature_block = ""
    if signature:
        signature_block = f"""
        <div class="case-block">
          <h2>File Signature Validation</h2>
          {_table({
              "Filename Extension": signature.get("extension"),
              "Detected Format": signature.get("detected_format"),
              "Signature Evidence": signature.get("signature_detail"),
              "Extension Matches Signature": signature.get("extension_matches_signature"),
          })}
        </div>"""

    integrity = integrity_check or module_analysis.get("integrity_verification", {})
    integrity_state = "MATCH" if integrity.get("matches") else "MISMATCH / NOT VERIFIED"
    integrity_block = f"""
    <div class="case-block">
      <h2>Post-Analysis Integrity Verification</h2>
      {_table({
          "Result": integrity_state,
          "Algorithms Checked": ", ".join(integrity.get("algorithms_checked", [])),
          "Mismatches": ", ".join(integrity.get("mismatches", [])) or "None",
          "Verified At (UTC)": integrity.get("verified_at"),
      })}
      <p style="font-size:12px;color:#777;">A matching digest establishes bit-level consistency only for the checked interval; it does not independently establish provenance, authenticity, or legal admissibility.</p>
    </div>"""

    deep = module_analysis.get("exiftool_deep_scan", {})
    exiftool_block = ""
    if deep.get("available"):
        segments = deep.get("present_segments", [])
        seg_badges = " ".join(
            f'<span class="badge" style="background:#455a64;margin-right:4px;">{html.escape(s)}</span>'
            for s in segments
        )
        serials_html = _table(deep.get("serial_numbers_found", {})) if deep.get("serial_numbers_found") else "<p><em>None found.</em></p>"
        gps_deep_html = _table(deep.get("gps_found", {})) if deep.get("gps_found") else "<p><em>None found.</em></p>"

        # Per-segment tag tables, collapsed by default to keep the report scannable
        segment_details = ""
        for seg_name, tags in deep.get("grouped_metadata", {}).items():
            segment_details += f"""
            <details style="margin-bottom:8px;">
              <summary class="raw-toggle">{html.escape(seg_name)} ({len(tags)} tags)</summary>
              {_table(tags)}
            </details>"""

        exiftool_block = f"""
        <div class="case-block">
          <h2>ExifTool Deep Scan <span style="font-weight:400;font-size:12px;color:#888;">({deep.get('tag_count', 0)} tags across {len(segments)} segments)</span></h2>
          <p><strong>File type:</strong> {html.escape(str(deep.get('file_type')))} &nbsp;|&nbsp; <strong>MIME:</strong> {html.escape(str(deep.get('mime_type')))}</p>
          <p><strong>Metadata segments present:</strong> {seg_badges or '<em>none</em>'}</p>
          <h3 style="font-size:13px;margin:14px 0 6px;">Device Serial Numbers</h3>
          {serials_html}
          <h3 style="font-size:13px;margin:14px 0 6px;">GPS (all segments, incl. video containers)</h3>
          {gps_deep_html}
          <h3 style="font-size:13px;margin:14px 0 6px;">Per-Segment Tag Breakdown</h3>
          {segment_details}
        </div>"""
    elif deep:
        exiftool_block = f"""
        <div class="case-block">
          <h2>ExifTool Deep Scan</h2>
          <p><em>{html.escape(deep.get('error', 'Not available.'))}</em></p>
        </div>"""

    raw_json = html.escape(json.dumps(module_analysis, indent=2, default=str))

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Metadata Forensic Report — {html.escape(evidence_record['filename'])}</title>
<style>{CSS}</style>
</head>
<body>
<div class="report-header">
  <h1>Metadata Forensic Analysis Report</h1>
  <div class="sub">Generated by MetaForensic Toolkit &middot; {generated_at}</div>
</div>
<div class="container">

  <div class="case-block">
    <h2>Case / Examiner Information</h2>
    {_table({"Case ID": case_id or "(not specified)", "Examiner": examiner or "(not specified)", "Report Generated": generated_at})}
  </div>

  <div class="case-block">
    <h2>Evidence Acquisition Record (Chain of Custody)</h2>
    {_table({
        "Filename": evidence_record["filename"],
        "Full Path": evidence_record["full_path"],
        "Acquired At (UTC)": evidence_record["acquired_at"],
        "File Size (bytes)": evidence_record["filesystem"]["size_bytes"],
        "Filesystem Modified": evidence_record["filesystem"]["fs_modified"],
        "Filesystem Accessed": evidence_record["filesystem"]["fs_accessed"],
    })}
    <table>
      <tr><th>MD5</th><td class="hash">{evidence_record['hashes']['md5']}</td></tr>
      <tr><th>SHA1</th><td class="hash">{evidence_record['hashes']['sha1']}</td></tr>
      <tr><th>SHA256</th><td class="hash">{evidence_record['hashes']['sha256']}</td></tr>
      <tr><th>SHA512</th><td class="hash">{evidence_record['hashes'].get('sha512', 'not recorded')}</td></tr>
      <tr><th>Acquisition ID</th><td class="hash">{html.escape(str(evidence_record.get('acquisition_id', 'not recorded')))}</td></tr>
    </table>
    <p style="font-size:12px;color:#777;margin-top:10px;">
      Hashes computed at acquisition time, prior to analysis. Re-hash the
      original evidence file at any time to confirm integrity was preserved
      throughout examination.
    </p>
  </div>

  {integrity_block}
  {signature_block}
  {image_props_block}
  {advanced_block}
  {gps_block}
  {core_props_block}
  {exiftool_block}

  <div class="case-block">
    <h2>Overall Assessment
      <span class="badge" style="background:{color}; float:right;">{overall_severity.upper()}</span>
    </h2>
    <p>{html.escape(overall_summary)}</p>
  </div>

  <div class="case-block">
    <h2>Detailed Findings ({len(findings)})</h2>
    {_findings_html(findings)}
  </div>

  <div class="case-block">
    <h2>Raw Extracted Metadata (for cross-reference)</h2>
    <details>
      <summary class="raw-toggle">Click to expand full raw metadata dump</summary>
      <pre>{raw_json}</pre>
    </details>
  </div>

  <div class="footer">
    This report was generated by an automated tool and should be reviewed and
    validated by a qualified examiner before use in any legal proceeding.
    Findings are heuristic indicators, not conclusive proof of tampering.
  </div>
</div>
</body>
</html>"""
