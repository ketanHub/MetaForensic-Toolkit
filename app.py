#!/usr/bin/env python3
"""
app.py — MetaForensic Dashboard

A local web dashboard for the toolkit: drag/drop (or browse) an evidence
file, it runs the exact same analysis pipeline as the CLI (main.py), and
renders the forensic report inline in the browser.

Run with:
    python3 app.py

Then open: http://127.0.0.1:5000

This is a LOCAL tool — it binds to 127.0.0.1 by default so the upload
endpoint isn't exposed to your network. Evidence files you upload are
written to a temp folder on YOUR machine only, analyzed, and can be
deleted afterward from the dashboard.
"""
import os
import uuid
import tempfile
from datetime import datetime, timezone

from flask import Flask, request, render_template_string, send_from_directory, abort

from main import analyze_file, classify, IMAGE_EXTS, DOC_EXTS, VIDEO_RAW_EXTS

app = Flask(__name__)
UPLOAD_DIR = os.path.join(tempfile.gettempdir(), "metaforensic_uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

ALL_EXTS = sorted(IMAGE_EXTS | DOC_EXTS | VIDEO_RAW_EXTS)
MAX_UPLOAD_MB = 200
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_MB * 1024 * 1024

UPLOAD_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>MetaForensic Dashboard</title>
<style>
  :root { --accent: #2980b9; --dark: #1a2634; --bg: #f4f5f7; }
  * { box-sizing: border-box; }
  body { font-family: 'Segoe UI', Arial, sans-serif; margin: 0; background: var(--bg); color: #1a1a1a; }
  .topbar { background: var(--dark); color: #fff; padding: 22px 32px; }
  .topbar h1 { margin: 0; font-size: 20px; }
  .topbar .sub { color: #9fb3c8; font-size: 13px; margin-top: 4px; }
  .container { max-width: 720px; margin: 40px auto; padding: 0 20px; }
  .card { background: #fff; border: 1px solid #e1e4e8; border-radius: 8px; padding: 28px; margin-bottom: 20px; }
  .dropzone {
    border: 2px dashed #b6c2cf; border-radius: 8px; padding: 50px 20px;
    text-align: center; cursor: pointer; transition: all 0.15s ease; background: #fafbfc;
  }
  .dropzone.dragover { border-color: var(--accent); background: #eef6fc; }
  .dropzone .icon { font-size: 40px; margin-bottom: 10px; }
  .dropzone p { margin: 4px 0; color: #555; }
  .dropzone .hint { font-size: 12px; color: #999; }
  input[type=file] { display: none; }
  .fields { display: flex; gap: 12px; margin-top: 18px; }
  .fields > div { flex: 1; }
  label { font-size: 12px; font-weight: 600; color: #555; display: block; margin-bottom: 4px; }
  input[type=text] {
    width: 100%; padding: 9px 10px; border: 1px solid #d0d7de; border-radius: 5px; font-size: 14px;
  }
  button {
    width: 100%; margin-top: 20px; padding: 12px; background: var(--accent); color: #fff;
    border: none; border-radius: 6px; font-size: 15px; font-weight: 600; cursor: pointer;
  }
  button:hover { background: #23698f; }
  button:disabled { background: #aac4d4; cursor: not-allowed; }
  .filename-preview { margin-top: 12px; font-size: 13px; color: var(--accent); font-weight: 600; }
  .supported { font-size: 12px; color: #888; margin-top: 8px; }
  .status { text-align:center; margin-top: 16px; font-size: 13px; color: #888; display:none; }
  .badges { display:flex; flex-wrap:wrap; gap:6px; margin-top: 10px; }
  .badges span { background:#eef2f5; color:#555; padding:3px 8px; border-radius:10px; font-size:11px; }
</style>
</head>
<body>
<div class="topbar">
  <h1>MetaForensic Dashboard</h1>
  <div class="sub">Drop an evidence file to run EXIF, document, and anti-forensic scrubbing analysis</div>
</div>
<div class="container">
  <div class="card">
    <form id="uploadForm" method="POST" action="/analyze" enctype="multipart/form-data">
      <div class="dropzone" id="dropzone">
        <div class="icon">📁</div>
        <p><strong>Drag & drop</strong> an evidence file here</p>
        <p class="hint">or click to browse</p>
        <div class="filename-preview" id="filenamePreview"></div>
      </div>
      <input type="file" name="evidence_file" id="fileInput" required>

      <div class="fields">
        <div>
          <label for="case_id">Case ID</label>
          <input type="text" name="case_id" id="case_id" placeholder="e.g. CASE-2026-014">
        </div>
        <div>
          <label for="examiner">Examiner</label>
          <input type="text" name="examiner" id="examiner" placeholder="Your name">
        </div>
      </div>

      <button type="submit" id="submitBtn" disabled>Run Forensic Analysis</button>
      <div class="status" id="statusMsg">Analyzing — hashing, extracting metadata, running heuristics…</div>
    </form>
    <div class="badges">
      {% for ext in exts %}<span>.{{ ext }}</span>{% endfor %}
    </div>
    <p class="supported">Images, documents, video, and RAW camera formats supported. Files never leave your machine — this runs entirely locally.</p>
  </div>
</div>
<script>
  const dropzone = document.getElementById('dropzone');
  const fileInput = document.getElementById('fileInput');
  const preview = document.getElementById('filenamePreview');
  const submitBtn = document.getElementById('submitBtn');
  const form = document.getElementById('uploadForm');
  const statusMsg = document.getElementById('statusMsg');

  dropzone.addEventListener('click', () => fileInput.click());

  dropzone.addEventListener('dragover', (e) => { e.preventDefault(); dropzone.classList.add('dragover'); });
  dropzone.addEventListener('dragleave', () => dropzone.classList.remove('dragover'));
  dropzone.addEventListener('drop', (e) => {
    e.preventDefault();
    dropzone.classList.remove('dragover');
    if (e.dataTransfer.files.length) {
      fileInput.files = e.dataTransfer.files;
      updatePreview();
    }
  });

  fileInput.addEventListener('change', updatePreview);

  function updatePreview() {
    if (fileInput.files.length) {
      preview.textContent = '✓ ' + fileInput.files[0].name;
      submitBtn.disabled = false;
    } else {
      preview.textContent = '';
      submitBtn.disabled = true;
    }
  }

  form.addEventListener('submit', () => {
    submitBtn.disabled = true;
    submitBtn.textContent = 'Analyzing...';
    statusMsg.style.display = 'block';
  });
</script>
</body>
</html>"""


@app.route("/")
def index():
    return render_template_string(UPLOAD_PAGE, exts=ALL_EXTS)


@app.route("/analyze", methods=["POST"])
def analyze():
    uploaded = request.files.get("evidence_file")
    if not uploaded or uploaded.filename == "":
        abort(400, "No file uploaded")

    case_id = request.form.get("case_id", "").strip()
    examiner = request.form.get("examiner", "").strip()

    file_type, ext = classify(uploaded.filename)
    if file_type is None:
        return f"""<p style="font-family:sans-serif;padding:40px;">
        Unsupported file type: .{ext}<br>
        Supported: {', '.join(ALL_EXTS)}<br><br>
        <a href="/">&larr; Back</a></p>""", 400

    # Save with a unique prefix so concurrent uploads don't collide, but
    # keep the original filename visible in the report for the examiner.
    safe_name = f"{uuid.uuid4().hex[:8]}_{uploaded.filename}"
    saved_path = os.path.join(UPLOAD_DIR, safe_name)
    uploaded.save(saved_path)

    try:
        html_report, json_summary = analyze_file(saved_path, case_id, examiner)
    except Exception as e:
        return f"""<p style="font-family:sans-serif;padding:40px;">
        Analysis failed: {e}<br><br>
        <a href="/">&larr; Back</a></p>""", 500

    if html_report is None:
        return f"""<p style="font-family:sans-serif;padding:40px;">
        Could not analyze this file.<br><br>
        <a href="/">&larr; Back</a></p>""", 400

    # Inject a small nav bar (back link + delete-evidence link) into the
    # generated report so the dashboard flow feels connected.
    nav_bar = f"""
    <div style="background:#1a2634; padding:10px 32px; display:flex; gap:20px; align-items:center;">
      <a href="/" style="color:#9fb3c8; text-decoration:none; font-size:13px;">&larr; New Analysis</a>
      <form action="/delete/{safe_name}" method="POST" style="margin:0;">
        <button type="submit" style="background:none; border:1px solid #9fb3c8; color:#9fb3c8; padding:4px 10px; border-radius:4px; font-size:12px; cursor:pointer;">
          Delete uploaded evidence copy from server
        </button>
      </form>
    </div>"""
    html_report = html_report.replace("<body>", "<body>" + nav_bar, 1)

    return html_report


@app.route("/delete/<filename>", methods=["POST"])
def delete_evidence(filename):
    """Lets the examiner scrub the uploaded copy off the local temp dir
    once they're done — the dashboard doesn't auto-retain evidence files."""
    path = os.path.join(UPLOAD_DIR, filename)
    if os.path.abspath(path).startswith(os.path.abspath(UPLOAD_DIR)) and os.path.exists(path):
        os.remove(path)
        return """<p style="font-family:sans-serif;padding:40px;">
        Uploaded evidence copy deleted from server.<br><br>
        <a href="/">&larr; New Analysis</a></p>"""
    abort(404)


if __name__ == "__main__":
    print(f"\nMetaForensic Dashboard")
    print(f"Temp upload dir: {UPLOAD_DIR}")
    print(f"Open in your browser: http://127.0.0.1:5000\n")
    app.run(host="127.0.0.1", port=5000, debug=False)
