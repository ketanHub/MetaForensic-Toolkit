#!/usr/bin/env python3
"""Local-only Flask dashboard for MetaForensic Toolkit."""
from __future__ import annotations

import hmac
import logging
import os
import secrets
import tempfile
from pathlib import Path

from flask import (
    Flask, abort, make_response, render_template_string, request, session,
)
from werkzeug.utils import secure_filename

from main import analyze_file, classify, IMAGE_EXTS, DOC_EXTS, VIDEO_RAW_EXTS


app = Flask(__name__)
app.secret_key = os.environ.get("METAFORENSIC_SECRET_KEY") or secrets.token_hex(32)
app.config.update(
    MAX_CONTENT_LENGTH=200 * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=False,  # Dashboard binds to loopback HTTP by default.
)
UPLOAD_DIR = tempfile.mkdtemp(prefix="metaforensic_uploads_")
ALL_EXTS = sorted(IMAGE_EXTS | DOC_EXTS | VIDEO_RAW_EXTS)
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("metaforensic.dashboard")

UPLOAD_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>MetaForensic Dashboard</title>
<style>
:root { --accent:#245f83; --dark:#1a2634; --bg:#f4f5f7; }
* { box-sizing:border-box; }
body { font-family:system-ui,Arial,sans-serif; margin:0; background:var(--bg); color:#1a1a1a; }
header { background:var(--dark); color:#fff; padding:22px 32px; }
header h1 { margin:0; font-size:20px; }
header p { color:#aebdca; font-size:13px; margin:5px 0 0; }
main { max-width:760px; margin:36px auto; padding:0 20px; }
.card { background:#fff; border:1px solid #e1e4e8; border-radius:8px; padding:26px; }
.dropzone { border:2px dashed #b6c2cf; border-radius:8px; padding:44px 20px;
  text-align:center; cursor:pointer; background:#fafbfc; }
.dropzone.dragover { border-color:var(--accent); background:#eef6fc; }
.dropzone p { margin:5px 0; color:#555; }
.hint,.supported { font-size:12px; color:#777; }
input[type=file] { display:none; }
.fields { display:flex; gap:14px; margin-top:18px; }
.fields>div { flex:1; min-width:0; }
label { display:block; font-size:12px; font-weight:600; margin-bottom:5px; color:#555; }
input[type=text] { width:100%; padding:10px; border:1px solid #cbd2d9; border-radius:5px; }
button { width:100%; margin-top:20px; padding:12px; border:0; border-radius:6px;
  background:var(--accent); color:white; font-weight:600; cursor:pointer; }
button:disabled { opacity:.5; cursor:not-allowed; }
#preview { color:var(--accent); font-size:13px; font-weight:600; margin-top:12px; }
#status { display:none; text-align:center; margin-top:14px; color:#666; font-size:13px; }
.extensions { display:flex; flex-wrap:wrap; gap:6px; margin-top:15px; }
.extensions span { background:#eef2f5; border-radius:10px; padding:3px 8px; font-size:11px; color:#555; }
@media(max-width:560px) { .fields { flex-direction:column; } }
</style>
</head>
<body>
<header><h1>MetaForensic Dashboard</h1>
<p>Metadata extraction, file-signature checks, integrity verification, and image screening</p></header>
<main><section class="card">
<form id="uploadForm" method="POST" action="/analyze" enctype="multipart/form-data">
<input type="hidden" name="csrf_token" value="{{ csrf_token }}">
<div class="dropzone" id="dropzone">
  <div style="font-size:38px">📁</div><p><strong>Drag and drop evidence here</strong></p>
  <p class="hint">or click to choose a file</p><div id="preview"></div>
</div>
<input type="file" name="evidence_file" id="fileInput" accept="{{ accept }}" required>
<div class="fields">
<div><label for="case_id">Case ID</label>
<input type="text" name="case_id" id="case_id" maxlength="128" autocomplete="off"></div>
<div><label for="examiner">Examiner</label>
<input type="text" name="examiner" id="examiner" maxlength="128" autocomplete="off"></div>
</div>
<button type="submit" id="submitBtn" disabled>Run Forensic Analysis</button>
<div id="status">Analyzing evidence. The uploaded temporary copy is deleted after processing.</div>
</form>
<div class="extensions">{% for ext in exts %}<span>.{{ ext }}</span>{% endfor %}</div>
<p class="supported">Local-only dashboard. Evidence uploads are stored in a private temporary directory and removed after the request. Use the CLI for batch processing.</p>
</section></main>
<script>
const zone=document.getElementById('dropzone'), input=document.getElementById('fileInput');
const preview=document.getElementById('preview'), submit=document.getElementById('submitBtn');
const form=document.getElementById('uploadForm');
zone.addEventListener('click',()=>input.click());
zone.addEventListener('dragover',e=>{e.preventDefault();zone.classList.add('dragover');});
zone.addEventListener('dragleave',()=>zone.classList.remove('dragover'));
zone.addEventListener('drop',e=>{e.preventDefault();zone.classList.remove('dragover');
  if(e.dataTransfer.files.length){input.files=e.dataTransfer.files;updatePreview();}});
input.addEventListener('change',updatePreview);
function updatePreview(){const file=input.files[0];preview.textContent=file?'Selected: '+file.name:'';
  submit.disabled=!file;}
form.addEventListener('submit',()=>{submit.disabled=true;submit.textContent='Analyzing...';
  document.getElementById('status').style.display='block';});
</script>
</body></html>"""


def _csrf_token():
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; "
        "script-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    )
    response.headers["Cache-Control"] = "no-store"
    return response


@app.errorhandler(413)
def request_too_large(_error):
    return "Upload exceeds the 200 MiB limit. Use the CLI for larger evidence files.", 413


@app.route("/", methods=["GET"])
def index():
    return render_template_string(
        UPLOAD_PAGE,
        csrf_token=_csrf_token(),
        exts=ALL_EXTS,
        accept=",".join(f".{extension}" for extension in ALL_EXTS),
    )


@app.route("/analyze", methods=["POST"])
def analyze():
    supplied_token = request.form.get("csrf_token", "")
    expected_token = session.get("csrf_token", "")
    if not expected_token or not hmac.compare_digest(supplied_token, expected_token):
        abort(400, "Invalid or expired request token.")

    uploaded = request.files.get("evidence_file")
    if not uploaded or not uploaded.filename:
        abort(400, "No evidence file was supplied.")

    original_name = uploaded.filename.replace("\\", "/").rsplit("/", 1)[-1]
    safe_name = secure_filename(original_name)
    file_type, extension = classify(safe_name)
    if file_type is None or not extension:
        abort(400, "Unsupported file type.")

    case_id = request.form.get("case_id", "").strip()[:128]
    examiner = request.form.get("examiner", "").strip()[:128]

    descriptor, saved_path = tempfile.mkstemp(
        prefix="evidence_", suffix=f".{extension}", dir=UPLOAD_DIR
    )
    os.close(descriptor)
    try:
        uploaded.save(saved_path)
        html_report, _json_summary = analyze_file(
            saved_path, case_id, examiner, original_filename=original_name
        )
        if html_report is None:
            abort(400, "The evidence file could not be analyzed.")
        response = make_response(html_report)
        response.headers["Content-Type"] = "text/html; charset=utf-8"
        return response
    except Exception:
        logger.exception("Evidence analysis failed")
        abort(500, "Analysis failed. See the local application log for details.")
    finally:
        try:
            Path(saved_path).unlink(missing_ok=True)
        except OSError:
            logger.exception("Unable to remove temporary evidence copy")


if __name__ == "__main__":
    print("\nMetaForensic Dashboard")
    print(f"Private temporary upload directory: {UPLOAD_DIR}")
    print("Open http://127.0.0.1:5000 in your browser\n")
    app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)
