# MetaForensic Toolkit

MetaForensic Toolkit is a local-first digital-forensics assistant for
metadata extraction, evidence-integrity checks, and preliminary anomaly
screening. It is designed for CHFI-style learning and examiner workflows.
It does not replace forensic acquisition tools, write blockers, validated
procedures, or expert interpretation.

## Capabilities

| Area | Features |
|---|---|
| Evidence acquisition | Unique acquisition ID, UTC acquisition time, file-size/filesystem snapshot, SHA-256 and SHA-512, legacy MD5/SHA-1 |
| Integrity verification | Post-analysis re-hash, mismatch alert, repeat verification from a case manifest |
| File identification | Magic/signature checks for common image, PDF, Office, video and HEIF containers |
| Image metadata | Pillow + ExifRead cross-reference, EXIF, GPS coordinates, camera/software tags, image dimensions |
| Advanced image triage | JPEG ELA summary metrics and 64-bit difference hash for similarity triage |
| Documents | PDF DocInfo/XMP and structure, DOCX core properties/RSIDs, XLSX/XLSM properties/sheets/macros/external-link indicators |
| Deep metadata | Optional ExifTool grouped tags, GPS and device-identifier tag recovery, video and RAW metadata |
| Anomaly triage | Timestamp inconsistencies, metadata-view disagreement, file-signature mismatch and document metadata patterns |
| Reporting | Per-item HTML report, optional JSON detail, batch HTML index and case manifest |

**Important:** ELA, perceptual hashes, timestamps and metadata heuristics are
not authenticity scores. A software tag does not prove malicious editing.
Missing EXIF, XMP or MakerNotes does not prove scrubbing. Validate findings
against original evidence, acquisition notes, system clocks, transfer
history, and independent artifacts.

## Supported formats

- Images: JPG/JPEG, PNG, TIF/TIFF, HEIC (HEIC requires pillow-heif).
- Documents: PDF, DOCX, XLSX, XLSM.
- Video: MP4, MOV, AVI, MKV, 3GP, M4V (ExifTool recommended).
- Camera RAW: CR2, CR3, NEF, ARW, DNG, RAF, RW2, ORF (ExifTool recommended).

A format's extension is not trusted as its actual content type. Signature
checks cover common containers; unsupported signatures are reported as
unevaluated rather than incorrectly classified.

## Installation

Python 3.10 or newer is required. On Debian/Ubuntu:

    sudo apt-get update
    sudo apt-get install -y python3 python3-venv libimage-exiftool-perl

    git clone https://github.com/ketanHub/MetaForensic-Toolkit.git
    cd MetaForensic-Toolkit

    python3 -m venv .venv
    source .venv/bin/activate
    python -m pip install --upgrade pip
    python -m pip install -r requirements.txt

ExifTool is optional for the basic Pillow/document pipeline but strongly
recommended for video, RAW formats, grouped metadata and deeper extraction.
HEIC decoding is provided by the pillow-heif dependency.

For development and tests:

    python -m pip install -r requirements-dev.txt

## CLI

Analyze one item:

    python main.py evidence/photo.jpg --case CASE-2026-014 --examiner "Examiner Name" --json

Analyze a directory recursively:

    python main.py evidence/ -o reports/ --case CASE-2026-014 --examiner "Examiner Name" --json

The output directory contains:

- index.html: batch overview with report links.
- case_manifest.json: acquisition identifiers, evidence paths, digests,
  integrity results, report filenames and processing errors.
- Per-evidence HTML reports and, when --json is supplied, JSON detail files.

Re-verify the recorded evidence paths later:

    python main.py --verify-manifest reports/case_manifest.json

Manifest verification reads the evidence paths recorded at acquisition.
Run it on a system where those paths still resolve to the same evidence
copies. A report showing a digest match does not establish provenance.

## Dashboard

Start the local dashboard:

    python app.py

Open http://127.0.0.1:5000. The dashboard accepts one file per request and
uses the same analysis pipeline as the CLI. It includes a session-bound CSRF
token, a 200 MiB limit, a private temporary upload directory, and cleanup of
the uploaded copy after the response is generated.

For a local WSGI deployment, set a stable secret key and use Gunicorn:

    export METAFORENSIC_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
    gunicorn --bind 127.0.0.1:5000 app:app

Do not bind this dashboard directly to a public interface. See
SECURITY.md before using it with sensitive case material.

## Testing and quality checks

    python -m compileall -q main.py app.py modules tests
    ruff check main.py app.py modules tests
    python -m pytest -q
    pip-audit

GitHub Actions runs compilation, lint and unit tests across supported Python
versions on pushes and pull requests.

## Forensic limitations

- Use an independently validated process to acquire evidence; the toolkit
  does not provide write blocking or a certified acquisition process.
- Filesystem ctime on Linux is inode-change time, not creation time.
- EXIF and Office timestamps may be timezone-naive. The toolkit avoids
  comparing naive timestamps directly with timezone-aware filesystem time.
- ELA differences vary with JPEG quality, resizing, recompression, and image
  content. Interpret the spatial pattern, not just the numeric average.
- Difference hashes are intended for similarity triage, not exact identity.
- PDF DocInfo/XMP differences and missing metadata may have benign causes.
- Device serials, GPS, names and other metadata may be sensitive.
- Reports are examiner aids and are not, by themselves, proof of tampering,
  authorship, authenticity, intent, or legal admissibility.

Review SECURITY.md and CONTRIBUTING.md.
