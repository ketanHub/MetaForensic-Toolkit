# MetaForensic Toolkit

An automated metadata forensics tool built for CHFI-style digital investigations.
Covers three examination angles in a single pipeline: image EXIF/GPS extraction,
document tampering detection, and anti-forensic metadata-scrubbing detection —
with hash-based chain-of-custody and a court-presentable HTML report.

## Why this project fits CHFI

This maps directly onto the "Metadata Forensics" domain of the CHFI syllabus and
demonstrates three separate learning objectives in one deliverable:

| Objective | Module |
|---|---|
| EXIF/geolocation extraction for OSINT investigations | `modules/image_meta.py` + `modules/exiftool_wrapper.py` |
| Document metadata analysis for authorship/timeline disputes | `modules/doc_meta.py` |
| Anti-forensic scrubbing detection (incl. selective/segment-level) | `modules/tamper_detect.py` |
| Advanced/industry-standard extraction (180+ formats, video, RAW, serials) | `modules/exiftool_wrapper.py` (wraps ExifTool by Phil Harvey) |
| Legal admissibility / evidence integrity | `modules/hashing.py` + report chain-of-custody block |

### ExifTool integration

`exiftool_wrapper.py` shells out to the real ExifTool binary — the actual
industry-standard tool, not a reimplementation — and adds three things the
Pillow/exifread fast path can't do:

- **Segment-grouped output** (`-G1`): every tag is labeled by which metadata
  container it came from (EXIF, XMP, IPTC, MakerNotes, File, QuickTime...).
  This is what makes **selective scrubbing detection** possible — e.g. EXIF
  wiped clean but MakerNotes or XMP left untouched, which single-library
  extraction has no way to notice since it only reads one container.
- **Video and RAW support**: MP4/MOV/AVI and CR2/NEF/ARW/DNG/etc. go straight
  to ExifTool since Pillow can't read them at all — extends the tool from
  "image forensics" to genuinely covering the formats phones and cameras
  actually produce.
- **Device serial number recovery**: hunts MakerNotes-level tags
  (SerialNumber, LensSerialNumber, BodySerialNumber...) across every segment,
  useful for attributing a file to a specific physical device if that device
  is later seized for comparison.

## Features

- **Chain of custody first**: every file is hashed (MD5/SHA1/SHA256) and its
  filesystem timestamps are snapshotted *before* any metadata extraction touches it.
- **Image analysis**: EXIF (via Pillow + exifread cross-validation), GPS
  DMS→decimal conversion with a ready-to-click Maps link, camera/software
  signature detection.
- **Document analysis**: PDF DocInfo *and* XMP metadata streams (checked
  independently — most scrubbing tools only clear one), DOCX/XLSX core
  properties, and DOCX `rsid` revision-session counting (a lesser-known
  artifact that hints at how many editing sessions built a document).
- **Tamper-detection heuristics**: internal timestamp logic checks (e.g.
  "modified" before "created"), embedded-vs-filesystem timestamp drift,
  editing-software fingerprints, dual-metadata-stream asymmetry.
- **Reporting**: self-contained HTML report per file (print-to-PDF for case
  files) plus optional raw JSON export for scripting/SIEM ingestion. Batch
  mode produces an `index.html` summary across a whole evidence folder.

## Setup

Modern Debian/Ubuntu (PEP 668) blocks system-wide `pip install` on purpose —
use a virtual environment, not `--break-system-packages` (that flag really
can break your OS's Python tooling, which is why it's blocked by default).

```bash
cd metaforensic
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate

pip install -r requirements.txt

# ExifTool (system dependency, not a pip package) — the deep-scan engine
sudo apt-get install libimage-exiftool-perl      # Debian/Ubuntu
brew install exiftool                            # macOS
# Windows: download from https://exiftool.org
```

Every time you come back to a new terminal, re-activate the venv first:
```bash
cd metaforensic
source venv/bin/activate
```

The tool runs fine without ExifTool installed (it just skips the deep-scan
layer and notes that in the report), but you lose video/RAW support, serial
number recovery, and selective-scrubbing detection — the advanced findings
below depend on it.

## Dashboard (drag-and-drop web UI)

For a point-and-click interface instead of the CLI:

```bash
source venv/bin/activate     # if not already active
python3 app.py
```

Then open **http://127.0.0.1:5000** in your browser. Drag an evidence file
(or click to browse), optionally fill in Case ID / Examiner, and click
**Run Forensic Analysis** — the same pipeline as the CLI runs and the report
renders directly in the browser. It's local-only (binds to 127.0.0.1, not
your network) and lets you delete the uploaded copy from the server once
you're done reviewing.

## CLI Usage

```bash
# Single file
python3 main.py evidence/photo.jpg --case CASE-2026-014 --examiner "Your Name"

# Whole evidence folder (recurses)
python3 main.py evidence_folder/ -o reports/ --json
```

Supported types: `.jpg .jpeg .png .tiff .tif .heic` (fast-path images),
`.pdf .docx .xlsx .xlsm` (documents), `.mp4 .mov .avi .mkv .3gp .m4v`
(video, via ExifTool), `.cr2 .cr3 .nef .arw .dng .raf .rw2 .orf` (RAW camera
formats, via ExifTool).

Prefer clicking over typing paths? Use the dashboard instead — see above.

## Design notes / talking points for your project writeup

- **Why hash before analysis, not after**: proves the examination itself
  didn't alter evidence — this is the core of admissibility in a report.
- **Why check two PDF metadata streams**: DocInfo and XMP are stored
  separately; a common anti-forensic mistake is scrubbing only one, which
  the tool flags as a distinguishing "scrubbing signature" rather than a
  simple absence of data.
- **Why rsid counting for DOCX**: it's an artifact most students don't know
  about — a good differentiator for a project defense/viva.
- **Limitations to disclose honestly** (good for your report's "Limitations"
  section): heuristics are indicators, not proof; social media platforms
  strip EXIF on upload regardless of tampering; filesystem ctime on Linux
  is inode-change time, not creation time, so cross-platform acquisition
  should note the OS.

## Extending it further (good "future work" section)

- Add HEIC/RAW format support via `pillow-heif`.
- Add ELA (Error Level Analysis) for pixel-level image tampering detection.
- Add a `--reverse-geocode` flag using an offline geocoding dataset.
- Add PDF `/ID` array comparison (first vs second ID can reveal incremental
  saves after signing).
