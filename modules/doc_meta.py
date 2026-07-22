"""
doc_meta.py — Office/PDF document metadata extraction for authorship &
timeline-manipulation investigations.

Pulls core properties (author, creator, timestamps, revision/edit-time),
plus, for DOCX, the `rsid` revision-save IDs which can reveal how many
distinct editing sessions produced a file — a strong tamper/authorship signal
that most people don't know exists in the file format.
"""
import zipfile
import re
from datetime import datetime

import pikepdf
from docx import Document
import openpyxl


def analyze_pdf(filepath):
    out = {"type": "pdf"}
    try:
        with pikepdf.open(filepath) as pdf:
            docinfo = pdf.docinfo
            meta = {str(k): str(v) for k, v in docinfo.items()} if docinfo else {}
            out["core_properties"] = meta

            # XMP metadata is a second, independent metadata stream in PDFs.
            # Comparing it against docinfo catches tools that only scrub one.
            try:
                xmp = pdf.open_metadata()
                out["xmp_present"] = bool(xmp)
                out["xmp"] = {k: str(v) for k, v in dict(xmp).items()} if xmp else {}
            except Exception:
                out["xmp_present"] = False
                out["xmp"] = {}

            out["page_count"] = len(pdf.pages)
            out["is_encrypted"] = pdf.is_encrypted
            out["pdf_version"] = str(pdf.pdf_version)
    except Exception as e:
        out["error"] = str(e)
    return out


def analyze_docx(filepath):
    out = {"type": "docx"}
    try:
        doc = Document(filepath)
        cp = doc.core_properties
        out["core_properties"] = {
            "author": cp.author,
            "last_modified_by": cp.last_modified_by,
            "created": str(cp.created) if cp.created else None,
            "modified": str(cp.modified) if cp.modified else None,
            "last_printed": str(cp.last_printed) if cp.last_printed else None,
            "revision": cp.revision,
            "title": cp.title,
            "subject": cp.subject,
            "comments": cp.comments,
            "category": cp.category,
        }

        # rsid extraction — DOCX stores "revision save IDs" in settings.xml,
        # one new ID gets minted roughly each time the file is saved in a
        # new editing session. Counting distinct rsids gives a rough lower
        # bound on how many edit sessions built the document — useful for
        # spotting "written in one sitting right before submission" vs a
        # document with a genuine multi-day drafting history.
        with zipfile.ZipFile(filepath) as z:
            if "word/settings.xml" in z.namelist():
                settings_xml = z.read("word/settings.xml").decode("utf-8", errors="ignore")
                rsids = set(re.findall(r'w:rsid w:val="([0-9A-Fa-f]{8})"', settings_xml))
                out["distinct_rsid_count"] = len(rsids)
            else:
                out["distinct_rsid_count"] = None

        out["author_vs_last_modified_by_mismatch"] = (
            cp.author != cp.last_modified_by if cp.author and cp.last_modified_by else None
        )
    except Exception as e:
        out["error"] = str(e)
    return out


def analyze_xlsx(filepath):
    out = {"type": "xlsx"}
    try:
        wb = openpyxl.load_workbook(filepath, read_only=True)
        props = wb.properties
        out["core_properties"] = {
            "creator": props.creator,
            "last_modified_by": props.lastModifiedBy,
            "created": str(props.created) if props.created else None,
            "modified": str(props.modified) if props.modified else None,
            "title": props.title,
            "subject": props.subject,
            "category": props.category,
        }
        out["author_vs_last_modified_by_mismatch"] = (
            props.creator != props.lastModifiedBy if props.creator and props.lastModifiedBy else None
        )
    except Exception as e:
        out["error"] = str(e)
    return out


def analyze_document(filepath):
    """Dispatch on extension."""
    ext = filepath.lower().rsplit(".", 1)[-1] if "." in filepath else ""
    if ext == "pdf":
        return analyze_pdf(filepath)
    elif ext == "docx":
        return analyze_docx(filepath)
    elif ext in ("xlsx", "xlsm"):
        return analyze_xlsx(filepath)
    else:
        return {"type": ext, "error": "unsupported document type for this module"}
