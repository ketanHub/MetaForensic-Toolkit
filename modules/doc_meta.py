"""Office and PDF metadata extraction with ZIP-bomb guardrails."""
from __future__ import annotations

import re
import zipfile

import openpyxl
import pikepdf
from docx import Document


MAX_ARCHIVE_MEMBERS = 20_000
MAX_ARCHIVE_UNCOMPRESSED = 512 * 1024 * 1024
MAX_ARCHIVE_MEMBER = 128 * 1024 * 1024
MAX_COMPRESSION_RATIO = 500


def _validate_office_archive(filepath):
    """Reject pathological OOXML ZIPs before high-level parsers decompress them."""
    with zipfile.ZipFile(filepath) as archive:
        members = archive.infolist()
        if len(members) > MAX_ARCHIVE_MEMBERS:
            raise ValueError("Office archive contains too many members.")
        total_size = 0
        for member in members:
            if member.file_size > MAX_ARCHIVE_MEMBER:
                raise ValueError(f"Office archive member is too large: {member.filename[:120]}")
            total_size += member.file_size
            if member.file_size and member.compress_size == 0:
                raise ValueError("Office archive contains an invalid compressed member.")
            if member.compress_size and member.file_size / member.compress_size > MAX_COMPRESSION_RATIO:
                raise ValueError(f"Office archive compression ratio exceeds the safety limit: {member.filename[:120]}")
        if total_size > MAX_ARCHIVE_UNCOMPRESSED:
            raise ValueError("Office archive exceeds the uncompressed size limit.")
        return archive.namelist()


def analyze_pdf(filepath):
    out = {"type": "pdf"}
    try:
        with pikepdf.open(filepath) as pdf:
            docinfo = pdf.docinfo
            out["core_properties"] = {str(key): str(value) for key, value in docinfo.items()} if docinfo else {}
            try:
                xmp = pdf.open_metadata()
                out["xmp_present"] = bool(xmp)
                out["xmp"] = {key: str(value) for key, value in dict(xmp).items()} if xmp else {}
            except Exception as exc:
                out["xmp_present"] = False
                out["xmp_error"] = f"{type(exc).__name__}: {exc}"
                out["xmp"] = {}
            out["page_count"] = len(pdf.pages)
            out["is_encrypted"] = pdf.is_encrypted
            out["pdf_version"] = str(pdf.pdf_version)
            out["object_count"] = len(pdf.objects)
    except Exception as exc:
        out["error"] = f"{type(exc).__name__}: {exc}"
    return out


def analyze_docx(filepath):
    out = {"type": "docx"}
    try:
        members = _validate_office_archive(filepath)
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
        if "word/settings.xml" in members:
            with zipfile.ZipFile(filepath) as archive:
                settings_xml = archive.read("word/settings.xml").decode("utf-8", errors="replace")
            rsids = set(re.findall(r'w:rsid(?:Root)?\s+w:val="([0-9A-Fa-f]{8})"', settings_xml))
            out["distinct_rsid_count"] = len(rsids)
        else:
            out["distinct_rsid_count"] = None
        out["author_vs_last_modified_by_mismatch"] = (
            cp.author != cp.last_modified_by if cp.author and cp.last_modified_by else None
        )
        out["archive_member_count"] = len(members)
    except Exception as exc:
        out["error"] = f"{type(exc).__name__}: {exc}"
    return out


def analyze_xlsx(filepath):
    out = {"type": "xlsx"}
    try:
        members = _validate_office_archive(filepath)
        workbook = openpyxl.load_workbook(
            filepath, read_only=True, keep_links=False, data_only=False
        )
        try:
            props = workbook.properties
            creator = props.creator
            last_modified_by = props.lastModifiedBy
            out["core_properties"] = {
                "creator": creator,
                "last_modified_by": last_modified_by,
                "created": str(props.created) if props.created else None,
                "modified": str(props.modified) if props.modified else None,
                "title": props.title,
                "subject": props.subject,
                "category": props.category,
            }
            out["sheet_names"] = workbook.sheetnames
            out["sheet_count"] = len(workbook.sheetnames)
            out["has_vba_project"] = "xl/vbaProject.bin" in members
            out["has_external_links"] = any(name.startswith("xl/externalLinks/") for name in members)
        finally:
            workbook.close()
        out["author_vs_last_modified_by_mismatch"] = (
            creator != last_modified_by if creator and last_modified_by else None
        )
        out["archive_member_count"] = len(members)
    except Exception as exc:
        out["error"] = f"{type(exc).__name__}: {exc}"
    return out


def analyze_document(filepath):
    extension = filepath.lower().rsplit(".", 1)[-1] if "." in filepath else ""
    if extension == "pdf":
        return analyze_pdf(filepath)
    if extension == "docx":
        return analyze_docx(filepath)
    if extension in {"xlsx", "xlsm"}:
        return analyze_xlsx(filepath)
    return {"type": extension, "error": "Unsupported document type."}
