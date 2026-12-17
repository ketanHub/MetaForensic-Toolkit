"""Lightweight file-signature checks to detect extension/content mismatches."""
from __future__ import annotations

import os
import zipfile


def inspect_signature(filepath: str) -> dict:
    """Identify common container signatures without trusting the filename."""
    extension = os.path.splitext(filepath)[1].lower().lstrip(".")
    with open(filepath, "rb") as stream:
        header = stream.read(64)

    detected = None
    detail = None
    if header.startswith(b"%PDF-"):
        detected, detail = "pdf", "PDF magic header"
    elif header.startswith(b"\xff\xd8\xff"):
        detected, detail = "jpeg", "JPEG SOI marker"
    elif header.startswith(b"\x89PNG\r\n\x1a\n"):
        detected, detail = "png", "PNG signature"
    elif header.startswith((b"II*\x00", b"MM\x00*")):
        detected, detail = "tiff", "TIFF byte-order marker"
    elif len(header) >= 12 and header[4:8] == b"ftyp":
        brand = header[8:12].decode("ascii", errors="replace").strip()
        if brand in {"heic", "heix", "hevc", "hevx", "mif1", "msf1"}:
            detected, detail = "heic", f"ISO-BMFF HEIF brand: {brand}"
        else:
            detected, detail = "mp4", f"ISO-BMFF ftyp brand: {brand}"
    elif header.startswith(b"\x1a\x45\xdf\xa3"):
        detected, detail = "mkv", "Matroska EBML header"
    elif header.startswith(b"RIFF") and header[8:12] == b"AVI ":
        detected, detail = "avi", "RIFF/AVI container"
    elif header.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        try:
            with zipfile.ZipFile(filepath) as archive:
                members = archive.infolist()
                if len(members) > 20_000:
                    raise ValueError("ZIP has more than 20,000 directory entries")
                total_size = sum(member.file_size for member in members)
                if total_size > 512 * 1024 * 1024:
                    raise ValueError("ZIP expanded size exceeds 512 MiB")
                if any(
                    member.file_size > 128 * 1024 * 1024
                    or (member.compress_size == 0 and member.file_size > 0)
                    or (member.compress_size > 0 and member.file_size / member.compress_size > 500)
                    for member in members
                ):
                    raise ValueError("ZIP member exceeds file-size or compression-ratio limits")
                names = {member.filename for member in members}
            if "word/document.xml" in names:
                detected, detail = "docx", "Office Open XML Word package"
            elif "xl/workbook.xml" in names:
                detected = "xlsm" if "xl/vbaProject.bin" in names else "xlsx"
                detail = "Office Open XML spreadsheet package"
            else:
                detected, detail = "zip", "ZIP container (not recognized as DOCX/XLSX)"
        except (OSError, zipfile.BadZipFile, ValueError) as exc:
            detected, detail = "zip", f"ZIP container not expanded for signature inspection: {exc}"

    if detected in {"tiff"} and extension in {"tif", "tiff"}:
        matches = True
    elif detected in {"jpeg"} and extension in {"jpg", "jpeg"}:
        matches = True
    elif detected == "mp4" and extension in {"mp4", "mov", "m4v", "3gp"}:
        matches = True
    elif detected == "heic" and extension in {"heic", "heif"}:
        matches = True
    elif detected == "avi" and extension == "avi":
        matches = True
    elif detected == "mkv" and extension == "mkv":
        matches = True
    elif detected in {"docx", "xlsx", "xlsm", "pdf", "png"}:
        matches = detected == extension or (detected == "xlsx" and extension == "xlsm")
    else:
        matches = None

    return {
        "extension": extension,
        "detected_format": detected,
        "signature_detail": detail,
        "extension_matches_signature": matches,
        "evaluated": detected is not None,
    }
