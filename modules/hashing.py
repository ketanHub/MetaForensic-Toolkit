"""Evidence acquisition, cryptographic hashing, and integrity verification.

SHA-256 and SHA-512 are the primary integrity digests. MD5 and SHA-1 are
retained only for legacy interoperability and must not be used as security
proofs. Files are opened without following symlinks where the OS supports it.
"""
from __future__ import annotations

import hashlib
import os
import stat
import uuid
from datetime import datetime, timezone


class EvidenceChangedError(RuntimeError):
    """Raised when a file changes while it is being hashed."""


def _stat_identity(value: os.stat_result) -> tuple[int, int, int, int, int]:
    return (
        value.st_dev,
        value.st_ino,
        value.st_size,
        value.st_mtime_ns,
        value.st_ctime_ns,
    )


def _open_evidence(filepath: str | os.PathLike[str]) -> int:
    path = os.fspath(filepath)
    before = os.stat(path, follow_symlinks=False)
    if not stat.S_ISREG(before.st_mode):
        raise ValueError("Evidence source must be a regular file, not a symlink or directory.")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        opened = os.fstat(fd)
        if _stat_identity(before) != _stat_identity(opened):
            raise EvidenceChangedError("Evidence path changed while it was being opened.")
        return fd
    except Exception:
        os.close(fd)
        raise


def compute_hashes(
    filepath: str | os.PathLike[str],
    expected_stat: os.stat_result | None = None,
) -> dict[str, str]:
    """Stream supported digest algorithms over a stable regular file."""
    digests = {
        "md5": hashlib.md5(usedforsecurity=False),
        "sha1": hashlib.sha1(usedforsecurity=False),
        "sha256": hashlib.sha256(),
        "sha512": hashlib.sha512(),
    }
    fd = _open_evidence(filepath)
    try:
        before = os.fstat(fd)
        if expected_stat is not None and _stat_identity(before) != _stat_identity(expected_stat):
            raise EvidenceChangedError("Evidence file identity changed before hashing began.")
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("Evidence source must be a regular file.")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                for digest in digests.values():
                    digest.update(chunk)
        after = os.fstat(fd)
        if _stat_identity(before) != _stat_identity(after):
            raise EvidenceChangedError("Evidence changed while its hashes were being calculated.")
    finally:
        os.close(fd)
    return {name: digest.hexdigest() for name, digest in digests.items()}


def get_filesystem_metadata(
    filepath: str | os.PathLike[str],
    stat_result: os.stat_result | None = None,
) -> dict:
    """Capture filesystem metadata before content reads can update access time.

    On Linux, ctime is inode-change time, not file creation time. Birth time is
    reported only when the platform exposes it.
    """
    info = stat_result or os.stat(filepath, follow_symlinks=False)
    result = {
        "size_bytes": info.st_size,
        "fs_modified": datetime.fromtimestamp(info.st_mtime, tz=timezone.utc).isoformat(),
        "fs_accessed": datetime.fromtimestamp(info.st_atime, tz=timezone.utc).isoformat(),
        "fs_ctime": datetime.fromtimestamp(info.st_ctime, tz=timezone.utc).isoformat(),
        "mode_octal": oct(stat.S_IMODE(info.st_mode)),
        "inode": getattr(info, "st_ino", None),
        "device": getattr(info, "st_dev", None),
        "link_count": getattr(info, "st_nlink", None),
        "fs_birthtime": (
            datetime.fromtimestamp(info.st_birthtime, tz=timezone.utc).isoformat()
            if hasattr(info, "st_birthtime") else None
        ),
        "ctime_semantics": "inode change time on Linux; not creation time",
    }
    return {key: value for key, value in result.items() if value is not None}


def acquisition_record(
    filepath: str | os.PathLike[str],
    original_filename: str | None = None,
) -> dict:
    """Create a uniquely identified evidence record and initial digests."""
    path = os.path.abspath(os.fspath(filepath))
    acquired_at = datetime.now(timezone.utc).isoformat()
    info = os.stat(path, follow_symlinks=False)
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise ValueError("Evidence source must be a regular file, not a symlink or directory.")

    hashes = compute_hashes(path, expected_stat=info)
    return {
        "acquisition_id": uuid.uuid4().hex,
        "filename": original_filename or os.path.basename(path),
        "full_path": path,
        "acquired_at": acquired_at,
        "hashes": hashes,
        "filesystem": get_filesystem_metadata(path, info),
        "hash_algorithms": {
            "primary": ["sha256", "sha512"],
            "legacy_interoperability_only": ["md5", "sha1"],
        },
    }


def verify_hashes(
    filepath: str | os.PathLike[str],
    expected_hashes: dict[str, str],
) -> dict:
    """Re-hash a file and compare every expected algorithm present."""
    actual = compute_hashes(filepath)
    mismatches = [
        algorithm for algorithm, expected in expected_hashes.items()
        if algorithm in actual and actual[algorithm].lower() != str(expected).lower()
    ]
    checked = [algorithm for algorithm in expected_hashes if algorithm in actual]
    return {
        "verified_at": datetime.now(timezone.utc).isoformat(),
        "matches": bool(checked) and not mismatches,
        "algorithms_checked": checked,
        "mismatches": mismatches,
        "expected": {key: expected_hashes[key] for key in checked},
        "actual": {key: actual[key] for key in checked},
    }
