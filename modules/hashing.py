"""
hashing.py — Chain-of-custody hashing utilities.

Computes cryptographic hashes of evidence files BEFORE any analysis touches
them, so the report can prove the file wasn't altered during examination.
This is a core requirement for legal admissibility in forensic work.
"""
import hashlib
import os
from datetime import datetime, timezone


def compute_hashes(filepath):
    """Compute MD5, SHA1, and SHA256 for a file. Returns dict."""
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()

    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)

    return {
        "md5": md5.hexdigest(),
        "sha1": sha1.hexdigest(),
        "sha256": sha256.hexdigest(),
    }


def get_filesystem_metadata(filepath):
    """Pull OS-level filesystem timestamps and size — independent of
    embedded file metadata. Used later to cross-check for tampering
    (e.g. embedded 'created' date newer than filesystem mtime)."""
    stat = os.stat(filepath)
    return {
        "size_bytes": stat.st_size,
        "fs_modified": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
        "fs_accessed": datetime.fromtimestamp(stat.st_atime, tz=timezone.utc).isoformat(),
        # ctime = inode change time on Linux, not "creation time" — noted honestly
        "fs_ctime": datetime.fromtimestamp(stat.st_ctime, tz=timezone.utc).isoformat(),
    }


def acquisition_record(filepath):
    """Bundle hash + filesystem snapshot + acquisition timestamp into a
    single record — this is what goes at the top of every report."""
    return {
        "filename": os.path.basename(filepath),
        "full_path": os.path.abspath(filepath),
        "acquired_at": datetime.now(timezone.utc).isoformat(),
        "hashes": compute_hashes(filepath),
        "filesystem": get_filesystem_metadata(filepath),
    }
