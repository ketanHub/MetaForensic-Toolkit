"""Advanced, non-destructive image screening helpers.

ELA is a visualization/screening technique, not a classifier or proof of
manipulation. Results are descriptive metrics only and must be interpreted
against the image's encoding history and a suitable reference.
"""
from __future__ import annotations

import io
import warnings
from pathlib import Path

from PIL import Image, ImageChops, ImageStat


MAX_ELA_PIXELS = 40_000_000


def difference_hash(filepath: str | Path) -> dict:
    """Return a 64-bit difference hash useful for similarity triage."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(filepath) as source:
                width, height = source.size
                if width * height > MAX_ELA_PIXELS:
                    return {"available": False, "reason": "Image exceeds the pixel limit for perceptual hashing."}
                sample = source.convert("L").resize((9, 8), Image.Resampling.LANCZOS)
        pixels = sample.tobytes()
        bits = 0
        for row in range(8):
            offset = row * 9
            for col in range(8):
                bits = (bits << 1) | int(pixels[offset + col] > pixels[offset + col + 1])
        return {"available": True, "algorithm": "dHash-64", "value": f"{bits:016x}"}
    except Exception as exc:
        return {"available": False, "error": f"{type(exc).__name__}: {exc}"}


def analyze_ela(filepath: str | Path, quality: int = 90) -> dict:
    """Compute bounded JPEG Error Level Analysis summary statistics."""
    path = Path(filepath)
    if path.suffix.lower() not in {".jpg", ".jpeg"}:
        return {"available": False, "reason": "ELA screening currently supports JPEG files only."}
    if not 1 <= quality <= 100:
        raise ValueError("ELA quality must be between 1 and 100.")

    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(path) as original:
                if original.format != "JPEG":
                    return {"available": False, "reason": "File extension is JPEG but decoded format is not."}
                width, height = original.size
                pixels = width * height
                if pixels > MAX_ELA_PIXELS:
                    return {
                        "available": False,
                        "reason": f"Image exceeds the ELA pixel limit ({MAX_ELA_PIXELS:,}).",
                        "width": width,
                        "height": height,
                    }
                source = original.convert("RGB")

        buffer = io.BytesIO()
        source.save(buffer, format="JPEG", quality=quality)
        buffer.seek(0)
        with Image.open(buffer) as recompressed:
            difference = ImageChops.difference(source, recompressed.convert("RGB"))
            statistics = ImageStat.Stat(difference)
            channel_means = [round(float(value), 4) for value in statistics.mean]
            return {
                "available": True,
                "method": "JPEG recompression difference (ELA screening)",
                "recompression_quality": quality,
                "width": width,
                "height": height,
                "pixel_count": pixels,
                "mean_absolute_difference_rgb": channel_means,
                "mean_absolute_difference": round(sum(channel_means) / 3, 4),
                "max_channel_difference": max(
                    int(channel_extrema[1]) for channel_extrema in difference.getextrema()
                ),
                "interpretation": (
                    "Descriptive screening metric only. Non-uniform differences can result "
                    "from ordinary JPEG encoding, resizing, edits, or multiple saves; "
                    "do not infer manipulation from this metric alone."
                ),
            }
    except Exception as exc:
        return {"available": False, "error": f"{type(exc).__name__}: {exc}"}


def analyze_advanced_image(filepath: str | Path) -> dict:
    """Run lightweight image triage features without modifying the source."""
    result = {"perceptual_hash": difference_hash(filepath)}
    result["ela"] = analyze_ela(filepath)
    return result
