"""
Lightweight APK loading and validation.

Provides two levels of APK access:

  load_apk_metadata()  — ZIP + manifest only (fast, no DEX).
                         Use for Quick Scan and manifest-only analysis.

  load_apk_full()      — Full AnalyzeAPK() (slow, includes DEX analysis).
                         Use for Standard and Deep Scan.

Both functions raise descriptive exceptions on invalid input.
"""

from __future__ import annotations

import hashlib
import os
from typing import Optional

from androguard.core.apk import APK

# ZIP magic bytes: every valid APK must begin with these.
_ZIP_MAGIC = b"PK\x03\x04"


# ------------------------------------------------------------------
# Validation
# ------------------------------------------------------------------

def validate_apk_path(apk_path: str) -> None:
    """
    Raise a descriptive exception if the path is not a valid APK file.

    Checks:
      - Extension is .apk
      - File exists
      - File is non-empty
      - File starts with ZIP magic bytes
    """
    if not apk_path.lower().endswith(".apk"):
        raise ValueError(f"File extension must be .apk: {apk_path}")

    if not os.path.isfile(apk_path):
        raise FileNotFoundError(f"APK file does not exist: {apk_path}")

    size = os.path.getsize(apk_path)
    if size == 0:
        raise ValueError("APK file is empty.")

    try:
        with open(apk_path, "rb") as f:
            header = f.read(4)
    except OSError as exc:
        raise OSError(f"Cannot read APK file: {exc}") from exc

    if header != _ZIP_MAGIC:
        raise ValueError(
            "Not a valid APK: ZIP signature (PK\\x03\\x04) not found. "
            "The file may be corrupt or not an Android application package."
        )


# ------------------------------------------------------------------
# SHA-256
# ------------------------------------------------------------------

def calculate_sha256(
    apk_path: str,
    progress_callback: Optional[callable] = None,
    cancel_check: Optional[callable] = None,
    chunk_size: int = 1024 * 1024,
) -> str:
    """
    Calculate the SHA-256 digest of a file.

    Args:
        apk_path: Path to the file.
        progress_callback: Optional callable(int) receiving 0–100 progress.
        cancel_check: Optional callable() returning True to request cancellation.
        chunk_size: Read chunk size in bytes. Default: 1 MB.

    Returns:
        Lowercase hex digest string (64 characters).

    Raises:
        RuntimeError: If cancellation is requested via cancel_check.
    """
    digest = hashlib.sha256()
    total = max(os.path.getsize(apk_path), 1)
    done = 0

    with open(apk_path, "rb") as f:
        while True:
            if cancel_check and cancel_check():
                raise RuntimeError("Hash calculation cancelled.")
            chunk = f.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
            done += len(chunk)
            if progress_callback:
                try:
                    progress_callback(int(done * 100 / total))
                except Exception:
                    pass  # Never let a callback interrupt hashing.

    return digest.hexdigest()


# ------------------------------------------------------------------
# Lightweight load (Quick Scan / manifest-only)
# ------------------------------------------------------------------

def load_apk_metadata(apk_path: str) -> dict:
    """
    Load APK metadata using the lightweight APK class (no DEX parsing).

    This is the preferred path for Quick Scan. It reads only the ZIP
    directory and AndroidManifest.xml — it does not parse any .dex files.

    Returns a dict with keys:
        apk_object      androguard APK instance (for further manifest queries)
        package_name    str
        app_name        str or None
        version_name    str or None
        version_code    str or None
        min_sdk         str or None
        target_sdk      str or None
        max_sdk         str or None
        permissions     list[str]
        file_size       int (bytes)
        file_name       str

    Raises:
        FileNotFoundError, ValueError, OSError
    """
    validate_apk_path(apk_path)

    apk = APK(apk_path)

    if not apk.is_valid_APK():
        raise ValueError(
            "Androguard reports this file is not a valid Android APK. "
            "It may be a split APK component or a corrupt file."
        )

    permissions = sorted(set(apk.get_permissions() or []))

    return {
        "apk_object": apk,
        "package_name": apk.get_package() or "",
        "app_name": apk.get_app_name(),
        "version_name": apk.get_androidversion_name(),
        "version_code": apk.get_androidversion_code(),
        "min_sdk": apk.get_min_sdk_version(),
        "target_sdk": apk.get_target_sdk_version(),
        "max_sdk": apk.get_max_sdk_version(),
        "permissions": permissions,
        "file_size": os.path.getsize(apk_path),
        "file_name": os.path.basename(apk_path),
    }


# ------------------------------------------------------------------
# Full load (Standard / Deep Scan)
# ------------------------------------------------------------------

def load_apk_full(apk_path: str) -> tuple:
    """
    Load APK with full DEX analysis using AnalyzeAPK().

    This is expensive for large APKs. Only call for Standard/Deep Scan.

    Returns (apk, dex_files, analysis) — the standard androguard triple.

    Raises:
        FileNotFoundError, ValueError, OSError, any androguard exception.
    """
    validate_apk_path(apk_path)

    from androguard.misc import AnalyzeAPK
    return AnalyzeAPK(apk_path)

