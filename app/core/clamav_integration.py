
"""Local ClamAV integration for APK Hunter."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, Optional


DEFAULT_CLAMAV_PATHS = [
    Path(r"D:\ClamAV\clamscan.exe"),
    Path(r"C:\Program Files\ClamAV\clamscan.exe"),
    Path(r"C:\Program Files (x86)\ClamAV\clamscan.exe"),
]

DEFAULT_DATABASE_PATHS = [
    Path(r"D:\ClamAV\database"),
    Path(r"C:\ProgramData\ClamAV\database"),
    Path(r"C:\Program Files\ClamAV\database"),
]


def find_clamav_binary() -> Optional[str]:
    candidates = []

    configured = os.environ.get("CLAMSCAN_PATH")
    if configured:
        candidates.append(Path(configured))

    candidates.extend(DEFAULT_CLAMAV_PATHS)

    for exe in ("clamscan.exe", "clamscan", "clamdscan.exe", "clamdscan"):
        found = shutil.which(exe)
        if found:
            candidates.append(Path(found))

    for candidate in candidates:
        if candidate.is_file():
            return str(candidate.resolve())

    return None


def find_clamav_database() -> Optional[str]:
    configured = os.environ.get("CLAMAV_DATABASE")
    candidates = []

    if configured:
        candidates.append(Path(configured))

    candidates.extend(DEFAULT_DATABASE_PATHS)

    for directory in candidates:
        if not directory.is_dir():
            continue

        signatures = (
            list(directory.glob("*.cvd"))
            + list(directory.glob("*.cld"))
        )

        if signatures:
            return str(directory.resolve())

    return None


_SUBPROCESS_KW: Dict[str, Any] = (
    {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0)}
    if sys.platform == "win32"
    else {}
)


def get_clamav_status() -> Dict[str, Any]:
    binary = find_clamav_binary()

    if not binary:
        return {
            "available": False,
            "binary": "",
            "database": "",
            "version": "",
            "reason": "ClamAV executable was not found.",
        }

    try:
        version_result = subprocess.run(
            [binary, "--version"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
            **_SUBPROCESS_KW,
        )

        if version_result.returncode != 0:
            return {
                "available": False,
                "binary": binary,
                "database": "",
                "version": "",
                "reason": "ClamAV executable could not start.",
            }

        version = (
            version_result.stdout or version_result.stderr or ""
        ).strip()

    except Exception as exc:
        return {
            "available": False,
            "binary": binary,
            "database": "",
            "version": "",
            "reason": f"ClamAV verification failed: {exc}",
        }

    database = find_clamav_database()

    if not database:
        return {
            "available": False,
            "binary": binary,
            "database": "",
            "version": version,
            "reason": "ClamAV database files were not found.",
        }

    return {
        "available": True,
        "binary": binary,
        "database": database,
        "version": version,
        "reason": "",
    }


def _run_scan(command, timeout, cancel_check):
    """Drain both pipes and reap our own scanner child on cancellation or timeout."""
    options = dict(stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, **_SUBPROCESS_KW)
    if cancel_check is None:
        return subprocess.run(command, timeout=timeout, check=False, **options)
    deadline = time.monotonic() + timeout
    with subprocess.Popen(command, **options) as child:
        try:
            while not cancel_check():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(command, timeout)
                try:
                    out, err = child.communicate(timeout=min(remaining, 0.1))
                    return subprocess.CompletedProcess(command, child.returncode, out, err)
                except subprocess.TimeoutExpired:
                    continue
            return None
        finally:
            if child.poll() is None:
                child.kill()
                child.communicate()


def scan_file_with_clamav(
    target_path: Path,
    *,
    timeout_seconds: int = 30,
    cancel_check: Optional[Callable[[], bool]] = None,
) -> Dict[str, Any]:
    """Run a local ClamAV scan and return structured results."""

    status = get_clamav_status()

    if not status["available"]:
        return {
            "available": False,
            "executed": False,
            "infected": False,
            "signature": "",
            "raw_output": "",
            "error": status["reason"],
        }

    target = Path(target_path)

    if not target.exists() or not target.is_file():
        return {
            "available": True,
            "executed": False,
            "infected": False,
            "signature": "",
            "raw_output": "",
            "error": f"Target file does not exist: {target}",
        }

    binary = status["binary"]
    database = status["database"]
    bounded_timeout = max(1, min(600, int(timeout_seconds)))

    try:
        proc = _run_scan(
            [binary, f"--database={database}", "--no-summary", "--", str(target.resolve())],
            bounded_timeout, cancel_check,
        )
        if proc is None:
            return {
                "available": True, "executed": False, "infected": False, "cancelled": True,
                "signature": "", "raw_output": "", "error": "ClamAV scan cancelled.",
            }

        output = (proc.stdout or "") + (proc.stderr or "")

        if proc.returncode == 0:
            return {
                "available": True,
                "executed": True,
                "infected": False,
                "signature": "",
                "raw_output": output.strip(),
                "error": "",
            }

        if proc.returncode == 1:
            signature = ""

            for line in output.splitlines():
                if "FOUND" in line:
                    signature = (
                        line.split(":", 1)[-1]
                        .replace("FOUND", "")
                        .strip()
                    )
                    break

            return {
                "available": True,
                "executed": True,
                "infected": True,
                "signature": signature or "ClamAV-Detection",
                "raw_output": output.strip(),
                "error": "",
            }

        return {
            "available": True,
            "executed": False,
            "infected": False,
            "signature": "",
            "raw_output": output.strip(),
            "error": (
                f"ClamAV returned exit code {proc.returncode}."
            ),
        }

    except subprocess.TimeoutExpired:
        return {
            "available": True,
            "executed": False,
            "infected": False,
            "signature": "",
            "raw_output": "",
            "error": f"ClamAV scan timed out after {timeout_seconds} seconds.",
        }

    except Exception as exc:
        return {
            "available": True,
            "executed": False,
            "infected": False,
            "signature": "",
            "raw_output": "",
            "error": f"ClamAV invocation error: {exc}",
        }
