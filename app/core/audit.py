"""Audit Trail — Append-only tamper-evident event log (Phase 9 — Milestone 5).

Implements quarterly- and size-rotated JSONL files with SHA-256 hash chaining.
Each event is a JSON line referencing the SHA-256 hash of the preceding line.

Cross-process locking:
- Windows: msvcrt.locking() (non-blocking LK_NBLCK with bounded retry loop)
- POSIX: fcntl.flock() on a dedicated lock file handle

The lock covers the complete critical section: previous-hash retrieval,
rotation, event construction, writing, and durability operations.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from app.core.app_paths import get_data_root
from app.core.reporting import redact_sensitive_text

BASE_DIR = get_data_root()
AUDIT_DIR = BASE_DIR / "results" / "audit"
AUDIT_DIR.mkdir(parents=True, exist_ok=True)

_FILE_LOCK = threading.Lock()  # Same-process thread safety
_MAX_FILES = 4  # Keep 4 files by default
_MAX_SIZE_BYTES = 10 * 1024 * 1024  # 10MB per file

# Cross-process lock file
_LOCK_FILE = AUDIT_DIR / ".audit.lock"
_DEFAULT_LOCK_TIMEOUT = 15.0

_QUARTER_RE = re.compile(r"^audit_(\d{4})-Q(\d+)\.jsonl$")
_ROTATED_RE = re.compile(r"^audit_(\d{8})-(\d{6})-[0-9a-fA-F]+\.jsonl$")


class AuditLockError(RuntimeError):
    """Raised when the cross-process audit lock cannot be acquired."""


# ---------------------------------------------------------------------------
# Cross-process locking implementation
# ---------------------------------------------------------------------------


class _CrossProcessLock:
    """Cross-process advisory lock using a dedicated lock file.

    Windows: msvcrt.locking() on an open file handle at byte offset 0
    POSIX: fcntl.flock() on an open file handle
    """

    __slots__ = ("_fd", "_acquired", "_lock_path")

    def __init__(self, lock_path: Path) -> None:
        self._fd: Optional[int] = None
        self._acquired = False
        self._lock_path = lock_path

    def acquire(self, timeout: float = _DEFAULT_LOCK_TIMEOUT) -> bool:
        """Acquire the cross-process lock within timeout seconds.

        Returns True if acquired, False otherwise. Never claims success if
        the OS lock could not be obtained.
        """
        if self._acquired:
            return True

        try:
            self._lock_path.parent.mkdir(parents=True, exist_ok=True)
            self._fd = os.open(
                self._lock_path,
                os.O_RDWR | os.O_CREAT,
                0o600,
            )
        except OSError:
            self._fd = None
            return False

        deadline = time.monotonic() + max(0.0, float(timeout))
        try:
            if sys.platform == "win32":
                import msvcrt

                while True:
                    try:
                        os.lseek(self._fd, 0, os.SEEK_SET)
                        msvcrt.locking(self._fd, msvcrt.LK_NBLCK, 1)
                        break
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise
                        time.sleep(0.005)
            else:
                import fcntl

                while True:
                    try:
                        fcntl.flock(self._fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise
                        time.sleep(0.005)
        except (OSError, ImportError):
            try:
                os.close(self._fd)
            except OSError:
                pass
            self._fd = None
            return False

        self._acquired = True
        return True

    def release(self) -> None:
        """Release the cross-process lock safely."""
        if not self._acquired or self._fd is None:
            return

        try:
            if sys.platform == "win32":
                import msvcrt

                os.lseek(self._fd, 0, os.SEEK_SET)
                msvcrt.locking(self._fd, msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(self._fd, fcntl.LOCK_UN)
        except (OSError, ImportError):
            pass
        finally:
            try:
                os.close(self._fd)
            except OSError:
                pass
            self._fd = None
            self._acquired = False

    def __enter__(self) -> "_CrossProcessLock":
        if not self.acquire():
            raise AuditLockError(f"Failed to acquire cross-process audit lock: {self._lock_path}")
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.release()


# Default module-level lock instance (kept in sync with _LOCK_FILE)
_CROSS_PROCESS_LOCK = _CrossProcessLock(_LOCK_FILE)


def _acquire_audit_lock(timeout: float = _DEFAULT_LOCK_TIMEOUT) -> _CrossProcessLock:
    """Acquire the cross-process audit lock or raise AuditLockError.

    Always binds to the current `_LOCK_FILE` path so runtime/test overrides
    take effect immediately.
    """
    global _CROSS_PROCESS_LOCK
    if _CROSS_PROCESS_LOCK._lock_path != _LOCK_FILE:
        _CROSS_PROCESS_LOCK = _CrossProcessLock(_LOCK_FILE)
    if not _CROSS_PROCESS_LOCK.acquire(timeout=timeout):
        raise AuditLockError(f"Failed to acquire cross-process audit lock: {_LOCK_FILE}")
    return _CROSS_PROCESS_LOCK


def _release_audit_lock(lock: Optional[_CrossProcessLock]) -> None:
    """Release the cross-process audit lock."""
    if lock is not None:
        lock.release()


# ---------------------------------------------------------------------------
# Audit file utilities
# ---------------------------------------------------------------------------


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _current_quarter_file() -> Path:
    """Get the current quarterly audit file path."""
    now = _utc_now()
    quarter = (now.month - 1) // 3 + 1
    year = now.year
    return AUDIT_DIR / f"audit_{year}-Q{quarter}.jsonl"


def _first_event_timestamp(file_path: Path) -> Optional[str]:
    """Read the first JSON line's `ts` field if present, else None."""
    try:
        with open(file_path, "r", encoding="utf-8") as f:
            for line in f:
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    data = json.loads(stripped)
                    ts = data.get("ts")
                    return str(ts) if ts else None
                except json.JSONDecodeError:
                    return None
    except OSError:
        return None
    return None


def _file_chronological_key(file_path: Path) -> Tuple[int, str, int, str]:
    """Deterministic chronological sort key for audit files.

    Orders:
    1. Earlier event timestamps / period prefixes first
    2. Rotated archives before active quarterly file for the same period
    3. File mtime_ns and filename as tie-breakers
    """
    name = file_path.name
    first_ts = _first_event_timestamp(file_path) or ""

    m_q = _QUARTER_RE.match(name)
    m_r = _ROTATED_RE.match(name)

    try:
        mtime_ns = file_path.stat().st_mtime_ns
    except OSError:
        mtime_ns = 0

    if first_ts:
        # Active quarterly file is always chronologically after rotated files
        is_active = 1 if m_q else 0
        return (1, first_ts, is_active, f"{mtime_ns:020d}_{name}")

    # Fallback for legacy or empty files without `ts`
    if m_q:
        year, quarter = int(m_q.group(1)), int(m_q.group(2))
        period_key = f"{year:04d}-Q{quarter:02d}-active"
        return (0, period_key, 1, f"{mtime_ns:020d}_{name}")
    if m_r:
        period_key = f"{m_r.group(1)}-{m_r.group(2)}"
        return (0, period_key, 0, f"{mtime_ns:020d}_{name}")
    return (0, name, 0, f"{mtime_ns:020d}_{name}")


def _get_all_audit_files() -> List[Path]:
    """Get all audit files sorted chronologically."""
    if not AUDIT_DIR.exists():
        return []
    files = list(AUDIT_DIR.glob("audit_*.jsonl"))
    files.sort(key=_file_chronological_key)
    return files


def _hash_line(line: str) -> str:
    """Compute SHA-256 hash of a line (strips trailing CR/LF)."""
    return hashlib.sha256(line.rstrip("\r\n").encode("utf-8")).hexdigest()


def _read_last_line(file_path: Path) -> Optional[str]:
    """Read the last complete non-empty line of a file.

    Returns None if file doesn't exist, is empty, or has no valid lines.
    """
    if not file_path.exists():
        return None

    try:
        with open(file_path, "rb") as f:
            f.seek(0, os.SEEK_END)
            pos = f.tell()
            if pos == 0:
                return None

            line = b""
            while pos > 0:
                pos -= 1
                f.seek(pos)
                char = f.read(1)
                if char == b"\n":
                    if line.strip(b"\r\n"):
                        break
                    line = b""
                    continue
                line = char + line
            stripped = line.decode("utf-8").rstrip("\r\n")
            return stripped if stripped else None
    except (OSError, UnicodeDecodeError):
        pass
    return None


def _read_last_line_hash(file_path: Path) -> str:
    """Read the last complete line of a file and return its SHA-256 hash.

    Returns empty string if file doesn't exist, is empty, or has no valid lines.
    """
    last_line = _read_last_line(file_path)
    if not last_line:
        return ""
    return _hash_line(last_line)


def _get_previous_chain_hash(current_file: Path) -> str:
    """Resolve the prev_hash for the next event to be written to current_file.

    If current_file already has events, uses its last line's hash.
    Otherwise (e.g., right after rotation or quarterly rollover), looks back
    to the most recent preceding audit file in AUDIT_DIR so the hash chain
    remains continuous across rotated and quarterly files.
    """
    if current_file.exists() and current_file.stat().st_size > 0:
        h = _read_last_line_hash(current_file)
        if h:
            return h

    files = _get_all_audit_files()
    for prev_file in reversed(files):
        if prev_file == current_file:
            continue
        h = _read_last_line_hash(prev_file)
        if h:
            return h
    return ""


# ---------------------------------------------------------------------------
# Hash-chain verification
# ---------------------------------------------------------------------------


def _verify_chain(file_path: Path) -> bool:
    """Verify the hash chain integrity of a single audit file."""
    return _verify_chain_with_corruption_detection(file_path)["valid"]


def _verify_chain_with_corruption_detection(file_path: Path) -> Dict[str, Any]:
    """Verify the hash chain integrity with detailed corruption & legacy reporting.

    Returns dict with:
    - 'valid' (bool): True if no malformed JSON or broken chained links
    - 'errors' (list[str])
    - 'corrupted_line_num' (int | None)
    - 'truncated' (bool)
    - 'legacy_records' (int): count of legacy records lacking 'prev_hash'
    - 'verified_records' (int): count of chained records verified
    """
    if not file_path.exists():
        return {
            "valid": True,
            "errors": [],
            "corrupted_line_num": None,
            "truncated": False,
            "legacy_records": 0,
            "verified_records": 0,
        }

    prev_hash = ""
    has_seen_record = False
    corrupted_line = None
    truncated = False
    legacy_records = 0
    verified_records = 0

    try:
        with open(file_path, "r", encoding="utf-8") as f:
            for line_num, line in enumerate(f, 1):
                line_stripped = line.rstrip("\r\n")
                if not line_stripped:
                    continue
                try:
                    event = json.loads(line_stripped)
                except json.JSONDecodeError:
                    corrupted_line = line_num
                    truncated = not line.endswith("\n")
                    break

                if not isinstance(event, dict):
                    corrupted_line = line_num
                    truncated = False
                    break

                if "prev_hash" not in event:
                    # Legacy record without hash chaining
                    legacy_records += 1
                    prev_hash = _hash_line(line_stripped)
                    has_seen_record = True
                    continue

                if has_seen_record and event.get("prev_hash") != prev_hash:
                    corrupted_line = line_num
                    break

                verified_records += 1
                prev_hash = _hash_line(line_stripped)
                has_seen_record = True
    except OSError:
        return {
            "valid": False,
            "errors": ["OSError reading file"],
            "corrupted_line_num": None,
            "truncated": False,
            "legacy_records": legacy_records,
            "verified_records": verified_records,
        }

    if corrupted_line is not None:
        return {
            "valid": False,
            "errors": [f"Hash chain broken at line {corrupted_line}"],
            "corrupted_line_num": corrupted_line,
            "truncated": truncated,
            "legacy_records": legacy_records,
            "verified_records": verified_records,
        }
    return {
        "valid": True,
        "errors": [],
        "corrupted_line_num": None,
        "truncated": False,
        "legacy_records": legacy_records,
        "verified_records": verified_records,
    }


def _verify_chain_across_files_detailed(file_paths: List[Path]) -> Dict[str, Any]:
    """Verify hash chain integrity across multiple rotated/quarterly files.

    - Explicitly detects and reports any missing file in `file_paths` with its position.
    - Detects when the earliest retained chained event references a pruned/missing
      predecessor (`pruned_history_detected`).
    - Preserves compatibility with legacy records lacking `prev_hash`.
    """
    missing_archives: List[Dict[str, Any]] = []
    errors: List[str] = []
    pruned_history_detected = False

    if not file_paths:
        return {
            "valid": True,
            "missing_archives": missing_archives,
            "pruned_history_detected": False,
            "errors": errors,
        }

    prev_hash = ""
    has_seen_record = False
    chain_valid = True

    for idx, file_path in enumerate(file_paths):
        if not file_path.exists():
            missing_archives.append({
                "file": file_path.name,
                "path": str(file_path),
                "position": idx,
            })
            errors.append(f"Missing audit archive at position {idx}: {file_path.name}")
            chain_valid = False
            has_seen_record = False
            prev_hash = ""
            continue
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                for line in f:
                    line_stripped = line.rstrip("\r\n")
                    if not line_stripped:
                        continue
                    try:
                        event = json.loads(line_stripped)
                    except json.JSONDecodeError:
                        errors.append(f"Malformed JSON in {file_path.name}")
                        return {
                            "valid": False,
                            "missing_archives": missing_archives,
                            "pruned_history_detected": pruned_history_detected,
                            "errors": errors,
                        }
                    if not isinstance(event, dict):
                        errors.append(f"Non-object JSON record in {file_path.name}")
                        return {
                            "valid": False,
                            "missing_archives": missing_archives,
                            "pruned_history_detected": pruned_history_detected,
                            "errors": errors,
                        }
                    if "prev_hash" not in event:
                        prev_hash = _hash_line(line_stripped)
                        has_seen_record = True
                        continue

                    if not has_seen_record:
                        if event.get("prev_hash"):
                            pruned_history_detected = True
                    elif event.get("prev_hash") != prev_hash:
                        errors.append(f"Cross-file hash chain break in {file_path.name}")
                        chain_valid = False

                    prev_hash = _hash_line(line_stripped)
                    has_seen_record = True
        except OSError:
            errors.append(f"OSError reading {file_path.name}")
            return {
                "valid": False,
                "missing_archives": missing_archives,
                "pruned_history_detected": pruned_history_detected,
                "errors": errors,
            }

    return {
        "valid": chain_valid and len(missing_archives) == 0,
        "missing_archives": missing_archives,
        "pruned_history_detected": pruned_history_detected,
        "errors": errors,
    }


def _verify_chain_across_files(file_paths: List[Path]) -> bool:
    """Verify hash chain integrity across multiple rotated/quarterly files."""
    return bool(_verify_chain_across_files_detailed(file_paths)["valid"])


# ---------------------------------------------------------------------------
# Rotation utilities
# ---------------------------------------------------------------------------


def _unique_archive_path(directory: Path) -> Path:
    """Generate a guaranteed-unique archive filename inside directory."""
    for _ in range(16):
        timestamp = _utc_now().strftime("%Y%m%d-%H%M%S")
        unique_suffix = uuid.uuid4().hex[:8]
        candidate = directory / f"audit_{timestamp}-{unique_suffix}.jsonl"
        if not candidate.exists():
            return candidate
    return directory / f"audit_{_utc_now().strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex}.jsonl"


def _rotate_if_needed(current_file: Optional[Path] = None) -> Path:
    """Rotate current_file to a unique archive if it reaches _MAX_SIZE_BYTES.

    Always returns the **new active** file path (`current_file`), never the
    archived file path, so subsequent writes go into the fresh active file.
    Caller must hold the cross-process lock.
    """
    if current_file is None:
        current_file = _current_quarter_file()

    current_file.parent.mkdir(parents=True, exist_ok=True)

    if current_file.exists() and current_file.stat().st_size >= _MAX_SIZE_BYTES:
        archive_path = _unique_archive_path(current_file.parent)
        current_file.rename(archive_path)
    return current_file


def _cleanup_old_files() -> None:
    """Clean up old files beyond retention.

    Caller must hold the cross-process lock.
    """
    all_files = _get_all_audit_files()
    if len(all_files) > _MAX_FILES:
        for old_file in all_files[:-_MAX_FILES]:
            try:
                old_file.unlink()
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Event logging
# ---------------------------------------------------------------------------


def _write_event_atomic(current_file: Path, line: str) -> bool:
    """Write a single event line atomically using append mode.

    Returns True on success, False on failure.
    """
    try:
        current_file.parent.mkdir(parents=True, exist_ok=True)
        with open(current_file, "ab") as f:
            f.write(line.encode("utf-8"))
            f.flush()
            os.fsync(f.fileno())
        return True
    except OSError:
        return False


def log_event(
    event_type: str,
    *,
    workspace: Optional[str] = None,
    project: Optional[str] = None,
    scan_id: Optional[str] = None,
    scan_mode: Optional[str] = None,
    findings: Optional[int] = None,
    duration: Optional[float] = None,
    cache_hit: Optional[bool] = None,
    format: Optional[str] = None,
    include_fp: Optional[bool] = None,
    severities: Optional[List[str]] = None,
    policy_id: Optional[str] = None,
    changes: Optional[List[Dict[str, Any]]] = None,
    finding_id: Optional[str] = None,
    new_state: Optional[bool] = None,
    user: str = "local",
    **extra: Any,
) -> bool:
    """Log an audit event with tamper-evident hash chaining.

    Uses same-process thread locking and cross-process file locking.
    Never writes if cross-process lock acquisition fails.
    Returns True if written, False if lock acquisition or I/O failed.
    """
    with _FILE_LOCK:
        lock: Optional[_CrossProcessLock] = None
        try:
            lock = _acquire_audit_lock()
            current_file = _current_quarter_file()
            current_file.parent.mkdir(parents=True, exist_ok=True)

            # Rotate oversized active file into a unique archive; writes go to new active file
            current_file = _rotate_if_needed(current_file)
            _cleanup_old_files()

            # Maintain continuous hash chain across rotated/quarterly files
            prev_hash = _get_previous_chain_hash(current_file)

            event: Dict[str, Any] = {
                "ts": _utc_now().isoformat().replace("+00:00", "Z"),
                "event": event_type,
                "user": user,
                "prev_hash": prev_hash,
            }

            if workspace:
                event["workspace"] = workspace
            if project:
                event["project"] = redact_sensitive_text(project)
            if scan_id:
                event["scan_id"] = scan_id
            if scan_mode:
                event["scan_mode"] = scan_mode
            if findings is not None:
                event["findings"] = findings
            if duration is not None:
                event["duration"] = round(duration, 3)
            if cache_hit is not None:
                event["cache_hit"] = cache_hit
            if format:
                event["format"] = format
            if include_fp is not None:
                event["include_false_positives"] = include_fp
            if severities:
                event["severities"] = severities
            if policy_id:
                event["policy_id"] = policy_id
            if changes:
                event["changes"] = changes
            if finding_id:
                event["finding_id"] = finding_id
            if new_state is not None:
                event["new_state"] = new_state

            for k, v in extra.items():
                if v is not None:
                    event[k] = redact_sensitive_text(str(v)) if isinstance(v, str) else v

            line = json.dumps(event, separators=(",", ":"), ensure_ascii=False) + "\n"
            if not _write_event_atomic(current_file, line):
                return False
            return True
        except (OSError, AuditLockError):
            return False
        finally:
            _release_audit_lock(lock)


# ---------------------------------------------------------------------------
# Query and verification
# ---------------------------------------------------------------------------


def query_events(
    *,
    event_type: Optional[str] = None,
    workspace: Optional[str] = None,
    project: Optional[str] = None,
    scan_id: Optional[str] = None,
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    limit: int = 1000,
) -> List[Dict[str, Any]]:
    """Query audit events with filters, returning most recent first."""
    results: List[Dict[str, Any]] = []
    files = _get_all_audit_files()

    for file_path in reversed(files):
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                lines = f.readlines()
            for line in reversed(lines):
                line = line.strip()
                if not line:
                    continue
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(event, dict):
                    continue

                if event_type and event.get("event") != event_type:
                    continue
                if workspace and event.get("workspace") != workspace:
                    continue
                if project and event.get("project") != project:
                    continue
                if scan_id and event.get("scan_id") != scan_id:
                    continue
                if start_time:
                    ts_str = event.get("ts", "")
                    try:
                        ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                        if ts < start_time:
                            continue
                    except ValueError:
                        pass
                if end_time:
                    ts_str = event.get("ts", "")
                    try:
                        ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                        if ts > end_time:
                            continue
                    except ValueError:
                        pass

                results.append(event)
                if len(results) >= limit:
                    return results
        except OSError:
            continue

    return results


def verify_integrity() -> Dict[str, Any]:
    """Verify hash chain integrity of all audit files."""
    errors = []
    files_checked = 0
    files = _get_all_audit_files()

    for file_path in files:
        files_checked += 1
        if not _verify_chain(file_path):
            errors.append(f"Hash chain broken in {file_path.name}")

    return {
        "valid": len(errors) == 0,
        "files_checked": files_checked,
        "errors": errors,
    }


def verify_integrity_detailed() -> Dict[str, Any]:
    """Verify hash chain integrity with detailed corruption & legacy-segment reporting."""
    errors: List[str] = []
    corrupted_files: List[str] = []
    truncated_files: List[str] = []
    legacy_segments: List[Dict[str, Any]] = []
    verified_segments: List[Dict[str, Any]] = []
    files_checked = 0
    files = _get_all_audit_files()

    for file_path in files:
        files_checked += 1
        result = _verify_chain_with_corruption_detection(file_path)
        if result.get("legacy_records", 0) > 0:
            legacy_segments.append({
                "file": file_path.name,
                "legacy_records": result["legacy_records"],
            })
        if result.get("verified_records", 0) > 0 and result["valid"]:
            verified_segments.append({
                "file": file_path.name,
                "verified_records": result["verified_records"],
            })
        if not result["valid"]:
            errors.append(f"Hash chain broken in {file_path.name}")
            corrupted_files.append(file_path.name)
            if result.get("truncated"):
                truncated_files.append(file_path.name)

    cross_detail = _verify_chain_across_files_detailed(files)
    cross_file_valid = cross_detail["valid"]
    missing_archives = cross_detail["missing_archives"]
    pruned_history_detected = cross_detail["pruned_history_detected"]
    for err in cross_detail["errors"]:
        if err not in errors:
            errors.append(err)

    has_legacy_gaps = len(legacy_segments) > 0
    all_valid = len(errors) == 0 and cross_file_valid
    continuous_verified = bool(
        all_valid
        and not has_legacy_gaps
        and not pruned_history_detected
        and not missing_archives
    )

    return {
        "valid": all_valid,
        "files_checked": files_checked,
        "errors": errors,
        "corrupted_files": corrupted_files,
        "truncated_files": truncated_files,
        "cross_file_chain_valid": cross_file_valid,
        "missing_archives": missing_archives,
        "pruned_history_detected": pruned_history_detected,
        "retained_window_valid": all_valid,
        "retention_limit": _MAX_FILES,
        "retained_files": [f.name for f in files],
        "has_legacy_gaps": has_legacy_gaps,
        "continuous_integrity_verified": continuous_verified,
        "legacy_segments": legacy_segments,
        "verified_segments": verified_segments,
    }


def get_recent_events(limit: int = 20) -> List[Dict[str, Any]]:
    """Get the most recent audit events across all files."""
    return query_events(limit=limit)


# ---------------------------------------------------------------------------
# Corruption detection and recovery
# ---------------------------------------------------------------------------


class AuditCorruptionError(Exception):
    """Raised when audit log corruption is detected that cannot be auto-recovered."""

    def __init__(self, message: str, corrupted_file: Path, line_number: int, truncated: bool):
        super().__init__(message)
        self.corrupted_file = corrupted_file
        self.line_number = line_number
        self.truncated = truncated


def detect_and_report_corruption() -> Dict[str, Any]:
    """Scan all audit files and report corruption without modifying files."""
    result = verify_integrity_detailed()

    if not result["valid"]:
        result["recovery_suggestions"] = []
        for f in result.get("corrupted_files", []):
            result["recovery_suggestions"].append(
                f"File {f} has hash chain break. Consider manual inspection or truncation at break point."
            )
        for f in result.get("truncated_files", []):
            result["recovery_suggestions"].append(
                f"File {f} has incomplete final line. Can be safely truncated to last complete record."
            )
        if not result.get("cross_file_chain_valid", True):
            result["recovery_suggestions"].append(
                "Cross-file hash chain broken. The chain between rotated files is discontinuous."
            )

    return result


def _create_unique_backup(corrupted_file: Path) -> Path:
    """Create a unique .bak copy of corrupted_file before any modification."""
    for _ in range(16):
        ts = _utc_now().strftime("%Y%m%d-%H%M%S")
        suffix = uuid.uuid4().hex[:8]
        backup_path = corrupted_file.parent / f"{corrupted_file.stem}.corrupted_{ts}_{suffix}{corrupted_file.suffix}.bak"
        if not backup_path.exists():
            shutil.copy2(corrupted_file, backup_path)
            return backup_path
    raise OSError("Unable to allocate unique backup filename")


def recover_corrupted_file_detailed(
    corrupted_file: Path,
    truncate_at_line: Optional[int] = None,
) -> Dict[str, Any]:
    """Safely recover a corrupted audit file while preserving evidence.

    - Runs under both _FILE_LOCK and cross-process lock.
    - Scans forward from line 1 to distinguish final-record truncation from
      mid-file corruption / hash-chain breaks.
    - Refuses automatic truncation on mid-file corruption unless an explicit
      `truncate_at_line` boundary is provided.
    - Always writes a unique `.bak` backup before modifying the target file.
    - Verifies the recovered content before replacing the target file.
    """
    report: Dict[str, Any] = {
        "success": False,
        "backup_path": None,
        "discarded_range": None,
        "discarded_count": 0,
        "kept_lines": 0,
        "corruption_type": None,
        "error": None,
    }

    if not corrupted_file.exists():
        report["error"] = "Target file does not exist."
        return report

    with _FILE_LOCK:
        lock: Optional[_CrossProcessLock] = None
        try:
            lock = _acquire_audit_lock()
            with open(corrupted_file, "r", encoding="utf-8") as f:
                lines = f.readlines()
            if not lines:
                report["error"] = "Target file is empty."
                return report

            # Forward scan to find the first invalid line or chain break
            check = _verify_chain_with_corruption_detection(corrupted_file)
            first_bad = check.get("corrupted_line_num")

            non_empty_indices = [idx + 1 for idx, ln in enumerate(lines) if ln.strip()]
            last_non_empty = non_empty_indices[-1] if non_empty_indices else 0

            if truncate_at_line is None:
                if first_bad is None:
                    # File is already valid
                    report["success"] = True
                    report["kept_lines"] = len(lines)
                    return report

                if first_bad == 1:
                    report["corruption_type"] = "no_valid_records"
                    report["error"] = "No valid records before first corruption at line 1."
                    return report

                if first_bad < last_non_empty:
                    # Mid-file corruption: later records cannot be trusted automatically
                    report["corruption_type"] = "mid_file"
                    report["error"] = (
                        f"Mid-file corruption at line {first_bad}; explicit truncate_at_line required."
                    )
                    return report

                # Final-record truncation/corruption
                report["corruption_type"] = "final_record"
                keep_count = first_bad - 1
            else:
                if truncate_at_line <= 0 or truncate_at_line > len(lines):
                    report["error"] = f"Invalid truncate_at_line: {truncate_at_line}"
                    return report
                keep_count = truncate_at_line
                if first_bad is not None and first_bad <= keep_count:
                    report["corruption_type"] = "mid_file"
                    report["error"] = (
                        f"Specified boundary {keep_count} includes corrupted line {first_bad}."
                    )
                    return report

            if keep_count <= 0:
                report["error"] = "No valid lines to keep."
                return report

            # Preserve exact original evidence before modifying target
            backup_path = _create_unique_backup(corrupted_file)
            report["backup_path"] = str(backup_path)

            # Write candidate recovery to temp file and verify before atomic replace
            tmp_path = corrupted_file.with_suffix(f".recover_{uuid.uuid4().hex[:8]}.tmp")
            try:
                with open(tmp_path, "w", encoding="utf-8") as f:
                    f.writelines(lines[:keep_count])
                    f.flush()
                    os.fsync(f.fileno())

                verify_res = _verify_chain_with_corruption_detection(tmp_path)
                if not verify_res["valid"]:
                    report["error"] = "Recovered output failed hash-chain verification."
                    return report

                os.replace(tmp_path, corrupted_file)
            finally:
                if tmp_path.exists():
                    try:
                        tmp_path.unlink()
                    except OSError:
                        pass

            discarded_count = len(lines) - keep_count
            report["success"] = True
            report["kept_lines"] = keep_count
            report["discarded_count"] = discarded_count
            report["discarded_range"] = (keep_count + 1, len(lines)) if discarded_count > 0 else None
            return report

        except (OSError, AuditLockError) as exc:
            report["error"] = str(exc)
            return report
        finally:
            _release_audit_lock(lock)


def recover_corrupted_file(corrupted_file: Path, truncate_at_line: Optional[int] = None) -> bool:
    """Safely recover a corrupted audit file, preserving a backup before truncation.

    Returns True if recovery succeeded, False otherwise.
    """
    return bool(recover_corrupted_file_detailed(corrupted_file, truncate_at_line=truncate_at_line)["success"])


# ---------------------------------------------------------------------------
# Convenience functions for specific event types
# ---------------------------------------------------------------------------


def log_scan_started(
    scan_id: str,
    scan_mode: str,
    workspace: Optional[str] = None,
    project: Optional[str] = None,
) -> bool:
    return log_event(
        "scan_started",
        scan_id=scan_id,
        scan_mode=scan_mode,
        workspace=workspace,
        project=project,
    )


def log_scan_completed(
    scan_id: str,
    findings: int,
    duration: float,
    cache_hit: bool,
    scan_mode: str,
    workspace: Optional[str] = None,
    project: Optional[str] = None,
    status: Optional[str] = None,
    partial: Optional[bool] = None,
) -> bool:
    extra: Dict[str, Any] = {}
    if status is not None:
        extra["status"] = status
    if partial is not None:
        extra["partial"] = bool(partial)
    return log_event(
        "scan_completed",
        scan_id=scan_id,
        findings=findings,
        duration=duration,
        cache_hit=cache_hit,
        scan_mode=scan_mode,
        workspace=workspace,
        project=project,
        **extra,
    )


def log_scan_cancelled(
    scan_id: str,
    scan_mode: str,
    workspace: Optional[str] = None,
    project: Optional[str] = None,
) -> bool:
    return log_event(
        "scan_cancelled",
        scan_id=scan_id,
        scan_mode=scan_mode,
        workspace=workspace,
        project=project,
    )


def log_scan_failed(
    scan_id: str,
    error: str,
    scan_mode: str,
    workspace: Optional[str] = None,
    project: Optional[str] = None,
) -> bool:
    return log_event(
        "scan_failed",
        scan_id=scan_id,
        scan_mode=scan_mode,
        workspace=workspace,
        project=project,
        error=error,
    )


def log_export_report(
    scan_id: str,
    format: str,
    include_fp: bool,
    severities: List[str],
    workspace: Optional[str] = None,
    project: Optional[str] = None,
) -> bool:
    return log_event(
        "export_report",
        scan_id=scan_id,
        format=format,
        include_fp=include_fp,
        severities=severities,
        workspace=workspace,
        project=project,
    )


def log_settings_changed(changes: List[Dict[str, Any]]) -> bool:
    return log_event("settings_changed", changes=changes)


def log_policy_created(policy_id: str, policy_name: str) -> bool:
    return log_event("policy_created", policy_id=policy_id, policy_name=policy_name)


def log_policy_changed(policy_id: str, changes: List[Dict[str, Any]]) -> bool:
    return log_event("policy_changed", policy_id=policy_id, changes=changes)


def log_policy_activated(policy_id: str) -> bool:
    return log_event("policy_activated", policy_id=policy_id)


def log_workspace_created(workspace_id: str, workspace_name: str) -> bool:
    return log_event("workspace_created", workspace=workspace_id, workspace_name=workspace_name)


def log_workspace_switched(workspace_id: str) -> bool:
    return log_event("workspace_switched", workspace=workspace_id)


def log_fp_toggled(finding_id: str, new_state: bool, scan_id: str) -> bool:
    return log_event("finding_fp_toggled", finding_id=finding_id, new_state=new_state, scan_id=scan_id)
