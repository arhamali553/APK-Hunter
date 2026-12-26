"""Comprehensive tests for Phase 9 — M5/M6 Audit Trail (app/core/audit.py)."""

from __future__ import annotations

import json
import multiprocessing
import os
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import BrokenBarrierError

import pytest

import app.core.audit as audit_module
from app.core.audit import (
    AuditLockError,
    _CrossProcessLock,
    _acquire_audit_lock,
    _current_quarter_file,
    _get_all_audit_files,
    _hash_line,
    _read_last_line,
    _read_last_line_hash,
    _release_audit_lock,
    _rotate_if_needed,
    _verify_chain,
    _verify_chain_across_files,
    _verify_chain_across_files_detailed,
    _verify_chain_with_corruption_detection,
    _write_event_atomic,
    detect_and_report_corruption,
    get_recent_events,
    log_event,
    log_export_report,
    log_fp_toggled,
    log_policy_activated,
    log_policy_changed,
    log_policy_created,
    log_scan_cancelled,
    log_scan_completed,
    log_scan_failed,
    log_scan_started,
    log_settings_changed,
    log_workspace_created,
    log_workspace_switched,
    query_events,
    recover_corrupted_file,
    recover_corrupted_file_detailed,
    verify_integrity,
    verify_integrity_detailed,
)


@pytest.fixture(autouse=True)
def _isolate_audit_dir(tmp_path: Path, monkeypatch):
    """Redirect audit directory, lock file, and rotation thresholds per test."""
    test_audit_dir = tmp_path / "audit"
    test_audit_dir.mkdir(parents=True, exist_ok=True)
    lock_file = test_audit_dir / ".audit.lock"
    monkeypatch.setattr(audit_module, "AUDIT_DIR", test_audit_dir)
    monkeypatch.setattr(audit_module, "_LOCK_FILE", lock_file)
    monkeypatch.setattr(audit_module, "_CROSS_PROCESS_LOCK", _CrossProcessLock(lock_file))
    monkeypatch.setattr(audit_module, "_MAX_SIZE_BYTES", 10 * 1024 * 1024)
    monkeypatch.setattr(audit_module, "_MAX_FILES", 4)
    yield test_audit_dir


# ============================================================================
# Module-level multiprocessing workers (Windows spawn-compatible)
# ============================================================================


def _init_child_audit(audit_dir: str, max_size_bytes: int | None = None) -> None:
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if repo_root not in sys.path:
        sys.path.insert(0, repo_root)
    import app.core.audit as mod

    aud_path = Path(audit_dir)
    aud_path.mkdir(parents=True, exist_ok=True)
    lock_path = aud_path / ".audit.lock"
    mod.AUDIT_DIR = aud_path
    mod._LOCK_FILE = lock_path
    mod._CROSS_PROCESS_LOCK = mod._CrossProcessLock(lock_path)
    if max_size_bytes is not None:
        mod._MAX_SIZE_BYTES = max_size_bytes


def _mp_writer(worker_id: int, count: int, barrier, audit_dir: str, result_queue):
    """Worker function for multi-process concurrent writes."""
    _init_child_audit(audit_dir)
    import app.core.audit as mod

    ok_count = 0
    for i in range(count):
        try:
            barrier.wait(timeout=10)
        except BrokenBarrierError:
            pass
        if mod.log_event(
            f"mp_{worker_id}_event_{i}",
            workspace=f"ws_{worker_id}",
            project=f"proj_{worker_id}",
            scan_id=f"SCAN-{worker_id}-{i}",
            findings=i,
            duration=0.01,
            cache_hit=False,
        ):
            ok_count += 1
    result_queue.put((worker_id, ok_count))


def _mp_mixed_writer(count: int, barrier, audit_dir: str, result_queue):
    _init_child_audit(audit_dir)
    import app.core.audit as mod

    written = 0
    for i in range(count):
        try:
            barrier.wait(timeout=10)
        except BrokenBarrierError:
            pass
        if mod.log_event(f"rw_event_{i}", workspace="ws", project="proj", scan_id=f"SCAN-{i}"):
            written += 1
    result_queue.put(("writer", written))


def _mp_mixed_reader(count: int, barrier, audit_dir: str, result_queue):
    _init_child_audit(audit_dir)
    import app.core.audit as mod

    read_counts = []
    for _ in range(count):
        try:
            barrier.wait(timeout=10)
        except BrokenBarrierError:
            pass
        events = mod.query_events(limit=200)
        read_counts.append(len(events))
    result_queue.put(("reader", read_counts))


def _mp_rotator(worker_id: int, count: int, barrier, audit_dir: str, max_bytes: int, result_queue):
    _init_child_audit(audit_dir, max_size_bytes=max_bytes)
    import app.core.audit as mod

    mod._MAX_FILES = 100  # Keep all rotated archives for verification
    ok_count = 0
    for i in range(count):
        try:
            barrier.wait(timeout=10)
        except BrokenBarrierError:
            pass
        if mod.log_event(
            f"rot_{worker_id}_{i}",
            workspace="ws",
            project="proj",
            scan_id=f"SCAN-{worker_id}-{i}",
            findings=1,
            duration=0.1,
        ):
            ok_count += 1
    result_queue.put((worker_id, ok_count))


# ============================================================================
# Basic Functionality Tests
# ============================================================================


def test_sequential_writes_retain_all_events():
    """Five sequential writes retain all five events in order."""
    for i in range(5):
        assert log_event(
            f"seq_event_{i}",
            workspace="ws_test",
            project="proj_test",
            scan_id=f"SCAN-{i}",
            findings=i,
            duration=0.1,
            cache_hit=False,
        ) is True

    events = query_events(limit=100)
    assert len(events) == 5
    assert events[0]["event"] == "seq_event_4"
    assert events[4]["event"] == "seq_event_0"


def test_event_ordering():
    """Events maintain chronological order when queried."""
    for i in range(3):
        log_event(f"event_{i}", workspace="ws", project="proj", scan_id=f"SCAN-{i}")

    events = query_events(limit=10)
    assert events[0]["event"] == "event_2"
    assert events[1]["event"] == "event_1"
    assert events[2]["event"] == "event_0"


def test_hash_chain_integrity():
    """Hash chain remains valid across multiple events."""
    for i in range(10):
        log_event(f"chain_event_{i}", workspace="ws", project="proj", scan_id=f"SCAN-{i}")

    result = verify_integrity()
    assert result["valid"] is True
    assert result["files_checked"] == 1
    assert result["errors"] == []


# ============================================================================
# Lock Failure & Thread Concurrency Tests
# ============================================================================


def test_lock_failure_prevents_audit_write(monkeypatch, tmp_path: Path):
    """If cross-process lock acquisition fails, audit write never proceeds."""
    monkeypatch.setattr(
        _CrossProcessLock,
        "acquire",
        lambda self, timeout=15.0: False,
    )

    with pytest.raises(AuditLockError):
        _acquire_audit_lock(timeout=0.05)

    ok = log_event("should_not_write", workspace="ws", project="proj", scan_id="SCAN-LOCK")
    assert ok is False
    assert query_events(limit=10) == []


def test_concurrent_writes():
    """Concurrent writes from multiple threads don't lose events or break chain."""
    errors = []

    def writer(prefix: str, count: int):
        try:
            for i in range(count):
                log_event(
                    f"{prefix}_event_{i}",
                    workspace=f"ws_{prefix}",
                    project=f"proj_{prefix}",
                    scan_id=f"SCAN-{prefix}-{i}",
                    findings=i,
                    duration=0.01,
                    cache_hit=False,
                )
        except Exception as e:
            errors.append(f"{prefix}: {e}")

    threads = [threading.Thread(target=writer, args=(p, 10)) for p in ("A", "B", "C")]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert not errors, f"Thread errors: {errors}"
    events = query_events(limit=100)
    assert len(events) == 30
    result = verify_integrity()
    assert result["valid"] is True


# ============================================================================
# Multi-Process Concurrency Tests (Windows spawn-safe)
# ============================================================================


def test_cross_process_concurrent_writes():
    """Multiple processes writing concurrently don't lose events or break chain."""
    num_processes = 3
    events_per_process = 20
    ctx = multiprocessing.get_context("spawn")
    barrier = ctx.Barrier(num_processes)
    queue = ctx.Queue()

    processes = [
        ctx.Process(
            target=_mp_writer,
            args=(i, events_per_process, barrier, str(audit_module.AUDIT_DIR), queue),
        )
        for i in range(num_processes)
    ]
    for p in processes:
        p.start()
    for p in processes:
        p.join(timeout=30)
        assert p.exitcode == 0, f"Process exited with code {p.exitcode}"

    worker_results = dict(queue.get(timeout=5) for _ in range(num_processes))
    assert all(cnt == events_per_process for cnt in worker_results.values())

    events = query_events(limit=1000)
    assert len(events) == num_processes * events_per_process
    result = verify_integrity()
    assert result["valid"] is True, f"Chain broken: {result['errors']}"


def test_cross_process_mixed_read_write():
    """Concurrent reader and writer processes see consistent state."""
    count = 30
    ctx = multiprocessing.get_context("spawn")
    barrier = ctx.Barrier(2)
    queue = ctx.Queue()

    p_writer = ctx.Process(
        target=_mp_mixed_writer,
        args=(count, barrier, str(audit_module.AUDIT_DIR), queue),
    )
    p_reader = ctx.Process(
        target=_mp_mixed_reader,
        args=(count, barrier, str(audit_module.AUDIT_DIR), queue),
    )
    p_writer.start()
    p_reader.start()
    p_writer.join(timeout=30)
    p_reader.join(timeout=30)

    assert p_writer.exitcode == 0
    assert p_reader.exitcode == 0

    ipc = dict(queue.get(timeout=5) for _ in range(2))
    assert ipc["writer"] == count
    assert len(ipc["reader"]) == count
    assert all(c >= 0 for c in ipc["reader"])
    assert verify_integrity()["valid"] is True


def test_cross_process_rotation_race(monkeypatch):
    """Concurrent size-based rotation across processes preserves all events and chain."""
    max_bytes = 2048
    monkeypatch.setattr(audit_module, "_MAX_SIZE_BYTES", max_bytes)
    monkeypatch.setattr(audit_module, "_MAX_FILES", 100)

    per_proc = 40
    ctx = multiprocessing.get_context("spawn")
    barrier = ctx.Barrier(2)
    queue = ctx.Queue()

    p1 = ctx.Process(
        target=_mp_rotator,
        args=(1, per_proc, barrier, str(audit_module.AUDIT_DIR), max_bytes, queue),
    )
    p2 = ctx.Process(
        target=_mp_rotator,
        args=(2, per_proc, barrier, str(audit_module.AUDIT_DIR), max_bytes, queue),
    )
    p1.start()
    p2.start()
    p1.join(timeout=45)
    p2.join(timeout=45)

    assert p1.exitcode == 0
    assert p2.exitcode == 0

    worker_results = dict(queue.get(timeout=5) for _ in range(2))
    assert sum(worker_results.values()) == 2 * per_proc

    files = list(audit_module.AUDIT_DIR.glob("audit_*.jsonl"))
    assert len(files) >= 2

    events = query_events(limit=5000)
    assert len(events) == 2 * per_proc
    detailed = verify_integrity_detailed()
    assert detailed["valid"] is True
    assert detailed["cross_file_chain_valid"] is True


# ============================================================================
# Rotation and Hash-Chain Continuity Tests
# ============================================================================


def test_size_based_rotation_active_path_and_trigger_event(monkeypatch):
    """Size rotation archives old file, returns new active path, and writes trigger event there."""
    monkeypatch.setattr(audit_module, "_MAX_SIZE_BYTES", 500)
    monkeypatch.setattr(audit_module, "_MAX_FILES", 10)

    active = _current_quarter_file()
    i = 0
    while not active.exists() or active.stat().st_size < 500:
        log_event(f"pre_{i}", workspace="ws", project="proj", scan_id=f"SCAN-{i}")
        i += 1

    assert active.exists() and active.stat().st_size >= 500

    # Trigger rotation via log_event
    assert log_event("trigger_event", workspace="ws", project="proj", scan_id="SCAN-TRIG") is True

    archives = [p for p in _get_all_audit_files() if p != active]
    assert len(archives) == 1
    assert active.exists()

    # Triggering event must be in the new active file, NOT appended to archive
    active_text = active.read_text(encoding="utf-8")
    archive_text = archives[0].read_text(encoding="utf-8")
    assert "trigger_event" in active_text
    assert "trigger_event" not in archive_text

    detailed = verify_integrity_detailed()
    assert detailed["valid"] is True
    assert detailed["cross_file_chain_valid"] is True


def test_quarterly_rotation(monkeypatch):
    """Quarterly rollover creates a new quarterly file and preserves cross-file chain."""
    monkeypatch.setattr(
        audit_module,
        "_utc_now",
        lambda: datetime(2026, 3, 31, 23, 59, tzinfo=timezone.utc),
    )
    for i in range(3):
        log_event(f"q1_event_{i}", workspace="ws", project="proj", scan_id=f"Q1-{i}")

    q1_file = audit_module.AUDIT_DIR / "audit_2026-Q1.jsonl"
    assert q1_file.exists()

    # Roll over into Q2
    monkeypatch.setattr(
        audit_module,
        "_utc_now",
        lambda: datetime(2026, 4, 1, 0, 1, tzinfo=timezone.utc),
    )
    for i in range(3):
        log_event(f"q2_event_{i}", workspace="ws", project="proj", scan_id=f"Q2-{i}")

    q2_file = audit_module.AUDIT_DIR / "audit_2026-Q2.jsonl"
    assert q2_file.exists()
    assert q1_file.exists()

    detailed = verify_integrity_detailed()
    assert detailed["valid"] is True
    assert detailed["cross_file_chain_valid"] is True
    assert detailed["continuous_integrity_verified"] is True
    assert len(query_events(limit=20)) == 6


def test_rotation_unique_filenames(monkeypatch):
    """Repeated rotations produce unique archive filenames."""
    monkeypatch.setattr(audit_module, "_MAX_SIZE_BYTES", 512)
    monkeypatch.setattr(audit_module, "_MAX_FILES", 20)

    for i in range(15):
        log_event(f"rot_{i}", workspace="ws", project="proj", scan_id=f"SCAN-{i}", findings=1000)

    files = _get_all_audit_files()
    assert len(files) >= 3
    names = [f.name for f in files]
    assert len(names) == len(set(names))


def test_rotation_preserves_existing_logs(monkeypatch):
    """Rotation preserves existing rotated logs and query_events returns all."""
    monkeypatch.setattr(audit_module, "_MAX_SIZE_BYTES", 1024)
    monkeypatch.setattr(audit_module, "_MAX_FILES", 20)

    for i in range(10):
        log_event(f"init_{i}", workspace="ws", project="proj", scan_id=f"SCAN-init-{i}")
    for i in range(10):
        log_event(f"rot_{i}", workspace="ws", project="proj", scan_id=f"SCAN-rot-{i}", findings=1000)

    events = query_events(limit=100)
    assert len(events) == 20
    assert any("init_" in e["event"] for e in events)
    assert verify_integrity()["valid"] is True


def test_rotation_no_overwrite(monkeypatch):
    """Rotation does not overwrite existing rotation files."""
    monkeypatch.setattr(audit_module, "_MAX_SIZE_BYTES", 1024)

    existing_rot = audit_module.AUDIT_DIR / "audit_20240101-120000-abc12345.jsonl"
    existing_rot.write_text('{"event":"existing"}\n', encoding="utf-8")

    for i in range(10):
        log_event(f"rot_{i}", workspace="ws", project="proj", scan_id=f"SCAN-rot-{i}", findings=1000)

    assert existing_rot.exists()
    assert "existing" in existing_rot.read_text(encoding="utf-8")


def test_hash_chain_across_rotated_files(monkeypatch):
    """Hash chain continuity works across multiple rotated files."""
    monkeypatch.setattr(audit_module, "_MAX_SIZE_BYTES", 1024)
    monkeypatch.setattr(audit_module, "_MAX_FILES", 50)

    for i in range(25):
        log_event(f"chain_{i}", workspace="ws", project="proj", scan_id=f"SCAN-{i}", findings=1000)

    files = _get_all_audit_files()
    assert len(files) >= 2
    detailed = verify_integrity_detailed()
    assert detailed["cross_file_chain_valid"] is True
    assert detailed["valid"] is True
    assert detailed["continuous_integrity_verified"] is True


def test_hash_chain_within_file():
    """Hash chain integrity within a single file."""
    for i in range(10):
        log_event(f"chain_event_{i}", workspace="ws", project="proj", scan_id=f"SCAN-{i}")

    assert verify_integrity()["valid"] is True
    detailed = verify_integrity_detailed()
    assert detailed["valid"] is True
    assert detailed["cross_file_chain_valid"] is True


# ============================================================================
# Crash Recovery Tests
# ============================================================================


def test_partial_final_record_detection():
    """Incomplete final JSONL record is detected."""
    log_event("good_0", workspace="ws", project="proj", scan_id="SCAN-0")
    log_event("good_1", workspace="ws", project="proj", scan_id="SCAN-1")

    current_file = _current_quarter_file()
    with open(current_file, "a", encoding="utf-8") as f:
        f.write('{"event":"incomplete"')

    result = _verify_chain_with_corruption_detection(current_file)
    assert result["valid"] is False
    assert result["truncated"] is True
    assert result["corrupted_line_num"] == 3


def test_partial_final_record_recovery():
    """Partial final record is recovered safely while creating a unique .bak backup."""
    log_event("good_0", workspace="ws", project="proj", scan_id="SCAN-0")
    log_event("good_1", workspace="ws", project="proj", scan_id="SCAN-1")

    current_file = _current_quarter_file()
    with open(current_file, "a", encoding="utf-8") as f:
        f.write('{"event":"incomplete"')
    original_corrupted = current_file.read_text(encoding="utf-8")

    rep = recover_corrupted_file_detailed(current_file)
    assert rep["success"] is True
    assert rep["corruption_type"] == "final_record"
    assert rep["discarded_range"] == (3, 3)
    assert rep["discarded_count"] == 1
    backup_path = Path(rep["backup_path"])
    assert backup_path.exists()
    assert backup_path.read_text(encoding="utf-8") == original_corrupted

    assert verify_integrity()["valid"] is True
    assert len(query_events(limit=10)) == 2


def test_interrupted_write_recovery():
    """Simulated crash mid-write is detected and safely recovered."""
    for i in range(5):
        log_event(f"event_{i}", workspace="ws", project="proj", scan_id=f"SCAN-{i}")

    current_file = _current_quarter_file()
    lines = current_file.read_text(encoding="utf-8").strip().split("\n")
    current_file.write_text("\n".join(lines[:3]) + '\n{"event":"partial"', encoding="utf-8")

    check = _verify_chain_with_corruption_detection(current_file)
    assert check["valid"] is False
    assert check["truncated"] is True

    assert recover_corrupted_file(current_file) is True
    assert verify_integrity()["valid"] is True
    assert len(query_events(limit=20)) == 3


def test_crash_recovery_preserves_valid_events():
    """Crash recovery preserves all valid events before corruption."""
    for i in range(10):
        log_event(f"event_{i}", workspace="ws", project="proj", scan_id=f"SCAN-{i}")

    current_file = _current_quarter_file()
    lines = current_file.read_text(encoding="utf-8").strip().split("\n")
    current_file.write_text("\n".join(lines[:5]) + '\n{"event":"bad"', encoding="utf-8")

    assert _verify_chain_with_corruption_detection(current_file)["valid"] is False
    assert recover_corrupted_file(current_file) is True
    assert verify_integrity()["valid"] is True
    assert len(query_events(limit=20)) == 5


def test_mid_file_corruption_refuses_auto_truncation():
    """Mid-file corruption requires explicit boundary and never silently drops/trusts later lines."""
    for i in range(5):
        log_event(f"mid_{i}", workspace="ws", project="proj", scan_id=f"SCAN-{i}")

    current_file = _current_quarter_file()
    lines = current_file.read_text(encoding="utf-8").splitlines(keepends=True)
    # Corrupt line 3 (index 2) in the middle while lines 4-5 remain valid JSON
    lines[2] = '{"event":"CORRUPTED_MIDDLE"\n'
    current_file.write_text("".join(lines), encoding="utf-8")
    before = current_file.read_text(encoding="utf-8")

    # Automatic recovery without explicit boundary MUST refuse
    rep_auto = recover_corrupted_file_detailed(current_file)
    assert rep_auto["success"] is False
    assert rep_auto["corruption_type"] == "mid_file"
    assert current_file.read_text(encoding="utf-8") == before

    # Explicit boundary before corruption (keep lines 1..2) succeeds and preserves backup
    rep_explicit = recover_corrupted_file_detailed(current_file, truncate_at_line=2)
    assert rep_explicit["success"] is True
    assert rep_explicit["discarded_range"] == (3, 5)
    assert rep_explicit["discarded_count"] == 3
    assert Path(rep_explicit["backup_path"]).read_text(encoding="utf-8") == before
    assert verify_integrity()["valid"] is True
    assert len(query_events(limit=20)) == 2


def test_malformed_line_detection():
    """Malformed JSON line is detected."""
    log_event("good_0", workspace="ws", project="proj", scan_id="SCAN-0")
    current_file = _current_quarter_file()
    with open(current_file, "a", encoding="utf-8") as f:
        f.write("not valid json\n")

    result = _verify_chain_with_corruption_detection(current_file)
    assert result["valid"] is False
    assert result["corrupted_line_num"] == 2
    assert result["truncated"] is False


# ============================================================================
# Cross-Process Lock Tests
# ============================================================================


def test_cross_process_lock_acquire_release():
    """_acquire_audit_lock and _release_audit_lock work cleanly."""
    lock = _acquire_audit_lock()
    assert lock._acquired is True
    _release_audit_lock(lock)
    assert lock._acquired is False


def test_cross_process_lock_context_manager():
    """_CrossProcessLock context manager acquires and releases properly."""
    lock_file = audit_module.AUDIT_DIR / ".test.lock"
    with _CrossProcessLock(lock_file) as lock:
        assert lock._acquired is True
    assert lock._acquired is False


def test_lock_release_after_exception():
    """Lock is released even if an exception occurs inside the critical section."""
    lock_file = audit_module.AUDIT_DIR / ".exc.lock"
    lock = _CrossProcessLock(lock_file)
    with pytest.raises(RuntimeError):
        with lock:
            assert lock._acquired is True
            raise RuntimeError("Simulated error")
    assert lock._acquired is False


# ============================================================================
# Verification & Legacy Compatibility Tests
# ============================================================================


def test_verify_integrity_detailed():
    """verify_integrity_detailed returns comprehensive integrity report."""
    for i in range(5):
        log_event(f"event_{i}", workspace="ws", project="proj", scan_id=f"SCAN-{i}")

    result = verify_integrity_detailed()
    assert result["valid"] is True
    assert result["files_checked"] == 1
    assert result["errors"] == []
    assert result["corrupted_files"] == []
    assert result["truncated_files"] == []
    assert result["cross_file_chain_valid"] is True
    assert result["continuous_integrity_verified"] is True
    assert result["has_legacy_gaps"] is False


def test_verify_integrity_detects_tampering():
    """Tampering with an event in the middle breaks hash chain."""
    for i in range(5):
        log_event(f"event_{i}", workspace="ws", project="proj", scan_id=f"SCAN-{i}")

    current_file = _current_quarter_file()
    lines = current_file.read_text(encoding="utf-8").strip().split("\n")
    lines[2] = lines[2].replace("event_2", "TAMPERED")
    current_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    result = verify_integrity_detailed()
    assert result["valid"] is False
    assert current_file.name in result["corrupted_files"]


def test_cross_file_chain_verification(monkeypatch):
    """Cross-file chain verification succeeds across rotated files."""
    monkeypatch.setattr(audit_module, "_MAX_SIZE_BYTES", 1024)
    monkeypatch.setattr(audit_module, "_MAX_FILES", 50)

    for i in range(25):
        log_event(f"chain_{i}", workspace="ws", project="proj", scan_id=f"SCAN-{i}", findings=1000)

    detailed = verify_integrity_detailed()
    assert detailed["cross_file_chain_valid"] is True
    assert detailed["valid"] is True


def test_cross_file_chain_break_detection():
    """Cross-file chain break is detected when second file breaks prev_hash link."""
    log_event("file1_event", workspace="ws", project="proj", scan_id="SCAN-1")
    file1 = _current_quarter_file()
    file2 = audit_module.AUDIT_DIR / "audit_2024-Q2.jsonl"
    file1.rename(file2)

    # Write new file event whose prev_hash does NOT match file2's last event
    new_file = _current_quarter_file()
    broken_event = json.dumps({
        "ts": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "event": "file2_event",
        "user": "local",
        "prev_hash": "deadbeef" * 8,
    }) + "\n"
    new_file.write_text(broken_event, encoding="utf-8")

    detailed = verify_integrity_detailed()
    assert detailed["cross_file_chain_valid"] is False
    assert detailed["valid"] is False


def test_legacy_records_without_prev_hash_reported_separately():
    """Legacy logs without prev_hash are readable but flagged as legacy_segments."""
    legacy_file = audit_module.AUDIT_DIR / "audit_2020-Q3.jsonl"
    legacy_file.write_text('{"event":"old_1"}\n{"event":"old_2"}\n', encoding="utf-8")

    # Append modern chained event
    log_event("modern_0", workspace="ws", project="proj", scan_id="SCAN-MOD")

    events = query_events(limit=10)
    assert len(events) == 3

    detailed = verify_integrity_detailed()
    assert detailed["valid"] is True
    assert detailed["has_legacy_gaps"] is True
    assert detailed["continuous_integrity_verified"] is False
    assert len(detailed["legacy_segments"]) == 1
    assert detailed["legacy_segments"][0]["legacy_records"] == 2
    assert len(detailed["verified_segments"]) == 1


def test_existing_logs_remain_intact():
    """Existing audit logs remain intact when new events are appended."""
    log_event("initial_0", workspace="ws", project="proj", scan_id="SCAN-0")
    log_event("initial_1", workspace="ws", project="proj", scan_id="SCAN-1")
    assert len(query_events(limit=10)) == 2

    log_event("new_0", workspace="ws", project="proj", scan_id="SCAN-2")
    log_event("new_1", workspace="ws", project="proj", scan_id="SCAN-3")
    events_after = query_events(limit=10)
    assert len(events_after) == 4
    assert verify_integrity()["valid"] is True


def test_backward_compatibility_old_records(tmp_path: Path, monkeypatch):
    """Old scan history records without project_metadata load correctly."""
    from app.core.scan_history import load_scan_history
    import app.core.scan_history as sh

    hist_dir = tmp_path / "hist"
    hist_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(sh, "_history_dir", lambda: hist_dir)
    old_record = {
        "scan_id": "OLD-SCAN-1",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "display_time": "2024-01-01 00:00:00",
        "file_name": "old.apk",
        "file_path": "/path/old.apk",
        "input_type": "APK",
        "scan_mode": "Quick Scan",
        "duration": 1.0,
        "status": "Completed",
        "sha256": "oldsha",
        "package_name": "com.old.app",
        "project_identity": "apk:com.old.app",
        "total_findings": 3,
        "severity_counts": {"Critical": 1, "High": 1, "Medium": 1, "Low": 0, "Informational": 0},
        "cache_hit": False,
        "result_snapshot": {"findings": [{"id": "f1", "severity": "Critical"}]},
    }
    sh.save_scan_history([old_record])
    history = load_scan_history()
    assert len(history) == 1
    assert history[0].get("project_metadata") is None


# ============================================================================
# Query, Convenience Helpers, and Redaction Tests
# ============================================================================


def test_query_filters():
    """Query filters work correctly."""
    log_event("scan_started", workspace="ws1", project="proj1", scan_id="SCAN-1", scan_mode="Quick Scan")
    log_event("scan_completed", workspace="ws1", project="proj1", scan_id="SCAN-1", findings=5, duration=1.5)
    log_event("scan_started", workspace="ws2", project="proj2", scan_id="SCAN-2", scan_mode="Deep Scan")
    log_event("export_report", workspace="ws1", project="proj1", scan_id="SCAN-1", format="pdf")

    assert len(query_events(workspace="ws1", limit=100)) == 3
    assert len(query_events(event_type="scan_started", limit=100)) == 2
    assert len(query_events(scan_id="SCAN-1", limit=100)) == 3
    assert len(query_events(project="proj2", limit=100)) == 1
    now = datetime.now(timezone.utc)
    assert len(query_events(start_time=now - timedelta(minutes=1), limit=100)) == 4


def test_convenience_event_helpers():
    """All convenience log_* helpers write expected event types and return True."""
    results = [
        log_scan_started("S1", "Standard Scan", workspace="ws", project="p"),
        log_scan_completed("S1", 2, 1.2, False, "Standard Scan", workspace="ws", project="p"),
        log_scan_cancelled("S2", "Quick Scan", workspace="ws", project="p"),
        log_scan_failed("S3", "bad input", "Deep Scan", workspace="ws", project="p"),
        log_export_report("S1", "html", False, ["Critical"], workspace="ws", project="p"),
        log_settings_changed([{"key": "retention", "old": 10, "new": 20}]),
        log_policy_created("pol_1", "Strict"),
        log_policy_changed("pol_1", [{"field": "High", "new": 0}]),
        log_policy_activated("pol_1"),
        log_workspace_created("ws_1", "WS1"),
        log_workspace_switched("ws_1"),
        log_fp_toggled("f_1", True, "S1"),
    ]
    assert all(r is True for r in results)

    events = query_events(limit=50)
    assert len(events) == 12
    assert verify_integrity()["valid"] is True


def test_convenience_wrappers_propagate_failure(monkeypatch):
    """All convenience log_* helpers return False when lock acquisition fails."""
    monkeypatch.setattr(_CrossProcessLock, "acquire", lambda self, timeout=15.0: False)

    assert log_scan_started("S1", "Standard Scan") is False
    assert log_scan_completed("S1", 1, 0.5, False, "Standard Scan") is False
    assert log_scan_cancelled("S1", "Quick Scan") is False
    assert log_scan_failed("S1", "err", "Deep Scan") is False
    assert log_export_report("S1", "json", False, ["High"]) is False
    assert log_settings_changed([{"key": "k", "new": "v"}]) is False
    assert log_policy_created("pol_1", "P") is False
    assert log_policy_changed("pol_1", []) is False
    assert log_policy_activated("pol_1") is False
    assert log_workspace_created("ws_1", "W") is False
    assert log_workspace_switched("ws_1") is False
    assert log_fp_toggled("f_1", True, "S1") is False
    assert query_events(limit=10) == []


def test_missing_archive_detected_in_cross_file_verification():
    """Explicitly supplied missing archive is detected with its chain position."""
    log_event("ev_0", workspace="ws", project="proj", scan_id="S0")
    existing = _current_quarter_file()
    missing = audit_module.AUDIT_DIR / "audit_20250101-000000-deadbeef.jsonl"

    assert _verify_chain_across_files([existing, missing]) is False
    detail = _verify_chain_across_files_detailed([existing, missing])
    assert detail["valid"] is False
    assert len(detail["missing_archives"]) == 1
    assert detail["missing_archives"][0]["file"] == missing.name
    assert detail["missing_archives"][0]["position"] == 1
    assert any("Missing audit archive" in err for err in detail["errors"])


def test_retention_pruning_reports_unverified_historical_continuity(monkeypatch):
    """Pruning old archives keeps retained window valid but marks full history unverified."""
    monkeypatch.setattr(audit_module, "_MAX_SIZE_BYTES", 400)
    monkeypatch.setattr(audit_module, "_MAX_FILES", 2)

    for i in range(15):
        log_event(f"prune_{i}", workspace="ws", project="proj", scan_id=f"SCAN-{i}", findings=1000)

    retained = _get_all_audit_files()
    assert len(retained) == 2

    detailed = verify_integrity_detailed()
    assert detailed["retained_window_valid"] is True
    assert detailed["cross_file_chain_valid"] is True
    assert detailed["pruned_history_detected"] is True
    assert detailed["continuous_integrity_verified"] is False
    assert detailed["retention_limit"] == 2
    assert len(detailed["retained_files"]) == 2


def test_sensitive_data_redaction():
    """Sensitive data in project field is redacted."""
    log_event("test_event", workspace="ws", project="/home/user/api_key=secret123/project", scan_id="SCAN-1")
    events = query_events(limit=10)
    assert len(events) == 1
    project = events[0].get("project", "")
    assert "secret123" not in project
    assert "[REDACTED]" in project


def test_get_recent_events():
    """get_recent_events returns most recent events across all files."""
    for i in range(15):
        log_event(f"recent_{i}", workspace="ws", project="proj", scan_id=f"SCAN-{i}")

    recent = get_recent_events(limit=5)
    assert len(recent) == 5
    assert recent[0]["event"] == "recent_14"
    assert recent[4]["event"] == "recent_10"


# ============================================================================
# Low-level Utilities Tests
# ============================================================================


def test_hash_line_consistency():
    """_hash_line returns deterministic SHA-256."""
    line = '{"ts":"2026-01-01T00:00:00Z","event":"test"}'
    assert _hash_line(line) == _hash_line(line)
    assert len(_hash_line(line)) == 64


def test_hash_line_handles_crlf():
    """_hash_line strips both CR and LF."""
    assert _hash_line('{"a":1}\n') == _hash_line('{"a":1}\r\n')
    assert _hash_line('{"a":1}') == _hash_line('{"a":1}\r\n')


def test_read_last_line_hash():
    """_read_last_line_hash returns correct hash."""
    log_event("event_1", workspace="ws", project="proj", scan_id="SCAN-1")
    log_event("event_2", workspace="ws", project="proj", scan_id="SCAN-2")

    current_file = _current_quarter_file()
    hash_val = _read_last_line_hash(current_file)
    assert hash_val != ""
    lines = current_file.read_text(encoding="utf-8").splitlines()
    assert hash_val == _hash_line(lines[-1])


def test_read_last_line():
    """_read_last_line returns last complete line."""
    log_event("event_1", workspace="ws", project="proj", scan_id="SCAN-1")
    log_event("event_2", workspace="ws", project="proj", scan_id="SCAN-2")

    current_file = _current_quarter_file()
    line = _read_last_line(current_file)
    assert line is not None
    assert "event_2" in line


def test_verify_chain_handles_empty_file():
    """_verify_chain handles empty files gracefully."""
    current_file = _current_quarter_file()
    current_file.write_text("", encoding="utf-8")
    assert _verify_chain(current_file) is True


def test_verify_chain_handles_missing_file():
    """_verify_chain returns True for missing files."""
    missing = audit_module.AUDIT_DIR / "audit_2020-Q1.jsonl"
    assert _verify_chain(missing) is True


def test_verify_chain_with_corruption_detection():
    """_verify_chain_with_corruption_detection reports tampered chain break."""
    log_event("good_0", workspace="ws", project="proj", scan_id="SCAN-0")
    log_event("good_1", workspace="ws", project="proj", scan_id="SCAN-1")

    current_file = _current_quarter_file()
    lines = current_file.read_text(encoding="utf-8").strip().split("\n")
    lines[0] = lines[0].replace("good_0", "TAMPERED")
    current_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    result = _verify_chain_with_corruption_detection(current_file)
    assert result["valid"] is False
    assert result["corrupted_line_num"] == 2
    assert result["truncated"] is False


def test_verify_chain_with_corruption_detection_truncated():
    """_verify_chain_with_corruption_detection detects truncation."""
    log_event("good_0", workspace="ws", project="proj", scan_id="SCAN-0")
    current_file = _current_quarter_file()
    with open(current_file, "a", encoding="utf-8") as f:
        f.write('{"event":"incomplete"')

    result = _verify_chain_with_corruption_detection(current_file)
    assert result["valid"] is False
    assert result["truncated"] is True


def test_write_event_atomic():
    """_write_event_atomic writes correctly."""
    test_file = audit_module.AUDIT_DIR / "test.jsonl"
    line = '{"test":1}\n'
    assert _write_event_atomic(test_file, line) is True
    assert test_file.read_text(encoding="utf-8") == line


def test_write_event_atomic_failure():
    """_write_event_atomic returns False when target is a directory."""
    assert _write_event_atomic(audit_module.AUDIT_DIR, '{"test":1}\n') is False


def test_detect_and_report_corruption():
    """detect_and_report_corruption reports tampering and suggestions."""
    log_event("event_0", workspace="ws", project="proj", scan_id="SCAN-0")
    log_event("event_1", workspace="ws", project="proj", scan_id="SCAN-1")

    current_file = _current_quarter_file()
    lines = current_file.read_text(encoding="utf-8").strip().split("\n")
    lines[0] = lines[0].replace("event_0", "TAMPERED")
    current_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    report = detect_and_report_corruption()
    assert report["valid"] is False
    assert len(report["errors"]) > 0
    assert len(report["recovery_suggestions"]) > 0


def test_detect_and_report_corruption_clean():
    """detect_and_report_corruption reports clean for valid logs."""
    log_event("event_0", workspace="ws", project="proj", scan_id="SCAN-0")
    report = detect_and_report_corruption()
    assert report["valid"] is True
    assert report["errors"] == []
    assert report.get("recovery_suggestions", []) == []


def test_recover_corrupted_file_truncation():
    """recover_corrupted_file truncates incomplete final record and keeps backup."""
    log_event("good_0", workspace="ws", project="proj", scan_id="SCAN-0")
    log_event("good_1", workspace="ws", project="proj", scan_id="SCAN-1")

    current_file = _current_quarter_file()
    with open(current_file, "a", encoding="utf-8") as f:
        f.write('{"event":"bad"')

    assert recover_corrupted_file(current_file) is True
    assert verify_integrity()["valid"] is True
    assert len(query_events(limit=10)) == 2


def test_recover_corrupted_file_at_line():
    """recover_corrupted_file truncates at explicit line boundary."""
    for i in range(5):
        log_event(f"good_{i}", workspace="ws", project="proj", scan_id=f"SCAN-{i}")

    current_file = _current_quarter_file()
    with open(current_file, "a", encoding="utf-8") as f:
        f.write('{"event":"bad"')

    assert recover_corrupted_file(current_file, truncate_at_line=3) is True
    assert len(query_events(limit=10)) == 3


def test_recover_corrupted_file_no_valid_lines():
    """recover_corrupted_file returns False when no valid lines exist."""
    current_file = _current_quarter_file()
    current_file.write_text("not json\nstill not json\n", encoding="utf-8")

    assert recover_corrupted_file(current_file) is False
    assert current_file.read_text(encoding="utf-8") == "not json\nstill not json\n"


def test_tampering_detection():
    """Tampering with line 1 breaks chain verification."""
    log_event("a", workspace="ws", project="p", scan_id="S1")
    log_event("b", workspace="ws", project="p", scan_id="S2")
    current_file = _current_quarter_file()
    lines = current_file.read_text(encoding="utf-8").splitlines()
    lines[0] = lines[0].replace('"a"', '"tampered"')
    current_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert verify_integrity()["valid"] is False


def test_malformed_incomplete_records():
    """Malformed or incomplete JSONL lines are detected cleanly."""
    log_event("ok", workspace="ws", project="p", scan_id="S1")
    current_file = _current_quarter_file()
    with open(current_file, "a", encoding="utf-8") as f:
        f.write("{broken\n")
    res = _verify_chain_with_corruption_detection(current_file)
    assert res["valid"] is False
    assert res["corrupted_line_num"] == 2
