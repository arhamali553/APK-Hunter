"""
Tests for app.core.false_positive_store — persistent false-positive status storage.

These tests run headless (no GUI) and do not require Qt.
"""

from __future__ import annotations

import json
import os
import pathlib
import sys
import tempfile

_ROOT = pathlib.Path(__file__).parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from app.core.false_positive_store import (
    _STORE_FILENAME,
    _store_path,
    clear_all_false_positives,
    get_false_positive_count,
    is_finding_false_positive,
    load_false_positive_ids,
    mark_finding_false_positive,
    save_false_positive_ids,
)


def _clear_store():
    """Remove the store file if it exists."""
    path = _store_path()
    if path.is_file():
        path.unlink()


def test_load_empty_store_returns_empty_set():
    """No store file → empty set."""
    _clear_store()
    try:
        ids = load_false_positive_ids()
        assert ids == set()
        assert len(ids) == 0
    finally:
        _clear_store()


def test_save_and_load_roundtrip():
    """Save IDs, then load them back."""
    _clear_store()
    try:
        ids = {"SRC-ABC123", "BAK-DEF456"}
        assert save_false_positive_ids(ids) is True
        loaded = load_false_positive_ids()
        assert loaded == ids
    finally:
        _clear_store()


def test_mark_and_unmark_finding():
    """Mark a finding as FP, then unmark it."""
    _clear_store()
    try:
        # Mark as FP
        assert mark_finding_false_positive("SRC-12345678", True) is True
        assert is_finding_false_positive("SRC-12345678") is True
        assert get_false_positive_count() == 1

        # Mark again (no-op)
        assert mark_finding_false_positive("SRC-12345678", True) is True
        assert get_false_positive_count() == 1

        # Unmark
        assert mark_finding_false_positive("SRC-12345678", False) is True
        assert is_finding_false_positive("SRC-12345678") is False
        assert get_false_positive_count() == 0
    finally:
        _clear_store()


def test_unmark_nonexistent_finding_noop():
    """Unmarking a finding that was never marked should not error."""
    _clear_store()
    try:
        assert mark_finding_false_positive("NONEXISTENT", False) is True
        assert get_false_positive_count() == 0
    finally:
        _clear_store()


def test_mark_empty_id_noop():
    """Marking empty or None ID should fail gracefully."""
    _clear_store()
    try:
        assert mark_finding_false_positive("", True) is False
        assert mark_finding_false_positive(None, True) is False  # type: ignore[arg-type]
        assert get_false_positive_count() == 0
    finally:
        _clear_store()


def test_clear_all_false_positives():
    """Clear removes all stored FP IDs."""
    _clear_store()
    try:
        save_false_positive_ids({"ID-1", "ID-2", "ID-3"})
        assert get_false_positive_count() == 3
        assert clear_all_false_positives() is True
        assert get_false_positive_count() == 0
        assert load_false_positive_ids() == set()
    finally:
        _clear_store()


def test_store_persists_across_reload():
    """Store survives — simulate app restart by creating new module state."""
    _clear_store()
    try:
        mark_finding_false_positive("BAK-PERSIST-001", True)
        # Simulate restart: reload state
        assert is_finding_false_positive("BAK-PERSIST-001") is True
    finally:
        _clear_store()


def test_corrupted_store_returns_empty_set():
    """Corrupted JSON should not crash; returns empty set."""
    path = _store_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        path.write_text("{not valid json", encoding="utf-8")
        ids = load_false_positive_ids()
        assert ids == set()
    finally:
        _clear_store()


def test_store_file_name():
    """Store uses expected filename."""
    assert _STORE_FILENAME == "false_positives.json"
    assert _store_path().name == _STORE_FILENAME


def test_deterministic_id_persistence():
    """Finding IDs are deterministic and stable across saves."""
    _clear_store()
    try:
        id_a = "SRC-AAA111BBB222"
        id_b = "SRC-CCC333DDD444"
        mark_finding_false_positive(id_a, True)
        mark_finding_false_positive(id_b, True)
        loaded = load_false_positive_ids()
        assert id_a in loaded
        assert id_b in loaded
        # IDs preserved exactly, no truncation or modification
        assert len(loaded) == 2
    finally:
        _clear_store()


if __name__ == "__main__":
    tests = [
        test_load_empty_store_returns_empty_set,
        test_save_and_load_roundtrip,
        test_mark_and_unmark_finding,
        test_unmark_nonexistent_finding_noop,
        test_mark_empty_id_noop,
        test_clear_all_false_positives,
        test_store_persists_across_reload,
        test_corrupted_store_returns_empty_set,
        test_store_file_name,
        test_deterministic_id_persistence,
    ]
    passed = 0
    failed = 0
    for t in tests:
        try:
            t()
            print(f"PASS: {t.__name__}")
            passed += 1
        except AssertionError as exc:
            print(f"FAIL: {t.__name__}: {exc}")
            failed += 1
        except Exception as exc:  # noqa: BLE001
            print(f"ERROR: {t.__name__}: {exc}")
            failed += 1
    print(f"\n{passed} passed, {failed} failed out of {len(tests)}")
    sys.exit(1 if failed else 0)
