"""
Core false-positive status checking for APK Hunter.

Provides a core-level API for checking false-positive status that can be used
by both the correlation engine (core) and the GUI layer without creating
circular dependencies.
"""

from __future__ import annotations

from app.core.false_positive_store import load_false_positive_ids


def is_finding_false_positive(finding: dict | None) -> bool:
    """
    Return True when a finding has been marked as a False Positive.

    Checks the persistent store (survives restarts) and falls back to
    in-memory flags on the finding object for the current session.

    Args:
        finding: A finding dictionary, or None.

    Returns:
        True if the finding is marked as false positive.
    """
    if not isinstance(finding, dict):
        return False

    # Check persistent store first (survives restarts)
    finding_id = finding.get("id")
    if finding_id:
        fp_ids = load_false_positive_ids()
        if finding_id in fp_ids:
            return True

    # Fallback to in-memory flag (for current session before save)
    if finding.get("false_positive"):
        return True

    return str(finding.get("status") or "").strip().lower() == "false positive"