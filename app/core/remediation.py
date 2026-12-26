"""Remediation Center Core & Persistent Workflow (Module 2 + Developer Security Assistant).

Manages smart remediation guidance, safe code-level examples, status tracking,
notes, verification history, and scan-based fix verification without ever
modifying analyzed source files automatically.
"""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from app.core.app_paths import get_data_root
from app.core.audit import log_event
from app.core.security_assistant import build_smart_remediation, redact_secrets

REMEDIATION_STATUSES = (
    "Open",
    "In Progress",
    "Fixed",
    "Accepted Risk",
    "Not Applicable",
    "Reopened",
)
VERIFICATION_STATES = (
    "Unverified",
    "User-Declared Fixed",
    "Verified Fixed",
    "Not Detected",
    "Suppressed",
    "Unable to Verify",
    "Regressed / Reopened",
)
_SCHEMA_VERSION = 1
_REM_LOCK = threading.Lock()


def _remediation_dir() -> Path:
    d = get_data_root() / "results" / "remediation"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _remediation_path() -> Path:
    return _remediation_dir() / "remediation.json"


def build_remediation_guidance(finding: Dict[str, Any]) -> Dict[str, Any]:
    """Generate structured, non-destructive remediation guidance for a finding."""
    return build_smart_remediation(finding)


def _atomic_write_json(path: Path, data: Dict[str, Any]) -> bool:
    tmp = path.with_suffix(f".tmp.{os.getpid()}.{threading.get_ident()}")
    try:
        payload = json.dumps(data, indent=2, ensure_ascii=False)
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
        return True
    except OSError:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass
        return False


def load_remediation_store() -> Dict[str, Any]:
    with _REM_LOCK:
        path = _remediation_path()
        if not path.is_file():
            return {"version": _SCHEMA_VERSION, "records": {}}
        try:
            with open(path, "r", encoding="utf-8") as fh:
                raw = json.load(fh)
            if isinstance(raw, dict) and isinstance(raw.get("records"), dict):
                return {"version": int(raw.get("version") or _SCHEMA_VERSION), "records": raw["records"]}
        except (OSError, ValueError, TypeError):
            pass
        return {"version": _SCHEMA_VERSION, "records": {}}


def save_remediation_store(store: Dict[str, Any]) -> bool:
    with _REM_LOCK:
        return _atomic_write_json(
            _remediation_path(),
            {
                "version": int(store.get("version") or _SCHEMA_VERSION),
                "records": store.get("records") or {},
            },
        )


def get_remediation_record(finding_id: str) -> Optional[Dict[str, Any]]:
    if not finding_id:
        return None
    store = load_remediation_store()
    rec = store["records"].get(str(finding_id))
    return dict(rec) if isinstance(rec, dict) else None


def _extract_file(finding: Dict[str, Any], existing: Dict[str, Any]) -> str:
    return str(
        finding.get("affected_file")
        or finding.get("file_path")
        or finding.get("file")
        or existing.get("affected_file")
        or existing.get("file_path")
        or ""
    ).strip()


def _extract_line(finding: Dict[str, Any], existing: Dict[str, Any]) -> Any:
    val = finding.get("line_number")
    if val in (None, "", 0):
        val = finding.get("line")
    if val in (None, "", 0):
        val = existing.get("line_number") or existing.get("line")
    return val


def _normalized_signature(finding: Dict[str, Any]) -> Optional[tuple[str, str, str]]:
    """Build a line-number-independent signature for matching shifted findings."""
    rule_id = str(finding.get("rule_id") or "").strip().upper()
    file_raw = str(
        finding.get("affected_file") or finding.get("file_path") or finding.get("file") or ""
    ).strip().replace("\\", "/").lower()
    if not rule_id or not file_raw:
        return None
    basename = file_raw.rsplit("/", 1)[-1]
    snippet = redact_secrets(str(finding.get("code_snippet") or "")).strip()
    evidence = redact_secrets(str(finding.get("evidence") or "")).strip()
    marker = snippet or evidence
    if not marker:
        return None
    return (rule_id, basename, marker[:120])


def upsert_remediation_status(
    finding: Dict[str, Any],
    status: str,
    *,
    notes: str = "",
    project_identity: str = "",
    verified_by_rescan: bool = False,
    verification_state_override: Optional[str] = None,
    scan_id: str = "",
    user: str = "local",
) -> Dict[str, Any]:
    """Create or update remediation status for a deterministic finding ID and audit it."""
    if status not in REMEDIATION_STATUSES:
        raise ValueError(f"Invalid remediation status: {status}")

    fid = str(finding.get("id") or finding.get("finding_id") or "").strip()
    if not fid:
        raise ValueError("Finding must have a deterministic id")

    store = load_remediation_store()
    records = store["records"]
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    existing = records.get(fid) if isinstance(records.get(fid), dict) else {}
    old_status = existing.get("status", "Open")
    history = list(existing.get("history") or [])
    history.append({
        "ts": now,
        "from_status": old_status,
        "to_status": status,
        "notes": redact_secrets(notes.strip()),
        "verified_by_rescan": bool(verified_by_rescan),
        "scan_id": scan_id,
        "user": user,
    })

    guidance = build_remediation_guidance(finding)
    if verification_state_override:
        verification_state = verification_state_override
    elif status == "Fixed":
        verification_state = "Verified Fixed" if verified_by_rescan else "User-Declared Fixed"
    elif status == "Reopened":
        verification_state = "Regressed / Reopened"
    elif status in ("Accepted Risk", "Not Applicable"):
        verification_state = "Suppressed"
    elif status in ("Open", "In Progress"):
        verification_state = "Unverified"
    else:
        verification_state = status

    affected_file = _extract_file(finding, existing)
    line_num = _extract_line(finding, existing)
    sig = _normalized_signature(finding) or existing.get("signature")

    record = {
        "finding_id": fid,
        "rule_id": str(finding.get("rule_id") or existing.get("rule_id") or ""),
        "title": str(finding.get("title") or existing.get("title") or ""),
        "severity": str(finding.get("severity") or existing.get("severity") or "Informational"),
        "affected_file": affected_file,
        "line_number": line_num,
        "code_snippet": redact_secrets(finding.get("code_snippet") or existing.get("code_snippet") or ""),
        "evidence": redact_secrets(finding.get("evidence") or existing.get("evidence") or ""),
        "signature": list(sig) if sig else existing.get("signature"),
        "project_identity": project_identity or str(existing.get("project_identity") or ""),
        "status": status,
        "verification_state": verification_state,
        "notes": redact_secrets(notes.strip()) if notes else str(existing.get("notes") or ""),
        "guidance": guidance,
        "history": history,
        "updated_at": now,
        "last_rescan_id": scan_id or str(existing.get("last_rescan_id") or ""),
    }
    records[fid] = record
    if not save_remediation_store(store):
        raise OSError("Failed to persist remediation store to disk.")

    if old_status != status or verified_by_rescan or verification_state_override:
        log_event(
            "remediation_status_changed",
            finding_id=fid,
            project=project_identity or None,
            scan_id=scan_id or None,
            changes=[{
                "from": old_status,
                "to": status,
                "verification_state": verification_state,
                "verified_by_rescan": bool(verified_by_rescan),
            }],
        )

    return record


def verify_remediation_against_rescan(
    project_identity: str,
    rescan_findings: List[Dict[str, Any]],
    *,
    scan_id: str = "",
    scan_mode: str = "Standard Scan",
    previous_scan_mode: str = "Standard Scan",
    scan_success: bool = True,
    scan_canceled: bool = False,
    fp_ids: Optional[Set[str]] = None,
) -> Dict[str, Any]:
    """Evaluate existing remediation records for `project_identity` against a new scan.

    Safety guarantees:
    - Never marks a finding as verified/resolved if the scan failed or was cancelled.
    - Never marks a finding as verified/resolved if the new scan used a shallower
      mode (e.g., Quick Scan replacing Deep/Standard Scan).
    - Matches both exact finding IDs and line-shifted evidence signatures.
    - Distinguishes: verified_fixed (resolved), not_detected, suppressed,
      unable_to_verify (inconclusive_coverage), and reopened/remaining.
    """
    def _mode_rank(mode_str: str) -> int:
        m = str(mode_str or "").strip().lower()
        if "quick" in m:
            return 1
        if "deep" in m:
            return 3
        return 2

    scan_complete = bool(scan_success) and not bool(scan_canceled)
    sufficient_coverage = scan_complete and (_mode_rank(scan_mode) >= _mode_rank(previous_scan_mode))

    present_ids: Set[str] = set()
    present_sigs: Set[tuple[str, str, str]] = set()
    for f in (rescan_findings or []):
        if not isinstance(f, dict):
            continue
        fid = str(f.get("id") or f.get("finding_id") or "").strip()
        if fid:
            present_ids.add(fid)
        sig = _normalized_signature(f)
        if sig:
            present_sigs.add(sig)

    fp_set = set(fp_ids or set())
    store = load_remediation_store()
    records = store["records"]

    verified_fixed: List[str] = []
    not_detected: List[str] = []
    suppressed: List[str] = []
    reopened: List[str] = []
    remaining: List[str] = []
    inconclusive: List[str] = []
    unable_to_verify: List[str] = []

    for fid, rec in list(records.items()):
        if not isinstance(rec, dict):
            continue
        if project_identity and rec.get("project_identity") and rec.get("project_identity") != project_identity:
            continue

        cur_status = rec.get("status", "Open")
        if cur_status in ("Accepted Risk", "Not Applicable") or fid in fp_set:
            suppressed.append(fid)
            continue

        if not scan_complete:
            unable_to_verify.append(fid)
            inconclusive.append(fid)
            # Update store with "Unable to Verify" state for incomplete scans
            upsert_remediation_status(
                {"id": fid, **rec},
                rec.get("status", "Open"),
                notes="Unable to verify due to incomplete/partial scan.",
                project_identity=project_identity,
                verified_by_rescan=False,
                verification_state_override="Unable to Verify",
                scan_id=scan_id,
            )
            continue

        rec_sig_raw = rec.get("signature")
        rec_sig = tuple(rec_sig_raw) if isinstance(rec_sig_raw, list) and len(rec_sig_raw) == 3 else None
        still_present = (fid in present_ids) or (rec_sig is not None and rec_sig in present_sigs)

        if still_present:
            if cur_status == "Fixed":
                upsert_remediation_status(
                    {"id": fid, **rec},
                    "Reopened",
                    notes="Finding (or matching code evidence) re-appeared in subsequent scan.",
                    project_identity=project_identity,
                    verified_by_rescan=False,
                    scan_id=scan_id,
                )
                reopened.append(fid)
            else:
                remaining.append(fid)
        else:
            if not sufficient_coverage:
                inconclusive.append(fid)
                unable_to_verify.append(fid)
            elif cur_status in ("Fixed", "In Progress"):
                upsert_remediation_status(
                    {"id": fid, **rec},
                    "Fixed",
                    notes="Independently verified absent in compatible completed re-scan.",
                    project_identity=project_identity,
                    verified_by_rescan=True,
                    scan_id=scan_id,
                )
                verified_fixed.append(fid)
            else:
                # Open/Reopened finding was not declared fixed by user, yet no longer appears
                not_detected.append(fid)

    return {
        "verified_fixed": verified_fixed,
        "resolved": list(verified_fixed),
        "not_detected": not_detected,
        "suppressed": suppressed,
        "reopened": reopened,
        "remaining": remaining,
        "inconclusive_coverage": inconclusive,
        "unable_to_verify": unable_to_verify,
        "sufficient_coverage": sufficient_coverage,
        "scan_complete": scan_complete,
    }


def list_remediation_records(
    *,
    status: Optional[str] = None,
    severity: Optional[str] = None,
    project_identity: Optional[str] = None,
) -> List[Dict[str, Any]]:
    store = load_remediation_store()
    items = []
    for rec in store["records"].values():
        if not isinstance(rec, dict):
            continue
        if status and status != "All" and rec.get("status") != status:
            continue
        if severity and severity != "All" and rec.get("severity") != severity:
            continue
        if project_identity and rec.get("project_identity") != project_identity:
            continue
        items.append(rec)
    items.sort(key=lambda r: (str(r.get("updated_at") or ""), str(r.get("finding_id") or "")), reverse=True)
    return items
