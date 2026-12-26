"""
Persistent scan history and deterministic scan comparison for APK Hunter.

Stores completed scan history in <project_root>/results/history/scan_history.json
using atomic writes (temp file + os.replace) and safe handling of missing or
corrupted files. Preserves original deterministic finding IDs and evidence.
"""

from __future__ import annotations

import copy
import datetime
import json
import os
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Set


_HISTORY_FILENAME = "scan_history.json"
DEFAULT_MAX_HISTORY = 50
MAX_MANIFEST_XML_BYTES = 64 * 1024
SEVERITY_KEYS = ("Critical", "High", "Medium", "Low", "Informational")


def _history_dir() -> Path:
    """Resolve the scan history directory, creating it if absent."""
    from app.core.app_paths import get_data_root

    root = get_data_root()
    hist_dir = root / "results" / "history"
    hist_dir.mkdir(parents=True, exist_ok=True)
    return hist_dir


def _history_path() -> Path:
    return _history_dir() / _HISTORY_FILENAME


def _sanitize_for_json(obj: Any) -> Any:
    """Recursively strip non-JSON-serializable objects (e.g., Androguard APK)."""
    if obj is None or isinstance(obj, (bool, int, float, str)):
        return obj
    if isinstance(obj, dict):
        cleaned: Dict[str, Any] = {}
        for k, v in obj.items():
            if k == "apk_object":
                continue
            cleaned[str(k)] = _sanitize_for_json(v)
        return cleaned
    if isinstance(obj, (list, tuple)):
        return [_sanitize_for_json(item) for item in obj]
    if isinstance(obj, set):
        return [_sanitize_for_json(item) for item in sorted(obj, key=str)]
    return str(obj)


def _infer_input_type(result: dict, file_path: Optional[str] = None) -> str:
    """Infer user-facing input type ('APK', 'ZIP', or 'Source File')."""
    raw_type = str(result.get("input_type") or "").strip().lower()
    if raw_type == "project_archive" or result.get("project_path"):
        target = str(result.get("project_path") or file_path or "").lower()
        if target.endswith(".zip"):
            return "ZIP"
        return "Source File"
    target = str(file_path or result.get("apk_path") or "").lower()
    if target.endswith(".zip"):
        return "ZIP"
    if target.endswith(".apk"):
        return "APK"
    meta = result.get("metadata") or {}
    if meta.get("input_type") == "project_archive":
        return "ZIP"
    return "APK"


def _compute_project_identity(
    result: dict,
    file_name: str,
    input_type: str,
    sha256: Optional[str] = None,
) -> str:
    """Compute a stable application/project identity for scan comparison."""
    meta = result.get("metadata") or {}
    if input_type == "APK":
        pkg = str(meta.get("package_name") or "").strip()
        if pkg and pkg != "—":
            return f"apk:{pkg.lower()}"
        if sha256:
            return f"apk_sha:{sha256.lower()}"
        return f"apk_file:{file_name.strip().lower()}"
    return f"project:{input_type.lower()}:{file_name.strip().lower()}"


def _normalize_severity_counts(result: dict) -> Dict[str, int]:
    """Compute exact severity counts from findings/summary."""
    findings = result.get("findings") or []
    counts = {k: 0 for k in SEVERITY_KEYS}
    if findings:
        for f in findings:
            sev = str(f.get("severity") or "Informational").strip()
            if sev in counts:
                counts[sev] += 1
            else:
                counts["Informational"] += 1
        return counts

    summary_counts = (result.get("summary") or {}).get("severity_counts") or {}
    for k in SEVERITY_KEYS:
        try:
            counts[k] = int(summary_counts.get(k, 0))
        except (TypeError, ValueError):
            counts[k] = 0
    return counts


def load_scan_history() -> List[Dict[str, Any]]:
    """Load persisted scan history records (newest first).

    Returns an empty list if the file is missing or corrupted.
    """
    path = _history_path()
    if not path.is_file():
        return []

    try:
        raw = path.read_text(encoding="utf-8")
        data = json.loads(raw)
    except (OSError, json.JSONDecodeError):
        return []

    records = data.get("scans") if isinstance(data, dict) else None
    if not isinstance(records, list):
        return []

    valid: List[Dict[str, Any]] = []
    for rec in records:
        if isinstance(rec, dict) and rec.get("scan_id") and rec.get("file_name"):
            valid.append(rec)
    return valid


def save_scan_history(records: List[Dict[str, Any]], max_records: int = DEFAULT_MAX_HISTORY) -> bool:
    """Atomically persist scan history records (trimmed to max_records)."""
    path = _history_path()
    limit = max(1, int(max_records or DEFAULT_MAX_HISTORY))
    trimmed = list(records[:limit])

    payload = {
        "version": 1,
        "updated_at": time.time(),
        "scans": trimmed,
    }
    tmp_path = path.with_suffix(".tmp")
    try:
        tmp_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        os.replace(tmp_path, path)
        return True
    except OSError:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        return False


def record_completed_scan(
    result: dict,
    *,
    file_path: Optional[str] = None,
    scan_mode: str = "Quick Scan",
    sha256: Optional[str] = None,
    status: str = "Completed",
    max_records: int = DEFAULT_MAX_HISTORY,
    manifest_xml: Optional[str] = None,
    project_metadata: Optional[Dict[str, Any]] = None,
) -> Optional[Dict[str, Any]]:
    """Build and persist a scan history record from a completed scan result.

    Args:
        project_metadata: Optional dict with fields:
            - owner: str
            - contact: str
            - business_unit: str
            - criticality: str (e.g., "High", "Medium", "Low")
            - compliance_frameworks: List[str] (e.g., ["PCI-DSS", "GDPR"])
            - tags: List[str]
    """
    if not isinstance(result, dict):
        return None

    meta = result.get("metadata") or {}
    summary = result.get("summary") or {}
    findings = result.get("findings") or []

    resolved_path = (
        file_path
        or result.get("project_path")
        or result.get("apk_path")
        or ""
    )
    file_name = (
        str(meta.get("file_name") or "").strip()
        or (os.path.basename(resolved_path) if resolved_path else "")
        or str(meta.get("package_name") or "").strip()
        or "Unknown"
    )
    input_type = _infer_input_type(result, resolved_path)
    sev_counts = _normalize_severity_counts(result)
    total_findings = len(findings) if findings else int(summary.get("total_findings", 0) or 0)

    try:
        duration = float(summary.get("scan_duration", 0.0) or 0.0)
    except (TypeError, ValueError):
        duration = 0.0

    resolved_sha256 = str(
        sha256
        or result.get("sha256")
        or meta.get("sha256")
        or ""
    ).strip()

    snapshot = _sanitize_for_json(copy.deepcopy(result))
    if resolved_sha256:
        snapshot["sha256"] = resolved_sha256
    if isinstance(manifest_xml, str) and manifest_xml.strip() and input_type == "APK":
        snap_meta = snapshot.setdefault("metadata", {})
        if isinstance(snap_meta, dict):
            xml_bytes = len(manifest_xml.encode("utf-8", errors="replace"))
            if xml_bytes <= MAX_MANIFEST_XML_BYTES:
                snap_meta["manifest_xml"] = manifest_xml
                snap_meta["manifest_xml_omitted"] = False
            else:
                snap_meta.pop("manifest_xml", None)
                snap_meta["manifest_xml_omitted"] = True

    now = datetime.datetime.now()
    record: Dict[str, Any] = {
        "scan_id": f"SCAN-{now.strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:6].upper()}",
        "timestamp": now.isoformat(timespec="seconds"),
        "display_time": now.strftime("%Y-%m-%d %H:%M:%S"),
        "file_name": file_name,
        "file_path": str(resolved_path),
        "input_type": input_type,
        "scan_mode": str(scan_mode or "Quick Scan"),
        "duration": round(duration, 3),
        "status": status,
        "sha256": resolved_sha256,
        "package_name": str(meta.get("package_name") or ""),
        "project_identity": _compute_project_identity(result, file_name, input_type, sha256),
        "total_findings": total_findings,
        "severity_counts": sev_counts,
        "cache_hit": bool(result.get("cache_hit", False)),
        "result_snapshot": snapshot,
    }

    # Add project metadata if provided
    if project_metadata:
        record["project_metadata"] = {
            "owner": str(project_metadata.get("owner") or ""),
            "contact": str(project_metadata.get("contact") or ""),
            "business_unit": str(project_metadata.get("business_unit") or ""),
            "criticality": str(project_metadata.get("criticality") or ""),
            "compliance_frameworks": list(project_metadata.get("compliance_frameworks") or []),
            "tags": list(project_metadata.get("tags") or []),
        }

    history = load_scan_history()
    history.insert(0, record)
    save_scan_history(history, max_records=max_records)
    return record


def delete_scan_record(scan_id: str, max_records: int = DEFAULT_MAX_HISTORY) -> bool:
    """Delete a single scan history record by scan_id."""
    if not scan_id:
        return False
    history = load_scan_history()
    filtered = [rec for rec in history if rec.get("scan_id") != scan_id]
    if len(filtered) == len(history):
        return False
    return save_scan_history(filtered, max_records=max_records)


def clear_scan_history() -> bool:
    """Remove all saved scan history records."""
    return save_scan_history([])


def apply_history_retention(max_records: int) -> bool:
    """Immediately trim persisted history if it exceeds max_records (keeping newest)."""
    limit = max(1, int(max_records or DEFAULT_MAX_HISTORY))
    history = load_scan_history()
    if len(history) <= limit:
        return True
    return save_scan_history(history, max_records=limit)


def compute_dashboard_stats(
    history: Optional[List[Dict[str, Any]]] = None,
    fp_ids: Optional[Set[str]] = None,
) -> Dict[str, Any]:
    """Compute dashboard statistics from persisted scan history and FP store.

    Policy: ``total_scans`` reflects all saved scan history records, while
    finding, severity, and false-positive counts reflect the **latest scan**
    so dashboard cards stay 1-to-1 consistent with the Findings view when a
    severity card is clicked (avoiding double-counting across rescans).
    """
    records = history if history is not None else load_scan_history()
    if fp_ids is None:
        from app.core.false_positive_store import load_false_positive_ids
        fp_ids = load_false_positive_ids()

    severity_totals = {k: 0 for k in SEVERITY_KEYS}
    total_findings = 0
    false_positive_count = 0
    last_scan = records[0] if records else None

    if last_scan is not None:
        snapshot = last_scan.get("result_snapshot") or {}
        latest_findings = snapshot.get("findings") or []
        if latest_findings:
            total_findings = len(latest_findings)
            # Fall back to record-level severity_counts when findings carry no severity.
            any_sev = any(
                str(f.get("severity") or "").strip()
                for f in latest_findings
                if isinstance(f, dict)
            )
            if not any_sev and isinstance(last_scan.get("severity_counts"), dict):
                for k in SEVERITY_KEYS:
                    severity_totals[k] = int(last_scan["severity_counts"].get(k, 0) or 0)
            for f in latest_findings:
                sev = str(f.get("severity") or "Informational").strip()
                severity_totals[sev if sev in severity_totals else "Informational"] += 1
                fid = f.get("id")
                is_fp = (
                    (bool(fid) and fid in fp_ids)
                    or bool(f.get("false_positive"))
                    or str(f.get("status") or "").strip().lower() == "false positive"
                )
                if is_fp:
                    false_positive_count += 1
        else:
            total_findings = int(last_scan.get("total_findings", 0) or 0)
            sev_counts = last_scan.get("severity_counts") or {}
            for k in SEVERITY_KEYS:
                severity_totals[k] = int(sev_counts.get(k, 0) or 0)

    return {
        "total_scans": len(records),
        "total_findings": total_findings,
        "severity_counts": severity_totals,
        "false_positive_count": false_positive_count,
        "last_scan": last_scan,
        "recent_scans": records[:8],
    }


def compare_scans(
    base_record: Optional[Dict[str, Any]],
    target_record: Optional[Dict[str, Any]],
    fp_ids: Optional[Set[str]] = None,
) -> Dict[str, Any]:
    """Compare two completed scans of the same APK or project using deterministic IDs."""
    if not isinstance(base_record, dict) or not isinstance(target_record, dict):
        return {
            "comparable": False,
            "reason": "Select two completed scans to compare.",
        }

    if base_record.get("scan_id") == target_record.get("scan_id"):
        return {
            "comparable": False,
            "reason": "Select two different scans to compare.",
        }

    if (
        str(base_record.get("status") or "").lower() != "completed"
        or str(target_record.get("status") or "").lower() != "completed"
    ):
        return {
            "comparable": False,
            "reason": "Only completed scans can be reliably compared.",
        }

    base_id = str(base_record.get("project_identity") or "").strip()
    target_id = str(target_record.get("project_identity") or "").strip()
    if not base_id or not target_id or base_id != target_id:
        return {
            "comparable": False,
            "reason": (
                f"Cannot compare unrelated targets: "
                f"'{base_record.get('file_name', 'Unknown')}' vs "
                f"'{target_record.get('file_name', 'Unknown')}'."
            ),
        }

    if fp_ids is None:
        from app.core.false_positive_store import load_false_positive_ids
        fp_ids = load_false_positive_ids()

    base_findings = (base_record.get("result_snapshot") or {}).get("findings") or []
    target_findings = (target_record.get("result_snapshot") or {}).get("findings") or []

    def _index_findings(findings: List[Dict[str, Any]]):
        by_id: Dict[str, Dict[str, Any]] = {}
        missing: List[Dict[str, Any]] = []
        dup_ids: Set[str] = set()
        for f in findings:
            fid = str(f.get("id") or "").strip()
            if not fid:
                missing.append(f)
                continue
            if fid in by_id or fid in dup_ids:
                dup_ids.add(fid)
                by_id.pop(fid, None)
                continue
            by_id[fid] = f
        return by_id, missing, sorted(dup_ids)

    base_by_id, base_missing, base_dups = _index_findings(base_findings)
    target_by_id, target_missing, target_dups = _index_findings(target_findings)

    warnings: List[str] = []
    if base_missing or target_missing:
        warnings.append(
            f"Missing finding IDs detected (base: {len(base_missing)}, target: {len(target_missing)}); "
            "those findings cannot be matched deterministically."
        )
    all_dups = sorted(set(base_dups) | set(target_dups))
    for dup_id in all_dups:
        base_by_id.pop(dup_id, None)
        target_by_id.pop(dup_id, None)
    if all_dups:
        warnings.append(
            f"Duplicate finding ID(s) detected ({', '.join(all_dups)}); "
            "duplicate entries cannot be compared unambiguously."
        )

    new_findings = [
        target_by_id[fid] for fid in target_by_id if fid not in base_by_id
    ]
    resolved_findings = [
        base_by_id[fid] for fid in base_by_id if fid not in target_by_id
    ]
    unchanged_findings: List[Dict[str, Any]] = []
    severity_changes: List[Dict[str, Any]] = []
    fp_changes: List[Dict[str, Any]] = []

    for fid, target_f in target_by_id.items():
        if fid not in base_by_id:
            continue
        base_f = base_by_id[fid]
        base_sev = str(base_f.get("severity") or "")
        target_sev = str(target_f.get("severity") or "")
        if base_sev != target_sev:
            severity_changes.append({
                "id": fid,
                "title": target_f.get("title", ""),
                "from_severity": base_sev,
                "to_severity": target_sev,
                "finding": target_f,
            })
        else:
            unchanged_findings.append(target_f)

        base_fp = bool(base_f.get("false_positive")) or (
            str(base_f.get("status") or "").strip().lower() == "false positive"
        )
        target_fp = bool(target_f.get("false_positive")) or (
            str(target_f.get("status") or "").strip().lower() == "false positive"
        ) or (fid in fp_ids)
        if base_fp != target_fp:
            fp_changes.append({
                "id": fid,
                "title": target_f.get("title", ""),
                "was_false_positive": base_fp,
                "is_false_positive": target_fp,
            })

    return {
        "comparable": True,
        "unreliable": bool(warnings),
        "warnings": warnings,
        "missing_id_counts": {"base": len(base_missing), "target": len(target_missing)},
        "duplicate_ids": {"base": base_dups, "target": target_dups},
        "reason": "",
        "base_scan_id": base_record.get("scan_id"),
        "target_scan_id": target_record.get("scan_id"),
        "new_findings": new_findings,
        "resolved_findings": resolved_findings,
        "unchanged_findings": unchanged_findings,
        "severity_changes": severity_changes,
        "false_positive_changes": fp_changes,
    }

