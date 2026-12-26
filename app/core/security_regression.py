"""Security Regression Analyzer & Fix Verification Engine for APK Hunter.

Extends `app.core.scan_history.compare_scans` with:
- Compatibility validation (project identity & completed status)
- Safe handling of failed, cancelled, incomplete, or shallower target scans
- Multi-tier finding matching (exact deterministic ID + evidence/line-shift matching)
- Clear distinction between:
  * resolved (fixed in compatible re-scan)
  * remaining (persistent across scans)
  * new (newly introduced)
  * changed (shifted line/file or severity/confidence change)
  * suppressed (false positive / accepted risk / not applicable)
  * unable_to_verify (failed, cancelled, incomplete, or shallower coverage)
- Verification confidence and explicit limitations
- JSON and HTML regression/verification report export
"""

from __future__ import annotations

import html
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from app.core.audit import log_event
from app.core.reporting import redact_sensitive_text
from app.core.scan_history import compare_scans

_SEV_RANK: Dict[str, int] = {
    "Critical": 5,
    "High": 4,
    "Medium": 3,
    "Low": 2,
    "Informational": 1,
    "Info": 1,
}

_CONF_RANK: Dict[str, int] = {
    "High": 3,
    "Medium": 2,
    "Low": 1,
}


def _mode_rank(mode_str: str) -> int:
    m = str(mode_str or "").strip().lower()
    if "quick" in m:
        return 1
    if "deep" in m:
        return 3
    return 2


def _finding_identity(finding: Dict[str, Any]) -> str:
    return str(
        finding.get("finding_id")
        or finding.get("id")
        or f"{finding.get('rule_id', '')}:{finding.get('affected_file') or finding.get('file', '')}:{finding.get('line_number') or finding.get('line', '')}"
    )


def _norm_file_path(finding: Dict[str, Any]) -> str:
    return str(
        finding.get("affected_file") or finding.get("file_path") or finding.get("file") or ""
    ).strip().replace("\\", "/").lower()


def _finding_line(finding: Dict[str, Any]) -> int:
    val = finding.get("line_number")
    if val in (None, "", 0):
        val = finding.get("line")
    try:
        return int(val or 0)
    except (TypeError, ValueError):
        return 0


def _finding_evidence_key(finding: Dict[str, Any]) -> Tuple[str, str, str]:
    """Build a line-number-tolerant match key for shifted code lines."""
    rule_id = str(finding.get("rule_id") or "").strip().upper()
    fpath = _norm_file_path(finding)
    snippet = redact_sensitive_text(str(finding.get("code_snippet") or "")).strip()
    evidence = redact_sensitive_text(str(finding.get("evidence") or "")).strip()
    # Normalize line number mentions inside evidence so line-shifts still match
    ev_norm = evidence
    if " on line " in ev_norm or " at line " in ev_norm:
        ev_norm = ev_norm.split("line ", 1)[0]
    marker = snippet or ev_norm or str(finding.get("title") or "").strip().lower()
    return (rule_id, fpath, marker[:120])


def _finding_basename_key(finding: Dict[str, Any]) -> Tuple[str, str, str]:
    rule_id, fpath, marker = _finding_evidence_key(finding)
    base = fpath.rsplit("/", 1)[-1] if fpath else ""
    return (rule_id, base, marker)


def _is_suppressed(finding: Dict[str, Any], fp_set: Set[str], suppressed_ids: Set[str]) -> bool:
    fid = _finding_identity(finding)
    if fid in fp_set or fid in suppressed_ids:
        return True
    if finding.get("false_positive") is True:
        return True
    st = str(finding.get("status") or "").strip().lower()
    return st in ("false positive", "accepted risk", "not applicable")


def _extract_permissions(record: Dict[str, Any]) -> Set[str]:
    perms: Set[str] = set()
    for p in record.get("permissions") or []:
        if isinstance(p, dict):
            name = str(p.get("name") or p.get("permission") or "").strip()
        else:
            name = str(p or "").strip()
        if name:
            perms.add(name)
    meta = record.get("apk_metadata") or record.get("metadata") or {}
    for p in meta.get("permissions") or []:
        name = str(p.get("name") if isinstance(p, dict) else p or "").strip()
        if name:
            perms.add(name)
    return perms


def _extract_dependencies(record: Dict[str, Any]) -> Set[str]:
    deps: Set[str] = set()
    for d in record.get("dependencies") or []:
        if isinstance(d, dict):
            name = str(d.get("name") or "").strip()
            ver = str(d.get("version") or "").strip()
            if name:
                deps.add(f"{name}@{ver}" if ver else name)
        elif d:
            deps.add(str(d).strip())
    return deps


def _extract_exported_components(record: Dict[str, Any]) -> Set[str]:
    exported: Set[str] = set()
    comps = list(record.get("components") or [])
    meta = record.get("apk_metadata") or record.get("metadata") or {}
    comps.extend(meta.get("components") or [])
    for c in comps:
        if isinstance(c, dict):
            is_exp = c.get("exported") is True or str(c.get("exported") or "").strip().lower() == "true"
            name = str(c.get("name") or c.get("component") or "").strip()
            if is_exp and name:
                exported.add(name)
    return exported


@dataclass
class RegressionReport:
    compatible: bool
    reason: str
    baseline_scan_id: str
    target_scan_id: str
    baseline_mode: str
    target_mode: str
    project_identity: str
    new_findings: List[Dict[str, Any]] = field(default_factory=list)
    fixed_findings: List[Dict[str, Any]] = field(default_factory=list)
    persistent_findings: List[Dict[str, Any]] = field(default_factory=list)
    changed_findings: List[Dict[str, Any]] = field(default_factory=list)
    not_detected_findings: List[Dict[str, Any]] = field(default_factory=list)
    suppressed_findings: List[Dict[str, Any]] = field(default_factory=list)
    unable_to_verify_findings: List[Dict[str, Any]] = field(default_factory=list)
    severity_increases: List[Dict[str, Any]] = field(default_factory=list)
    severity_decreases: List[Dict[str, Any]] = field(default_factory=list)
    confidence_changes: List[Dict[str, Any]] = field(default_factory=list)
    added_permissions: List[str] = field(default_factory=list)
    removed_permissions: List[str] = field(default_factory=list)
    added_dependencies: List[str] = field(default_factory=list)
    removed_dependencies: List[str] = field(default_factory=list)
    added_exported_components: List[str] = field(default_factory=list)
    removed_exported_components: List[str] = field(default_factory=list)
    coverage_warnings: List[str] = field(default_factory=list)
    verification_confidence: str = "High"
    verification_limitations: List[str] = field(default_factory=list)
    net_risk_delta: int = 0
    generated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "compatible": self.compatible,
            "reason": self.reason,
            "baseline_scan_id": self.baseline_scan_id,
            "target_scan_id": self.target_scan_id,
            "baseline_mode": self.baseline_mode,
            "target_mode": self.target_mode,
            "project_identity": self.project_identity,
            "net_risk_delta": self.net_risk_delta,
            "verification_confidence": self.verification_confidence,
            "verification_limitations": self.verification_limitations,
            "summary": {
                "new_count": len(self.new_findings),
                "fixed_count": len(self.fixed_findings),
                "resolved_count": len(self.fixed_findings),
                "not_detected_count": len(self.not_detected_findings),
                "persistent_count": len(self.persistent_findings),
                "remaining_count": len(self.persistent_findings),
                "changed_count": len(self.changed_findings),
                "suppressed_count": len(self.suppressed_findings),
                "unable_to_verify_count": len(self.unable_to_verify_findings),
                "severity_increases": len(self.severity_increases),
                "severity_decreases": len(self.severity_decreases),
                "confidence_changes": len(self.confidence_changes),
                "added_permissions": len(self.added_permissions),
                "removed_permissions": len(self.removed_permissions),
                "added_dependencies": len(self.added_dependencies),
                "removed_dependencies": len(self.removed_dependencies),
                "added_exported_components": len(self.added_exported_components),
                "removed_exported_components": len(self.removed_exported_components),
            },
            "new_findings": self.new_findings,
            "fixed_findings": self.fixed_findings,
            "not_detected_findings": self.not_detected_findings,
            "persistent_findings": self.persistent_findings,
            "changed_findings": self.changed_findings,
            "suppressed_findings": self.suppressed_findings,
            "unable_to_verify_findings": self.unable_to_verify_findings,
            "severity_increases": self.severity_increases,
            "severity_decreases": self.severity_decreases,
            "confidence_changes": self.confidence_changes,
            "added_permissions": self.added_permissions,
            "removed_permissions": self.removed_permissions,
            "added_dependencies": self.added_dependencies,
            "removed_dependencies": self.removed_dependencies,
            "added_exported_components": self.added_exported_components,
            "removed_exported_components": self.removed_exported_components,
            "coverage_warnings": self.coverage_warnings,
            "generated_at": self.generated_at,
        }


def _normalize_record_for_compare(record: Dict[str, Any]) -> Dict[str, Any]:
    """Ensure result_snapshot.findings and finding['id'] exist for compare_scans."""
    rec = dict(record)
    snap = dict(rec.get("result_snapshot") or {})
    raw_findings = list(snap.get("findings") or rec.get("findings") or [])
    norm_findings: List[Dict[str, Any]] = []
    for f in raw_findings:
        nf = dict(f)
        if not nf.get("id"):
            nf["id"] = _finding_identity(nf)
        norm_findings.append(nf)
    snap["findings"] = norm_findings
    rec["result_snapshot"] = snap
    return rec


def analyze_security_regression(
    baseline_record: Dict[str, Any],
    target_record: Dict[str, Any],
    *,
    fp_ids: Optional[Set[str]] = None,
    suppressed_ids: Optional[Set[str]] = None,
    resolved_declared_ids: Optional[Set[str]] = None,
    record_audit: bool = False,
) -> RegressionReport:
    """Compare two scans and produce a reliable fix verification and regression report."""
    base_id = str(baseline_record.get("scan_id") or "baseline")
    target_id = str(target_record.get("scan_id") or "target")
    base_mode = str(baseline_record.get("scan_mode") or "Standard")
    target_mode = str(target_record.get("scan_mode") or "Standard")
    project_identity = str(target_record.get("project_identity") or baseline_record.get("project_identity") or "")

    norm_base = _normalize_record_for_compare(baseline_record)
    norm_target = _normalize_record_for_compare(target_record)
    base_findings = list(norm_base["result_snapshot"]["findings"])
    target_findings = list(norm_target["result_snapshot"]["findings"])

    # Guard against failed/cancelled/incomplete scans BEFORE compare_scans
    target_status = str(target_record.get("status") or "").strip().lower()
    target_snap = target_record.get("result_snapshot") or {}
    if target_record.get("canceled") or target_snap.get("canceled") or target_snap.get("success") is False or (
        target_status and target_status != "completed"
    ):
        reason = "Target scan did not complete (failed or cancelled); findings cannot be marked resolved."
        return RegressionReport(
            compatible=False,
            reason=reason,
            baseline_scan_id=base_id,
            target_scan_id=target_id,
            baseline_mode=base_mode,
            target_mode=target_mode,
            project_identity=project_identity,
            unable_to_verify_findings=base_findings,
            coverage_warnings=[reason],
            verification_confidence="None",
            verification_limitations=[
                "Target scan was incomplete, failed, or cancelled. Never treat missing findings as resolved.",
            ],
        )

    comp = compare_scans(norm_base, norm_target, fp_ids=fp_ids)
    if not comp.get("comparable", False):
        reason = str(comp.get("reason") or "Scans are not compatible for regression comparison.")
        return RegressionReport(
            compatible=False,
            reason=reason,
            baseline_scan_id=base_id,
            target_scan_id=target_id,
            baseline_mode=base_mode,
            target_mode=target_mode,
            project_identity=project_identity,
            unable_to_verify_findings=base_findings,
            coverage_warnings=[reason],
            verification_confidence="None",
            verification_limitations=[reason],
        )

    fp_set = set(fp_ids or set())
    supp_set = set(suppressed_ids or set())
    declared_fixed_set = set(resolved_declared_ids or set())

    base_by_id = {_finding_identity(f): f for f in base_findings}
    target_by_id = {_finding_identity(f): f for f in target_findings}

    matched_base_ids: Set[str] = set()
    matched_target_ids: Set[str] = set()

    persistent_findings: List[Dict[str, Any]] = []
    changed_findings: List[Dict[str, Any]] = []
    suppressed_findings: List[Dict[str, Any]] = []
    sev_increases: List[Dict[str, Any]] = []
    sev_decreases: List[Dict[str, Any]] = []
    conf_changes: List[Dict[str, Any]] = []

    def _record_pair(bf: Dict[str, Any], tf: Dict[str, Any], match_type: str) -> None:
        fid = _finding_identity(tf)
        if _is_suppressed(tf, fp_set, supp_set) or _is_suppressed(bf, fp_set, supp_set):
            suppressed_findings.append(tf)
            return

        persistent_findings.append(tf)
        b_sev = str(bf.get("severity") or "Informational")
        t_sev = str(tf.get("severity") or "Informational")
        b_conf = str(bf.get("confidence") or "Medium")
        t_conf = str(tf.get("confidence") or "Medium")
        b_file = _norm_file_path(bf)
        t_file = _norm_file_path(tf)
        b_line = _finding_line(bf)
        t_line = _finding_line(tf)

        if _SEV_RANK.get(t_sev, 0) > _SEV_RANK.get(b_sev, 0):
            sev_increases.append({"finding_id": fid, "title": tf.get("title", ""), "from": b_sev, "to": t_sev})
        elif _SEV_RANK.get(t_sev, 0) < _SEV_RANK.get(b_sev, 0):
            sev_decreases.append({"finding_id": fid, "title": tf.get("title", ""), "from": b_sev, "to": t_sev})

        if b_conf != t_conf and (_CONF_RANK.get(t_conf, 0) != _CONF_RANK.get(b_conf, 0)):
            conf_changes.append({"finding_id": fid, "title": tf.get("title", ""), "from": b_conf, "to": t_conf})

        if match_type != "exact_id" or b_sev != t_sev or b_conf != t_conf or b_file != t_file or b_line != t_line:
            changed_findings.append({
                "finding_id": fid,
                "baseline_id": _finding_identity(bf),
                "title": tf.get("title", ""),
                "match_type": match_type,
                "from_location": f"{bf.get('affected_file') or bf.get('file') or ''}:{b_line}",
                "to_location": f"{tf.get('affected_file') or tf.get('file') or ''}:{t_line}",
                "from_severity": b_sev,
                "to_severity": t_sev,
                "from_confidence": b_conf,
                "to_confidence": t_conf,
                "finding": tf,
            })

    # Tier 1: Exact deterministic finding ID match
    for fid in set(base_by_id.keys()) & set(target_by_id.keys()):
        matched_base_ids.add(fid)
        matched_target_ids.add(fid)
        _record_pair(base_by_id[fid], target_by_id[fid], "exact_id")

    # Tier 2: Line-shifted match (same rule_id, same normalized file path, same code snippet/evidence)
    unmatched_targets = [f for fid, f in target_by_id.items() if fid not in matched_target_ids]
    target_by_ev: Dict[Tuple[str, str, str], List[Dict[str, Any]]] = {}
    for tf in unmatched_targets:
        k = _finding_evidence_key(tf)
        if k[0] and k[2]:
            target_by_ev.setdefault(k, []).append(tf)

    for bfid, bf in base_by_id.items():
        if bfid in matched_base_ids:
            continue
        k = _finding_evidence_key(bf)
        candidates = target_by_ev.get(k) or []
        chosen = next((c for c in candidates if _finding_identity(c) not in matched_target_ids), None)
        if chosen is not None:
            tfid = _finding_identity(chosen)
            matched_base_ids.add(bfid)
            matched_target_ids.add(tfid)
            _record_pair(bf, chosen, "shifted_line")

    # Tier 3: Moved-file match (same rule_id, same basename, same snippet/evidence)
    target_by_base: Dict[Tuple[str, str, str], List[Dict[str, Any]]] = {}
    for fid, tf in target_by_id.items():
        if fid in matched_target_ids:
            continue
        bk = _finding_basename_key(tf)
        if bk[0] and bk[1] and bk[2]:
            target_by_base.setdefault(bk, []).append(tf)

    for bfid, bf in base_by_id.items():
        if bfid in matched_base_ids:
            continue
        bk = _finding_basename_key(bf)
        candidates = target_by_base.get(bk) or []
        chosen = next((c for c in candidates if _finding_identity(c) not in matched_target_ids), None)
        if chosen is not None:
            tfid = _finding_identity(chosen)
            matched_base_ids.add(bfid)
            matched_target_ids.add(tfid)
            _record_pair(bf, chosen, "moved_path")

    # Unmatched baseline & target findings
    unmatched_base = [f for fid, f in base_by_id.items() if fid not in matched_base_ids]
    new_findings = [
        f for fid, f in target_by_id.items()
        if fid not in matched_target_ids and not _is_suppressed(f, fp_set, supp_set)
    ]

    # Check coverage sufficiency before marking anything Resolved
    shallower_target = _mode_rank(target_mode) < _mode_rank(base_mode)
    warnings: List[str] = list(comp.get("warnings") or [])
    limitations: List[str] = [
        "Verification compares static findings between two completed scans; it does not execute code or prove runtime security.",
    ]

    if base_mode.lower() != target_mode.lower():
        warnings.append(
            f"Scan modes differ ({base_mode} vs {target_mode}); fixed/new counts may reflect analyzer coverage differences rather than code changes."
        )

    fixed_findings: List[Dict[str, Any]] = []
    not_detected_findings: List[Dict[str, Any]] = []
    unable_to_verify_findings: List[Dict[str, Any]] = []

    if shallower_target:
        warnings.append(
            f"Target scan ({target_mode}) has shallower coverage than baseline ({base_mode}); "
            "disappeared findings are classified as 'Unable to Verify' rather than Resolved."
        )
        limitations.append(
            f"Re-scan used {target_mode} instead of {base_mode} or deeper; DEX/deep rules may not have run."
        )
        verification_confidence = "Low"
        for bf in unmatched_base:
            if _is_suppressed(bf, fp_set, supp_set):
                suppressed_findings.append(bf)
            else:
                unable_to_verify_findings.append(bf)
    else:
        verification_confidence = "High" if base_mode.lower() == target_mode.lower() and not warnings else "Medium"
        if changed_findings:
            limitations.append(
                f"{len(changed_findings)} finding(s) matched across shifted lines/paths or updated metadata."
            )
        for bf in unmatched_base:
            bfid = _finding_identity(bf)
            if _is_suppressed(bf, fp_set, supp_set):
                suppressed_findings.append(bf)
            else:
                fixed_findings.append(bf)
                if declared_fixed_set and bfid not in declared_fixed_set:
                    not_detected_findings.append(bf)

    base_perms = _extract_permissions(baseline_record)
    target_perms = _extract_permissions(target_record)
    added_perms = sorted(target_perms - base_perms)
    removed_perms = sorted(base_perms - target_perms)

    base_deps = _extract_dependencies(baseline_record)
    target_deps = _extract_dependencies(target_record)
    added_deps = sorted(target_deps - base_deps)
    removed_deps = sorted(base_deps - target_deps)

    base_exp = _extract_exported_components(baseline_record)
    target_exp = _extract_exported_components(target_record)
    added_exp = sorted(target_exp - base_exp)
    removed_exp = sorted(base_exp - target_exp)

    def _risk_weight(items: Sequence[Dict[str, Any]]) -> int:
        return sum(
            _SEV_RANK.get(str(i.get("severity") or "Informational"), 1)
            for i in items
            if _finding_identity(i) not in fp_set
        )

    net_delta = _risk_weight(new_findings) - _risk_weight(fixed_findings)

    report = RegressionReport(
        compatible=True,
        reason="Compatible completed scans compared.",
        baseline_scan_id=base_id,
        target_scan_id=target_id,
        baseline_mode=base_mode,
        target_mode=target_mode,
        project_identity=project_identity,
        new_findings=new_findings,
        fixed_findings=fixed_findings,
        persistent_findings=persistent_findings,
        changed_findings=changed_findings,
        not_detected_findings=not_detected_findings,
        suppressed_findings=suppressed_findings,
        unable_to_verify_findings=unable_to_verify_findings,
        severity_increases=sev_increases,
        severity_decreases=sev_decreases,
        confidence_changes=conf_changes,
        added_permissions=added_perms,
        removed_permissions=removed_perms,
        added_dependencies=added_deps,
        removed_dependencies=removed_deps,
        added_exported_components=added_exp,
        removed_exported_components=removed_exp,
        coverage_warnings=warnings,
        verification_confidence=verification_confidence,
        verification_limitations=limitations,
        net_risk_delta=net_delta,
    )

    if record_audit:
        log_event(
            "regression_analysis_completed",
            project=project_identity or None,
            scan_id=target_id,
            changes={
                "baseline_scan_id": base_id,
                "new": len(new_findings),
                "fixed": len(fixed_findings),
                "persistent": len(persistent_findings),
                "changed": len(changed_findings),
                "unable_to_verify": len(unable_to_verify_findings),
                "net_risk_delta": net_delta,
            },
        )

    return report


def export_regression_json(report: RegressionReport, output_path: Path) -> Path:
    dest = Path(output_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(report.to_dict(), indent=2, ensure_ascii=False)
    dest.write_text(redact_sensitive_text(payload), encoding="utf-8")
    return dest


def export_regression_html(report: RegressionReport, output_path: Path) -> Path:
    dest = Path(output_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    summary = report.to_dict()["summary"]

    def _rows(items: List[Dict[str, Any]], empty_msg: str) -> str:
        return "".join(
            f"<tr><td>{html.escape(str(f.get('severity', '')))}</td>"
            f"<td>{html.escape(str(f.get('title', '')))}</td>"
            f"<td>{html.escape(str(f.get('affected_file') or f.get('file') or ''))}</td></tr>"
            for f in items
        ) or f"<tr><td colspan='3'>{html.escape(empty_msg)}</td></tr>"

    rows_new = _rows(report.new_findings, "No new findings.")
    rows_fixed = _rows(report.fixed_findings, "No resolved findings.")
    rows_persist = _rows(report.persistent_findings, "No remaining findings.")
    rows_unverified = _rows(report.unable_to_verify_findings, "None.")
    warnings_html = "".join(f"<li>{html.escape(w)}</li>" for w in report.coverage_warnings)
    lims_html = "".join(f"<li>{html.escape(l)}</li>" for l in report.verification_limitations)

    body = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>APK Hunter Regression & Verification Report</title>
<style>
body{{font-family:Segoe UI,Arial,sans-serif;background:#050912;color:#E8F1FF;padding:24px;}}
table{{border-collapse:collapse;width:100%;margin-top:12px;}}
th,td{{border:1px solid #1B2A42;padding:8px;text-align:left;}}
th{{background:#0A111F;color:#00D4FF;}}
.warn{{background:#2d2000;border:1px solid #f5a623;padding:10px;border-radius:6px;margin:10px 0;}}
</style></head><body>
<h1>Security Regression Report</h1>
<p><em>Fix Verification &amp; Regression Analysis</em></p>
<p><strong>Baseline:</strong> {html.escape(report.baseline_scan_id)} ({html.escape(report.baseline_mode)}) |
<strong>Target:</strong> {html.escape(report.target_scan_id)} ({html.escape(report.target_mode)}) |
<strong>Verification Confidence:</strong> {html.escape(report.verification_confidence)} |
<strong>Net Risk Delta:</strong> {report.net_risk_delta}</p>
<p>New: {summary['new_count']} | Resolved: {summary['fixed_count']} | Remaining: {summary['persistent_count']} |
Changed: {summary['changed_count']} | Suppressed: {summary['suppressed_count']} | Unable to Verify: {summary['unable_to_verify_count']}</p>
{f'<div class="warn"><strong>Coverage Warnings:</strong><ul>{warnings_html}</ul></div>' if warnings_html else ''}
{f'<p><strong>Limitations:</strong></p><ul>{lims_html}</ul>' if lims_html else ''}
<h2>New Findings</h2><table><tr><th>Severity</th><th>Title</th><th>File</th></tr>{rows_new}</table>
<h2>Resolved Findings</h2><table><tr><th>Severity</th><th>Title</th><th>File</th></tr>{rows_fixed}</table>
<h2>Remaining Findings</h2><table><tr><th>Severity</th><th>Title</th><th>File</th></tr>{rows_persist}</table>
<h2>Unable to Verify</h2><table><tr><th>Severity</th><th>Title</th><th>File</th></tr>{rows_unverified}</table>
</body></html>"""
    dest.write_text(redact_sensitive_text(body), encoding="utf-8")
    return dest
