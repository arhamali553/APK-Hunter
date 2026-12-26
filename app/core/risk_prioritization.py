"""Intelligent Risk Prioritization Engine (Module 1).

Evaluates security findings deterministically using original severity,
confidence, proof level, evidence strength, exploitability/exposure indicators,
component criticality, related findings, mitigating context, and optional
security policy overrides.

Key constraints:
- Never mutates original analyzer severity or converts Potential to Confirmed.
- Does not present priority scores as a proven probability of exploitation.
- Identical inputs always produce identical deterministic results.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional

PRIORITY_CATEGORIES = ("Critical", "High", "Medium", "Low", "Informational")

_SEVERITY_BASE = {
    "critical": 45.0,
    "high": 32.0,
    "medium": 20.0,
    "low": 10.0,
    "informational": 3.0,
    "info": 3.0,
}

_CONFIDENCE_FACTOR = {
    "high": 16.0,
    "medium": 9.0,
    "low": 3.0,
}

_PROOF_BONUS = {
    "confirmed": 12.0,
    "potential": 0.0,
}


def _norm(val: Any, default: str = "") -> str:
    return str(val or default).strip()


def _canon_severity(val: Any) -> str:
    s = _norm(val, "Informational").lower()
    mapping = {
        "critical": "Critical",
        "high": "High",
        "medium": "Medium",
        "low": "Low",
        "informational": "Informational",
        "info": "Informational",
    }
    return mapping.get(s, "Informational")


def _priority_category(score: float) -> str:
    if score >= 80.0:
        return "Critical"
    if score >= 60.0:
        return "High"
    if score >= 38.0:
        return "Medium"
    if score >= 16.0:
        return "Low"
    return "Informational"


def score_finding(
    finding: Dict[str, Any],
    *,
    policy: Optional[Dict[str, Any]] = None,
    component_criticality: str = "",
) -> Dict[str, Any]:
    """Compute a deterministic risk prioritization assessment for a single finding.

    Returns a new assessment dictionary without mutating `finding`.
    """
    orig_sev = _canon_severity(finding.get("severity"))
    orig_conf = _norm(finding.get("confidence"), "Medium").title()
    if orig_conf.lower() not in _CONFIDENCE_FACTOR:
        orig_conf = "Medium"

    # Respect false positives conservatively
    is_fp = bool(
        finding.get("false_positive") is True
        or _norm(finding.get("status")).lower() == "false positive"
    )
    if is_fp:
        return {
            "finding_id": _norm(finding.get("id") or finding.get("finding_id")),
            "rule_id": _norm(finding.get("rule_id")),
            "title": _norm(finding.get("title") or finding.get("description")),
            "file_path": _norm(finding.get("affected_file") or finding.get("file_path") or finding.get("file")),
            "line": finding.get("line") or finding.get("line_number"),
            "original_severity": orig_sev,
            "priority_score": 0.0,
            "priority_category": "Informational",
            "confidence": orig_conf,
            "proof_level": _norm(finding.get("proof_level") or finding.get("status"), "Potential"),
            "explanation": "Marked as False Positive; excluded from active risk ranking.",
            "breakdown": {"false_positive_suppression": 0.0},
            "policy_applied": False,
        }

    # Optional policy rule override (used for prioritization ranking only)
    eff_sev = orig_sev
    eff_conf = orig_conf
    policy_applied = False
    if isinstance(policy, dict):
        overrides = policy.get("rule_overrides") or {}
        rid = _norm(finding.get("rule_id"))
        if rid and isinstance(overrides.get(rid), dict):
            ov = overrides[rid]
            if ov.get("severity"):
                eff_sev = _canon_severity(ov["severity"])
                policy_applied = True
            if ov.get("confidence") and str(ov["confidence"]).strip().lower() in _CONFIDENCE_FACTOR:
                eff_conf = str(ov["confidence"]).strip().title()
                policy_applied = True

    base_score = _SEVERITY_BASE.get(eff_sev.lower(), 3.0)
    conf_score = _CONFIDENCE_FACTOR.get(eff_conf.lower(), 9.0)

    proof_raw = _norm(finding.get("proof_level") or finding.get("status"), "Potential")
    proof_canon = "Confirmed" if "confirm" in proof_raw.lower() else "Potential"
    proof_score = _PROOF_BONUS[proof_canon.lower()]

    # Evidence strength (0..8)
    evidence = _norm(finding.get("evidence"))
    line_num = finding.get("line") or finding.get("line_number")
    file_path = _norm(finding.get("file_path") or finding.get("file"))
    evidence_score = 0.0
    if evidence:
        evidence_score += 4.0
    if file_path:
        evidence_score += 2.0
    if isinstance(line_num, int) and line_num > 0:
        evidence_score += 2.0

    # Exploitability & exposure indicators (0..12)
    text_blob = " ".join([
        _norm(finding.get("title")),
        _norm(finding.get("description")),
        _norm(finding.get("impact")),
        file_path,
    ]).lower()
    exposure_score = 0.0
    if any(k in text_blob for k in ("exported=true", "exported", "public", "0.0.0.0", "world_readable", "allowbackup")):
        exposure_score += 6.0
    if any(k in text_blob for k in ("rce", "command execution", "sql injection", "webview", "jwt", "hardcoded", "private key", "cleartext")):
        exposure_score += 6.0
    exposure_score = min(12.0, exposure_score)

    # Component / project criticality (0..7)
    crit_raw = _norm(component_criticality or finding.get("component_criticality")).lower()
    comp_score = {"critical": 7.0, "high": 5.0, "medium": 2.0, "low": 0.0}.get(crit_raw, 0.0)
    if comp_score == 0.0 and any(k in file_path.lower() for k in ("androidmanifest.xml", "auth", "login", "payment", "crypto", ".env")):
        comp_score = 4.0

    # Related findings indicator (0..4)
    refs = finding.get("cross_file_references") or finding.get("related_findings") or []
    related_score = min(4.0, float(len(refs)) * 1.5) if isinstance(refs, list) else 0.0

    # Mitigating context (-10..0)
    mitigation_penalty = 0.0
    if finding.get("mitigated") or any(k in text_blob for k in ("test_", "/tests/", "mock", "example", "usedforsecurity=false")):
        mitigation_penalty = -10.0

    raw_total = (
        base_score
        + conf_score
        + proof_score
        + evidence_score
        + exposure_score
        + comp_score
        + related_score
        + mitigation_penalty
    )
    final_score = round(max(0.0, min(100.0, raw_total)), 2)
    category = _priority_category(final_score)

    reasons = [
        f"Severity={eff_sev} ({base_score:.0f})",
        f"Confidence={eff_conf} ({conf_score:.0f})",
        f"Proof={proof_canon} (+{proof_score:.0f})",
        f"Evidence (+{evidence_score:.0f})",
    ]
    if exposure_score > 0:
        reasons.append(f"Exposure/Attack-Surface (+{exposure_score:.0f})")
    if comp_score > 0:
        reasons.append(f"Component Importance (+{comp_score:.0f})")
    if related_score > 0:
        reasons.append(f"Related Findings (+{related_score:.1f})")
    if mitigation_penalty < 0:
        reasons.append(f"Mitigating Context ({mitigation_penalty:.0f})")
    if policy_applied:
        reasons.append("Policy Override Applied")

    return {
        "finding_id": _norm(finding.get("id") or finding.get("finding_id")),
        "rule_id": _norm(finding.get("rule_id")),
        "title": _norm(finding.get("title") or finding.get("description")),
        "file_path": file_path,
        "line": line_num,
        "original_severity": orig_sev,
        "effective_severity": eff_sev,
        "confidence": orig_conf,
        "proof_level": proof_canon,
        "priority_score": final_score,
        "priority_category": category,
        "explanation": "; ".join(reasons),
        "breakdown": {
            "severity_base": base_score,
            "confidence": conf_score,
            "proof_level": proof_score,
            "evidence_strength": evidence_score,
            "exposure_indicators": exposure_score,
            "component_importance": comp_score,
            "related_findings": related_score,
            "mitigating_context": mitigation_penalty,
        },
        "policy_applied": policy_applied,
    }


def prioritize_findings(
    findings: Iterable[Dict[str, Any]],
    *,
    policy: Optional[Dict[str, Any]] = None,
    component_criticality: str = "",
) -> List[Dict[str, Any]]:
    """Return deterministic priority-ranked assessment dicts (never mutates findings)."""
    assessments = [
        score_finding(f, policy=policy, component_criticality=component_criticality)
        for f in (findings or [])
        if isinstance(f, dict)
    ]
    assessments.sort(
        key=lambda item: (
            -float(item["priority_score"]),
            item.get("original_severity", ""),
            item.get("rule_id", ""),
            item.get("finding_id", ""),
        )
    )
    return assessments


def summarize_priorities(assessments: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    counts = {cat: 0 for cat in PRIORITY_CATEGORIES}
    items = list(assessments or [])
    for a in items:
        cat = a.get("priority_category", "Informational")
        if cat in counts:
            counts[cat] += 1
    top_score = max((float(a.get("priority_score", 0.0)) for a in items), default=0.0)
    return {
        "total": len(items),
        "counts": counts,
        "top_score": top_score,
    }

