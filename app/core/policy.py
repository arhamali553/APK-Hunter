"""
Security Policy Engine for APK Hunter (Phase 9 — Milestone 3).

Provides configurable security policies, severity thresholds, rule-level
overrides, finding acceptance/exclusion rules, and deterministic read-only
policy evaluation.

Key architectural constraints:
- Policy evaluation is strictly read-only and NEVER mutates original findings.
- Policy compliance status and effective policy severity are kept separate
  from analyzer severity and original finding status.
- Persistence uses atomic writes (temp file + os.replace) and recovers safely
  from missing or corrupted policy files.
"""

from __future__ import annotations

import fnmatch
import json
import os
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

_POLICIES_FILENAME = "policies.json"
_POLICY_DIR_NAME = "policies"
_SCHEMA_VERSION = 1

_POLICY_LOCK = threading.Lock()

VALID_SEVERITIES = ("Critical", "High", "Medium", "Low", "Informational")
_SEVERITY_CANONICAL = {s.lower(): s for s in VALID_SEVERITIES}
_SEVERITY_CANONICAL["info"] = "Informational"

VALID_ACCEPTANCE_ACTIONS = frozenset({"auto_suppress", "exclude", "accept", "require_review"})
_SUPPRESS_ACTIONS = frozenset({"auto_suppress", "exclude", "accept"})


def _policy_dir() -> Path:
    """Resolve the policy storage directory, creating it if absent."""
    from app.core.app_paths import get_data_root

    root = get_data_root()
    pol_dir = root / "results" / _POLICY_DIR_NAME
    pol_dir.mkdir(parents=True, exist_ok=True)
    return pol_dir


def _policy_path() -> Path:
    return _policy_dir() / _POLICIES_FILENAME


def _generate_policy_id() -> str:
    return f"pol_{uuid.uuid4().hex[:12]}"


def _normalize_severity(value: Any, default: str = "Informational") -> str:
    if not isinstance(value, str):
        return default
    return _SEVERITY_CANONICAL.get(value.strip().lower(), default)


def _validate_policy_name(name: str) -> Tuple[bool, str]:
    if not isinstance(name, str) or not name.strip():
        return False, "Policy name cannot be empty"
    stripped = name.strip()
    if len(stripped) > 100:
        return False, "Policy name cannot exceed 100 characters"
    if any(c in stripped for c in ("\n", "\r", "\t", "\0")):
        return False, "Policy name cannot contain control characters"
    return True, ""


def _validate_policy_id(policy_id: str) -> bool:
    return isinstance(policy_id, str) and policy_id.startswith("pol_") and len(policy_id) > 4


def _sanitize_for_json(obj: Any) -> Any:
    if obj is None or isinstance(obj, (bool, int, float, str)):
        return obj
    if isinstance(obj, dict):
        return {str(k): _sanitize_for_json(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_sanitize_for_json(item) for item in obj]
    if isinstance(obj, set):
        return [_sanitize_for_json(item) for item in sorted(obj, key=str)]
    return str(obj)


@dataclass
class SecurityPolicy:
    """Configurable security policy definition."""

    id: str
    name: str
    description: str = ""
    severity_thresholds: Dict[str, int] = field(default_factory=dict)
    rule_overrides: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    finding_acceptance_rules: List[Dict[str, Any]] = field(default_factory=list)
    report_requirements: Dict[str, Any] = field(default_factory=dict)
    created_at: str = ""
    updated_at: str = ""

    def __post_init__(self) -> None:
        now = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())
        if not self.created_at:
            self.created_at = now
        if not self.updated_at:
            self.updated_at = self.created_at
        self.severity_thresholds = _normalize_thresholds(self.severity_thresholds)
        self.rule_overrides = _normalize_rule_overrides(self.rule_overrides)
        self.finding_acceptance_rules = _normalize_acceptance_rules(self.finding_acceptance_rules)
        if not isinstance(self.report_requirements, dict):
            self.report_requirements = {}

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "severity_thresholds": dict(self.severity_thresholds),
            "rule_overrides": {k: dict(v) for k, v in self.rule_overrides.items()},
            "finding_acceptance_rules": [dict(r) for r in self.finding_acceptance_rules],
            "report_requirements": dict(self.report_requirements),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SecurityPolicy":
        if not isinstance(data, dict):
            raise ValueError("Policy data must be a dict")
        pid = str(data.get("id") or _generate_policy_id())
        name = str(data.get("name") or "Unnamed Policy").strip() or "Unnamed Policy"
        return cls(
            id=pid,
            name=name,
            description=str(data.get("description") or ""),
            severity_thresholds=data.get("severity_thresholds") or {},
            rule_overrides=data.get("rule_overrides") or {},
            finding_acceptance_rules=data.get("finding_acceptance_rules") or [],
            report_requirements=data.get("report_requirements") or {},
            created_at=str(data.get("created_at") or ""),
            updated_at=str(data.get("updated_at") or ""),
        )


def _normalize_thresholds(raw: Any) -> Dict[str, int]:
    if not isinstance(raw, dict):
        return {}
    normalized: Dict[str, int] = {}
    for sev, limit in raw.items():
        canon = _SEVERITY_CANONICAL.get(str(sev).strip().lower())
        if not canon:
            continue
        try:
            val = int(limit)
        except (TypeError, ValueError):
            continue
        if val >= 0:
            normalized[canon] = val
    return normalized


def _normalize_rule_overrides(raw: Any) -> Dict[str, Dict[str, Any]]:
    if not isinstance(raw, dict):
        return {}
    normalized: Dict[str, Dict[str, Any]] = {}
    for rule_id, override in raw.items():
        rid = str(rule_id or "").strip()
        if not rid or not isinstance(override, dict):
            continue
        entry: Dict[str, Any] = {}
        if "severity" in override and override["severity"]:
            entry["severity"] = _normalize_severity(override["severity"])
        if "confidence" in override and override["confidence"]:
            entry["confidence"] = str(override["confidence"]).strip()
        if "reason" in override and override["reason"]:
            entry["reason"] = str(override["reason"]).strip()
        if entry:
            normalized[rid] = entry
    return normalized


def _normalize_acceptance_rules(raw: Any) -> List[Dict[str, Any]]:
    if not isinstance(raw, list):
        return []
    rules: List[Dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        action = str(item.get("action") or "").strip().lower()
        if action not in VALID_ACCEPTANCE_ACTIONS:
            continue
        rule = {k: v for k, v in item.items() if v is not None and v != ""}
        rule["action"] = action
        rules.append(rule)
    return rules


def default_policy() -> SecurityPolicy:
    """Return the built-in default baseline enterprise policy."""
    return SecurityPolicy(
        id="pol_default",
        name="Default Enterprise Policy",
        description="Baseline security compliance policy for APK and backend assessments.",
        severity_thresholds={"Critical": 0, "High": 5, "Medium": 20},
        rule_overrides={},
        finding_acceptance_rules=[
            {"confidence": "Low", "severity": "Informational", "action": "auto_suppress"},
        ],
        report_requirements={"include_false_positives": False, "min_severity": "Medium"},
    )


def _default_state() -> Dict[str, Any]:
    pol = default_policy()
    return {
        "version": _SCHEMA_VERSION,
        "active_policy_id": pol.id,
        "policies": [pol.to_dict()],
    }


def _atomic_write_json(path: Path, data: Dict[str, Any]) -> bool:
    tmp_path = path.with_suffix(f".tmp.{os.getpid()}.{threading.get_ident()}")
    try:
        payload = json.dumps(_sanitize_for_json(data), indent=2, ensure_ascii=False)
        with open(tmp_path, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
        return True
    except OSError:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        return False


def load_policies() -> Dict[str, Any]:
    """Load persisted policy state, recovering safely on missing/corrupted files."""
    with _POLICY_LOCK:
        path = _policy_path()
        if not path.is_file():
            return _default_state()
        try:
            with open(path, "r", encoding="utf-8") as fh:
                raw = json.load(fh)
        except (OSError, ValueError, TypeError):
            return _default_state()

        if not isinstance(raw, dict):
            return _default_state()

        raw_policies = raw.get("policies")
        if not isinstance(raw_policies, list):
            return _default_state()

        policies: List[Dict[str, Any]] = []
        seen_ids = set()
        for item in raw_policies:
            try:
                pol = SecurityPolicy.from_dict(item)
            except (ValueError, TypeError):
                continue
            if pol.id not in seen_ids:
                seen_ids.add(pol.id)
                policies.append(pol.to_dict())

        if not policies:
            return _default_state()

        active_id = raw.get("active_policy_id")
        if active_id is not None and active_id not in seen_ids:
            active_id = None

        return {
            "version": int(raw.get("version") or _SCHEMA_VERSION),
            "active_policy_id": active_id,
            "policies": policies,
        }


def save_policies(state: Dict[str, Any]) -> bool:
    """Persist policy state atomically."""
    if not isinstance(state, dict):
        return False
    with _POLICY_LOCK:
        path = _policy_path()
        normalized = {
            "version": int(state.get("version") or _SCHEMA_VERSION),
            "active_policy_id": state.get("active_policy_id"),
            "policies": list(state.get("policies") or []),
        }
        return _atomic_write_json(path, normalized)


def list_policies() -> List[SecurityPolicy]:
    """Return all configured security policies."""
    state = load_policies()
    return [SecurityPolicy.from_dict(p) for p in state.get("policies", [])]


def get_policy(policy_id: str) -> Optional[SecurityPolicy]:
    """Look up a policy by ID."""
    if not policy_id:
        return None
    for pol in list_policies():
        if pol.id == policy_id:
            return pol
    return None


def get_active_policy() -> Optional[SecurityPolicy]:
    """Return the active security policy, or None if disabled."""
    state = load_policies()
    active_id = state.get("active_policy_id")
    if not active_id:
        return None
    return get_policy(str(active_id))


def set_active_policy(policy_id: Optional[str]) -> bool:
    """Set the active policy ID (or None to disable active policy evaluation)."""
    state = load_policies()
    if policy_id is None:
        state["active_policy_id"] = None
        return save_policies(state)
    ids = {p.get("id") for p in state.get("policies", [])}
    if policy_id not in ids:
        return False
    state["active_policy_id"] = policy_id
    return save_policies(state)


def create_policy(
    name: str,
    description: str = "",
    severity_thresholds: Optional[Dict[str, int]] = None,
    rule_overrides: Optional[Dict[str, Dict[str, Any]]] = None,
    finding_acceptance_rules: Optional[List[Dict[str, Any]]] = None,
    report_requirements: Optional[Dict[str, Any]] = None,
) -> Optional[SecurityPolicy]:
    """Create and persist a new security policy."""
    valid, err = _validate_policy_name(name)
    if not valid:
        raise ValueError(err)

    state = load_policies()
    norm_name = name.strip().lower()
    for existing in state.get("policies", []):
        if str(existing.get("name", "")).strip().lower() == norm_name:
            raise ValueError(f"Policy with name '{name.strip()}' already exists")

    pol = SecurityPolicy(
        id=_generate_policy_id(),
        name=name.strip(),
        description=description.strip() if description else "",
        severity_thresholds=severity_thresholds or {},
        rule_overrides=rule_overrides or {},
        finding_acceptance_rules=finding_acceptance_rules or [],
        report_requirements=report_requirements or {},
    )
    state["policies"].append(pol.to_dict())
    if save_policies(state):
        return pol
    return None


def update_policy(
    policy_id: str,
    *,
    name: Optional[str] = None,
    description: Optional[str] = None,
    severity_thresholds: Optional[Dict[str, int]] = None,
    rule_overrides: Optional[Dict[str, Dict[str, Any]]] = None,
    finding_acceptance_rules: Optional[List[Dict[str, Any]]] = None,
    report_requirements: Optional[Dict[str, Any]] = None,
) -> Optional[SecurityPolicy]:
    """Update an existing policy in place and persist atomically."""
    if not _validate_policy_id(policy_id):
        return None
    state = load_policies()
    policies = state.get("policies", [])

    target_idx = next((i for i, p in enumerate(policies) if p.get("id") == policy_id), None)
    if target_idx is None:
        return None

    pol = SecurityPolicy.from_dict(policies[target_idx])
    if name is not None:
        valid, err = _validate_policy_name(name)
        if not valid:
            raise ValueError(err)
        norm_name = name.strip().lower()
        for existing in policies:
            if existing.get("id") != policy_id and str(existing.get("name", "")).strip().lower() == norm_name:
                raise ValueError(f"Policy with name '{name.strip()}' already exists")
        pol.name = name.strip()
    if description is not None:
        pol.description = description.strip()
    if severity_thresholds is not None:
        pol.severity_thresholds = _normalize_thresholds(severity_thresholds)
    if rule_overrides is not None:
        pol.rule_overrides = _normalize_rule_overrides(rule_overrides)
    if finding_acceptance_rules is not None:
        pol.finding_acceptance_rules = _normalize_acceptance_rules(finding_acceptance_rules)
    if report_requirements is not None:
        pol.report_requirements = dict(report_requirements) if isinstance(report_requirements, dict) else {}

    pol.updated_at = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())
    policies[target_idx] = pol.to_dict()
    if save_policies(state):
        return pol
    return None


def delete_policy(policy_id: str) -> bool:
    """Delete a policy by ID. Clears active_policy_id if it was active."""
    if not _validate_policy_id(policy_id):
        return False
    state = load_policies()
    before = len(state.get("policies", []))
    state["policies"] = [p for p in state.get("policies", []) if p.get("id") != policy_id]
    if len(state["policies"]) == before:
        return False
    if state.get("active_policy_id") == policy_id:
        state["active_policy_id"] = None
    return save_policies(state)


# ---------------------------------------------------------------------------
# Read-only Deterministic Policy Evaluation
# ---------------------------------------------------------------------------


def _finding_key(finding: Dict[str, Any], index: int) -> str:
    fid = finding.get("id")
    if fid:
        return str(fid)
    return f"idx_{index}"


def _is_false_positive(finding: Dict[str, Any]) -> bool:
    if finding.get("false_positive") is True:
        return True
    status = str(finding.get("status") or "").strip().lower()
    return status == "false positive"


def _matches_acceptance_rule(
    finding: Dict[str, Any],
    eff_severity: str,
    eff_confidence: str,
    rule: Dict[str, Any],
) -> bool:
    if "finding_id" in rule:
        if str(finding.get("id") or "") != str(rule["finding_id"]):
            return False
    if "rule_id" in rule:
        if str(finding.get("rule_id") or "").strip() != str(rule["rule_id"]).strip():
            return False
    if "severity" in rule:
        if eff_severity.lower() != _normalize_severity(rule["severity"]).lower():
            return False
    if "confidence" in rule:
        if eff_confidence.lower() != str(rule["confidence"]).strip().lower():
            return False
    if "file_pattern" in rule:
        fpath = str(finding.get("file_path") or finding.get("file") or "")
        if not fnmatch.fnmatch(fpath, str(rule["file_pattern"])):
            return False
    return True


def evaluate_policy(
    findings: Iterable[Dict[str, Any]],
    policy: Optional[SecurityPolicy | Dict[str, Any]],
) -> Dict[str, Any]:
    """Evaluate findings against a security policy without mutating findings.

    Args:
        findings: Iterable of finding dictionaries. Never modified in place.
        policy: SecurityPolicy instance, policy dict, or None.

    Returns:
        Deterministic evaluation dictionary containing compliance status,
        compliance_score (0.0-1.0), violations, suppressed, requires_review,
        threshold_breaches, annotations, and summary counts.
    """
    finding_list = [f for f in (findings or []) if isinstance(f, dict)]

    if policy is None:
        return {
            "policy_id": None,
            "policy_name": None,
            "compliance_status": "not_applicable",
            "compliant": True,
            "compliance_score": 1.0,
            "violations": [],
            "threshold_breaches": {},
            "suppressed": [],
            "requires_review": [],
            "annotations": {},
            "summary": {
                "total_findings": len(finding_list),
                "evaluated_findings": 0,
                "false_positives_ignored": 0,
                "suppressed_count": 0,
                "requires_review_count": 0,
                "violation_count": 0,
                "effective_severity_counts": {s: 0 for s in VALID_SEVERITIES},
            },
        }

    pol = policy if isinstance(policy, SecurityPolicy) else SecurityPolicy.from_dict(policy)

    effective_counts: Dict[str, int] = {s: 0 for s in VALID_SEVERITIES}
    suppressed: List[Dict[str, Any]] = []
    requires_review: List[Dict[str, Any]] = []
    annotations: Dict[str, Dict[str, Any]] = {}
    active_entries: List[Dict[str, Any]] = []
    fp_ignored = 0

    for idx, finding in enumerate(finding_list):
        fkey = _finding_key(finding, idx)
        orig_sev = _normalize_severity(finding.get("severity"))
        orig_conf = str(finding.get("confidence") or "Medium").strip() or "Medium"
        rule_id = str(finding.get("rule_id") or "").strip()

        if _is_false_positive(finding):
            fp_ignored += 1
            annotations[fkey] = {
                "finding_id": fkey,
                "rule_id": rule_id,
                "original_severity": orig_sev,
                "effective_severity": orig_sev,
                "original_confidence": orig_conf,
                "effective_confidence": orig_conf,
                "override_applied": False,
                "policy_disposition": "false_positive_ignored",
            }
            continue

        # 1. Virtual rule-level overrides (never mutate original finding)
        eff_sev = orig_sev
        eff_conf = orig_conf
        override_applied = False
        override = pol.rule_overrides.get(rule_id) if rule_id else None
        if isinstance(override, dict):
            if override.get("severity"):
                eff_sev = _normalize_severity(override["severity"], orig_sev)
                override_applied = True
            if override.get("confidence"):
                eff_conf = str(override["confidence"]).strip()
                override_applied = True

        # 2. Acceptance / exclusion / review rules
        matched_action: Optional[str] = None
        matched_rule: Optional[Dict[str, Any]] = None
        for acc_rule in pol.finding_acceptance_rules:
            if _matches_acceptance_rule(finding, eff_sev, eff_conf, acc_rule):
                matched_action = str(acc_rule.get("action") or "").lower()
                matched_rule = dict(acc_rule)
                break

        disposition = "active"
        if matched_action in _SUPPRESS_ACTIONS:
            disposition = "suppressed"
            suppressed.append({
                "finding_id": fkey,
                "rule_id": rule_id,
                "title": str(finding.get("title") or finding.get("description") or ""),
                "effective_severity": eff_sev,
                "action": matched_action,
                "matched_rule": matched_rule,
            })
        else:
            if matched_action == "require_review":
                disposition = "require_review"
                requires_review.append({
                    "finding_id": fkey,
                    "rule_id": rule_id,
                    "title": str(finding.get("title") or finding.get("description") or ""),
                    "effective_severity": eff_sev,
                    "effective_confidence": eff_conf,
                    "action": "require_review",
                    "matched_rule": matched_rule,
                })
            effective_counts[eff_sev] = effective_counts.get(eff_sev, 0) + 1
            active_entries.append({
                "finding_id": fkey,
                "rule_id": rule_id,
                "title": str(finding.get("title") or finding.get("description") or ""),
                "file_path": str(finding.get("file_path") or finding.get("file") or ""),
                "original_severity": orig_sev,
                "effective_severity": eff_sev,
                "effective_confidence": eff_conf,
                "override_applied": override_applied,
                "disposition": disposition,
            })

        annotations[fkey] = {
            "finding_id": fkey,
            "rule_id": rule_id,
            "original_severity": orig_sev,
            "effective_severity": eff_sev,
            "original_confidence": orig_conf,
            "effective_confidence": eff_conf,
            "override_applied": override_applied,
            "policy_disposition": disposition,
        }

    # 3. Evaluate severity thresholds against active (non-suppressed, non-FP) findings
    threshold_breaches: Dict[str, Dict[str, int]] = {}
    for sev, max_allowed in pol.severity_thresholds.items():
        actual = effective_counts.get(sev, 0)
        if actual > max_allowed:
            threshold_breaches[sev] = {
                "actual": actual,
                "allowed": max_allowed,
                "excess": actual - max_allowed,
            }

    violations: List[Dict[str, Any]] = []
    for entry in active_entries:
        sev = entry["effective_severity"]
        if sev in threshold_breaches:
            breach = threshold_breaches[sev]
            violations.append({
                **entry,
                "reason": (
                    f"{sev} findings ({breach['actual']}) exceed policy threshold ({breach['allowed']})"
                ),
            })

    # 4. Separate compliance status & deterministic score
    if threshold_breaches:
        compliance_status = "non_compliant"
        compliant = False
    elif requires_review:
        compliance_status = "review_required"
        compliant = False
    else:
        compliance_status = "compliant"
        compliant = True

    evaluated_count = len(active_entries) + len(suppressed)
    if evaluated_count == 0:
        compliance_score = 1.0
    else:
        penalty_units = sum(
            breach["excess"] for breach in threshold_breaches.values()
        ) + (0.5 * len(requires_review))
        compliance_score = round(max(0.0, 1.0 - (penalty_units / max(1, evaluated_count))), 4)

    return {
        "policy_id": pol.id,
        "policy_name": pol.name,
        "compliance_status": compliance_status,
        "compliant": compliant,
        "compliance_score": compliance_score,
        "violations": violations,
        "threshold_breaches": threshold_breaches,
        "suppressed": suppressed,
        "requires_review": requires_review,
        "annotations": annotations,
        "summary": {
            "total_findings": len(finding_list),
            "evaluated_findings": evaluated_count,
            "false_positives_ignored": fp_ignored,
            "suppressed_count": len(suppressed),
            "requires_review_count": len(requires_review),
            "violation_count": len(violations),
            "threshold_breach_count": len(threshold_breaches),
            "effective_severity_counts": effective_counts,
        },
    }

