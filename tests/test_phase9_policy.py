"""Comprehensive unit tests for Phase 9 — M3 Policy Engine (app/core/policy.py)."""

import copy
import json
from pathlib import Path

import pytest

from app.core.policy import (
    SecurityPolicy,
    create_policy,
    default_policy,
    delete_policy,
    evaluate_policy,
    get_active_policy,
    get_policy,
    list_policies,
    load_policies,
    set_active_policy,
    update_policy,
)


def _sample_findings():
    return [
        {
            "id": "f_secret_1",
            "rule_id": "SECRET001",
            "title": "Hardcoded API Secret",
            "severity": "High",
            "confidence": "High",
            "status": "Potential",
            "file_path": "backend/config.py",
        },
        {
            "id": "f_debug_1",
            "rule_id": "DEBUG001",
            "title": "Debug Flag Enabled",
            "severity": "Medium",
            "confidence": "Medium",
            "status": "Potential",
            "file_path": "tests/dev_settings.py",
        },
        {
            "id": "f_info_1",
            "rule_id": "INFO001",
            "title": "Verbose Comment",
            "severity": "Informational",
            "confidence": "Low",
            "status": "Potential",
            "file_path": "src/notes.py",
        },
        {
            "id": "f_fp_1",
            "rule_id": "CRYPTO001",
            "title": "Weak Hash in Test",
            "severity": "Critical",
            "confidence": "High",
            "status": "False Positive",
            "false_positive": True,
            "file_path": "tests/hash_test.py",
        },
    ]


def test_default_policy_and_corrupted_file_recovery(tmp_path: Path, monkeypatch):
    pol_dir = tmp_path / "pol_store"
    pol_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr("app.core.policy._policy_dir", lambda: pol_dir)

    # Missing file -> safe default policy
    policies = list_policies()
    assert len(policies) == 1
    assert policies[0].id == "pol_default"
    active = get_active_policy()
    assert active is not None
    assert active.id == "pol_default"

    # Corrupted JSON -> safe default recovery
    (pol_dir / "policies.json").write_text("{not valid json", encoding="utf-8")
    recovered = load_policies()
    assert recovered["active_policy_id"] == "pol_default"
    assert len(recovered["policies"]) == 1

    # Backward-compatible minimal policy JSON (missing optional fields)
    (pol_dir / "policies.json").write_text(
        json.dumps(
            {
                "active_policy_id": "pol_legacy",
                "policies": [{"id": "pol_legacy", "name": "Legacy Policy"}],
            }
        ),
        encoding="utf-8",
    )
    legacy = get_active_policy()
    assert legacy is not None
    assert legacy.id == "pol_legacy"
    assert legacy.severity_thresholds == {}
    assert legacy.rule_overrides == {}
    assert legacy.finding_acceptance_rules == []


def test_policy_crud_validation_and_persistence(tmp_path: Path, monkeypatch):
    pol_dir = tmp_path / "pol_crud"
    pol_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr("app.core.policy._policy_dir", lambda: pol_dir)

    created = create_policy(
        name="Strict Production",
        description="Zero tolerance for Critical/High",
        severity_thresholds={"Critical": 0, "High": 0, "Medium": 5},
        rule_overrides={"SECRET001": {"severity": "Critical", "confidence": "High"}},
        finding_acceptance_rules=[
            {"rule_id": "DEBUG001", "file_pattern": "tests/*", "action": "auto_suppress"}
        ],
        report_requirements={"min_severity": "High", "include_false_positives": False},
    )
    assert created is not None
    assert created.id.startswith("pol_")

    # Duplicate / invalid names rejected
    with pytest.raises(ValueError):
        create_policy("strict production")
    with pytest.raises(ValueError):
        create_policy("   ")

    assert set_active_policy(created.id) is True
    assert get_active_policy().id == created.id

    updated = update_policy(
        created.id,
        description="Updated strict policy",
        severity_thresholds={"Critical": 0, "High": 1},
    )
    assert updated is not None
    assert updated.description == "Updated strict policy"
    assert updated.severity_thresholds == {"Critical": 0, "High": 1}

    # Deleting active policy clears active_policy_id cleanly
    assert delete_policy(created.id) is True
    assert get_policy(created.id) is None
    assert get_active_policy() is None


def test_evaluate_policy_is_read_only_and_never_mutates_findings():
    findings = _sample_findings()
    snapshot = copy.deepcopy(findings)

    pol = SecurityPolicy(
        id="pol_test",
        name="Test Policy",
        severity_thresholds={"Critical": 0, "High": 0},
        rule_overrides={"SECRET001": {"severity": "Critical", "confidence": "High"}},
        finding_acceptance_rules=[
            {"confidence": "Low", "severity": "Informational", "action": "auto_suppress"},
            {"rule_id": "DEBUG001", "action": "require_review"},
        ],
    )

    result = evaluate_policy(findings, pol)

    # Original findings must be 100% untouched
    assert findings == snapshot
    assert findings[0]["severity"] == "High"
    assert findings[0]["status"] == "Potential"
    assert "effective_severity" not in findings[0]

    # Evaluation reflects virtual override and acceptance rules separately
    assert result["compliance_status"] == "non_compliant"
    assert result["compliant"] is False
    assert "Critical" in result["threshold_breaches"]
    assert result["threshold_breaches"]["Critical"] == {"actual": 1, "allowed": 0, "excess": 1}
    assert len(result["violations"]) == 1
    assert result["violations"][0]["finding_id"] == "f_secret_1"
    assert result["violations"][0]["original_severity"] == "High"
    assert result["violations"][0]["effective_severity"] == "Critical"
    assert result["violations"][0]["override_applied"] is True

    # Auto-suppressed Informational/Low finding & false-positive ignored
    assert [s["finding_id"] for s in result["suppressed"]] == ["f_info_1"]
    assert [r["finding_id"] for r in result["requires_review"]] == ["f_debug_1"]
    assert result["summary"]["false_positives_ignored"] == 1


def test_evaluate_policy_review_required_and_compliant_states():
    findings = [
        {
            "id": "f1",
            "rule_id": "DEBUG001",
            "severity": "Low",
            "confidence": "Medium",
            "status": "Potential",
            "file_path": "app/main.py",
        }
    ]
    pol_review = SecurityPolicy(
        id="pol_rev",
        name="Review Policy",
        severity_thresholds={"Critical": 0, "High": 2, "Low": 5},
        finding_acceptance_rules=[{"rule_id": "DEBUG001", "action": "require_review"}],
    )
    res_review = evaluate_policy(findings, pol_review)
    assert res_review["compliance_status"] == "review_required"
    assert res_review["compliant"] is False
    assert res_review["violations"] == []
    assert len(res_review["requires_review"]) == 1

    # Excluded by file_pattern -> compliant
    pol_ok = SecurityPolicy(
        id="pol_ok",
        name="Compliant Policy",
        severity_thresholds={"Critical": 0, "High": 2, "Low": 5},
        finding_acceptance_rules=[
            {"rule_id": "DEBUG001", "file_pattern": "app/*", "action": "exclude"}
        ],
    )
    res_ok = evaluate_policy(findings, pol_ok)
    assert res_ok["compliance_status"] == "compliant"
    assert res_ok["compliant"] is True
    assert res_ok["compliance_score"] == 1.0
    assert len(res_ok["suppressed"]) == 1

    # None policy -> not_applicable
    res_none = evaluate_policy(findings, None)
    assert res_none["compliance_status"] == "not_applicable"
    assert res_none["compliant"] is True
    assert res_none["compliance_score"] == 1.0


def test_evaluate_policy_is_deterministic():
    findings = _sample_findings()
    pol = default_policy()
    r1 = evaluate_policy(findings, pol)
    r2 = evaluate_policy(findings, pol)
    assert r1 == r2

