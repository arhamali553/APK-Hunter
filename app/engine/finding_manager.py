"""
Deduplication, ID assignment, and finding normalization for APK Hunter.

All findings from all analyzers pass through FindingManager before
being delivered to the GUI or included in a scan result.

Finding schema:
    id              str      "MAN-001", "PERM-002", etc.
    severity        str      Critical | High | Medium | Low | Informational
    title           str
    description     str
    affected_file   str
    evidence        str
    confidence      str      High | Medium | Low
    impact          str
    remediation     str
    status          str      Potential | Confirmed
    analyzer        str
"""

from __future__ import annotations

import hashlib
from typing import List, Dict

_SEVERITY_ORDER = {
    "Critical": 0,
    "High": 1,
    "Medium": 2,
    "Low": 3,
    "Informational": 4,
}

_REQUIRED_FIELDS = {
    "severity", "title", "affected_file",
    "evidence", "confidence", "impact", "remediation",
}

_VALID_SEVERITIES = set(_SEVERITY_ORDER.keys())
_VALID_CONFIDENCES = {"High", "Medium", "Low"}


class FindingManager:
    """
    Accumulates and normalizes security findings from multiple analyzers.

    Usage:
        manager = FindingManager()
        manager.add(finding_dict, analyzer_prefix="MAN")
        results = manager.get_sorted()
    """

    def __init__(self) -> None:
        self._findings: List[dict] = []
        # Dedup key → True (severity + title + affected_file)
        self._seen: Dict[str, bool] = {}
        # Per-prefix counters for ID generation.
        self._counters: Dict[str, int] = {}
        # Used IDs to guarantee uniqueness when preserving existing IDs.
        self._used_ids: set[str] = set()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def add(self, finding: dict, analyzer_prefix: str = "FIND") -> bool:
        """
        Normalize, validate, deduplicate, and register a finding.

        Args:
            finding: Raw finding dict from an analyzer.
            analyzer_prefix: 2–5 letter prefix for the finding ID.

        Returns:
            True if the finding was added, False if it was a duplicate
            or failed validation.
        """
        normalized = self._normalize(finding, analyzer_prefix)
        if normalized is None:
            return False

        dedup_key = self._dedup_key(normalized)
        if dedup_key in self._seen:
            return False

        if not normalized.get("id"):
            normalized["id"] = self._next_id(analyzer_prefix)
        else:
            self._used_ids.add(normalized["id"])

        self._seen[dedup_key] = True
        self._findings.append(normalized)
        return True

    def add_many(self, findings: list, analyzer_prefix: str = "FIND") -> int:
        """Add a list of findings. Returns count of accepted findings."""
        count = 0
        for f in findings:
            if self.add(f, analyzer_prefix):
                count += 1
        return count

    def get_sorted(self) -> List[dict]:
        """Return all findings sorted by severity (Critical first)."""
        return sorted(
            self._findings,
            key=lambda f: _SEVERITY_ORDER.get(f.get("severity", "Informational"), 99),
        )

    def get_summary(self) -> dict:
        """Return severity count summary dict."""
        counts = {s: 0 for s in _SEVERITY_ORDER}
        for finding in self._findings:
            sev = finding.get("severity", "Informational")
            if sev in counts:
                counts[sev] += 1
        return {
            "total_findings": len(self._findings),
            "severity_counts": counts,
        }

    def count(self) -> int:
        return len(self._findings)

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    def _next_id(self, prefix: str) -> str:
        while True:
            self._counters[prefix] = self._counters.get(prefix, 0) + 1
            candidate = f"{prefix}-{str(self._counters[prefix]).zfill(3)}"
            if candidate not in self._used_ids:
                self._used_ids.add(candidate)
                return candidate

    def _resolve_id(self, finding: dict, prefix: str) -> str:
        existing_id = str(finding.get("id") or "").strip()
        if existing_id and existing_id not in self._used_ids:
            return existing_id
        return ""

    @staticmethod
    def _dedup_key(finding: dict) -> str:
        return (
            finding.get("severity", "")
            + "|" + finding.get("title", "")
            + "|" + finding.get("affected_file", "")
            + "|" + finding.get("evidence", "")[:80]
        )

    def _normalize(self, finding: dict, prefix: str) -> dict | None:
        """
        Validate and fill defaults for a finding dict.
        Returns None if mandatory fields are missing or invalid.
        """
        if not isinstance(finding, dict):
            return None

        severity = finding.get("severity", "Informational")
        if severity not in _VALID_SEVERITIES:
            severity = "Informational"

        title = str(finding.get("title", "")).strip()
        if not title:
            return None

        confidence = finding.get("confidence", "Low")
        if confidence not in _VALID_CONFIDENCES:
            confidence = "Low"

        from app.core.security_assistant import enrich_finding

        base = dict(finding)
        base.update({
            "id": self._resolve_id(finding, prefix),
            "severity": severity,
            "title": title,
            "description": str(finding.get("description", finding.get("title", ""))).strip(),
            "affected_file": str(finding.get("affected_file", "Unknown")).strip(),
            "evidence": str(finding.get("evidence", "")).strip(),
            "confidence": confidence,
            "impact": str(finding.get("impact", "")).strip(),
            "remediation": str(finding.get("remediation", "")).strip(),
            "status": str(finding.get("status", "Potential")).strip(),
            "analyzer": str(finding.get("analyzer", prefix)).strip(),
        })
        return enrich_finding(base)


def generate_finding_id(
    rule_id: str,
    affected_file: str,
    line_number: int = 0,
    code_snippet: str = "",
    evidence: str = "",
    prefix: str = "FIND",
) -> str:
    """Generate a stable, deterministic finding ID independent of display order."""
    normalized_file = str(affected_file or "").replace("\\", "/").strip()
    normalized_rule = str(rule_id or prefix).strip() or prefix
    normalized_line = int(line_number or 0)
    normalized_snippet = str(code_snippet or "").strip()
    normalized_evidence = str(evidence or "").strip()
    raw = (
        f"{prefix}|{normalized_rule}|{normalized_file}|"
        f"{normalized_line}|{normalized_snippet}|{normalized_evidence}"
    )
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12].upper()
    return f"{prefix}-{digest}"


def ensure_finding_ids(findings: list[dict]) -> list[dict]:
    """
    Ensure every finding dict has a non-empty, unique, stable 'id'.

    Existing valid, non-empty, unique IDs are preserved untouched.
    """
    seen_ids: set[str] = set()
    for finding in findings:
        existing_id = str(finding.get("id") or "").strip()
        if existing_id and existing_id not in seen_ids:
            finding["id"] = existing_id
            seen_ids.add(existing_id)
            continue

        analyzer = str(finding.get("analyzer") or "").strip()
        prefix = "BAK" if analyzer == "Backend Analyzer" else "SRC"
        rule_id = str(finding.get("rule_id") or prefix).strip() or prefix
        affected_file = str(finding.get("affected_file") or "").strip()
        line_number = int(finding.get("line_number") or 0)
        code_snippet = str(finding.get("code_snippet") or "").strip()
        evidence = str(finding.get("evidence") or "").strip()

        base_id = generate_finding_id(
            rule_id=rule_id,
            affected_file=affected_file,
            line_number=line_number,
            code_snippet=code_snippet,
            evidence=evidence,
            prefix=prefix,
        )
        candidate = base_id
        suffix = 2
        while candidate in seen_ids:
            candidate = f"{base_id}-{suffix}"
            suffix += 1

        finding["id"] = candidate
        seen_ids.add(candidate)

    return findings


def build_severity_counts(findings: list) -> dict:
    """
    Utility: build a severity count dict from a flat list of finding dicts.
    Keys are lowercase: critical, high, medium, low, info.
    """
    mapping = {
        "Critical": "critical",
        "High": "high",
        "Medium": "medium",
        "Low": "low",
        "Informational": "info",
    }
    counts = {v: 0 for v in mapping.values()}
    for f in findings:
        key = mapping.get(f.get("severity", ""), "info")
        counts[key] += 1
    return counts

