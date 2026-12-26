"""
Finding correlation, duplicate grouping, and risk/confidence interpretation.

Preserves every original finding, deterministic ID, rule ID, and status without
deleting findings or auto-promoting Potential findings to Confirmed.
"""

from __future__ import annotations

import copy
from typing import Any, Dict, List, Tuple

from app.core.false_positive import is_finding_false_positive


_SEVERITY_RANK = {
    "Critical": 0,
    "High": 1,
    "Medium": 2,
    "Low": 3,
    "Informational": 4,
}

_CONFIDENCE_RANK = {
    "High": 0,
    "Medium": 1,
    "Low": 2,
}

_SEVERITY_WEIGHT = {
    "Critical": 50,
    "High": 35,
    "Medium": 20,
    "Low": 10,
    "Informational": 4,
}

_CONFIDENCE_WEIGHT = {
    "High": 15,
    "Medium": 9,
    "Low": 4,
}

# Maps overlapping rules across Source Analyzer and Backend Analyzer to a
# shared underlying security concept. Different concepts on the same line
# (e.g. insecure_http vs tls_verification_disabled) are NEVER merged.
_RULE_CONCEPT_MAP: Dict[str, str] = {
    "CMD001": "command_execution",
    "BCMD001": "command_execution",
    "BCMD002": "command_execution",
    "SECRET001": "hardcoded_secret",
    "BENV001": "hardcoded_secret",
    "BENV002": "hardcoded_secret",
    "BENV003": "hardcoded_secret",
    "BJWT003": "hardcoded_secret",
    "DEBUG001": "debug_mode",
    "BSEC001": "debug_mode",
    "HTTP001": "insecure_http",
    "BHTTP001": "insecure_http",
    "BHTTP002": "tls_verification_disabled",
    "BJWT001": "jwt_verification",
    "BJWT002": "jwt_verification_disabled",
    "CRYPTO001": "weak_crypto",
    "BCRY001": "weak_crypto",
    "SQL001": "sql_injection",
    "BSQL001": "sql_injection",
    "BSQL002": "sql_injection",
    "BAPI001": "ssrf",
    "BAPI002": "mass_assignment",
    "BAPI003": "error_exposure",
    "BAPI004": "graphql_introspection",
    "BACCESS001": "broken_access_control",
    "BACCESS002": "broken_access_control",
    "BACCESS003": "broken_access_control",
    "BACCESS004": "open_redirect",
    "BACCESS005": "broken_access_control",
    "BAUTH001": "insecure_cookie",
    "BCLIENT005": "insecure_cookie",
    "BCLIENT001": "xss",
    "BCLIENT002": "xss",
    "BCLIENT006": "xss",
    "BINFRA001": "container_root",
    "BINFRA002": "build_secret",
    "BINFRA003": "public_network_exposure",
    "BINFRA004": "privileged_container",
    "BCICD001": "cicd_injection",
    "BCICD002": "cicd_trigger",
    "BLOGIC002": "idor",
    "BLOGIC004": "business_logic",
    "BLOGIC006": "race_condition",
    "SBOM-CVE": "vulnerable_dependency",
    "BSUPPLY003": "vulnerable_dependency",
    "BINJECTION001": "ldap_injection",
    "BINJECTION002": "xpath_injection",
    "BINJECTION003": "nosql_injection",
    "BSQL003": "nosql_injection",
    "BINJECTION004": "ssti",
    "BSEC008": "ssti",
}


def _concept_for_finding(finding: dict) -> str:
    rule_id = str(finding.get("rule_id") or "").strip().upper()
    if rule_id in _RULE_CONCEPT_MAP:
        return _RULE_CONCEPT_MAP[rule_id]
    if rule_id:
        return f"rule:{rule_id.lower()}"
    title = str(finding.get("title") or "").strip().lower()
    return f"title:{title or finding.get('id', '')}"


def _norm_file(finding: dict) -> str:
    return str(finding.get("affected_file") or "").strip().replace("\\", "/").lower()


def _norm_line(finding: dict) -> str:
    line = finding.get("line_number")
    if line in (None, "", 0):
        return ""
    return str(line).strip()


def _primary_sort_key(finding: dict) -> Tuple[int, int, int, int, str]:
    sev = _SEVERITY_RANK.get(str(finding.get("severity") or "Informational"), 99)
    conf = _CONFIDENCE_RANK.get(str(finding.get("confidence") or "Medium"), 99)
    status = str(finding.get("status") or "Potential").strip().lower()
    status_rank = 0 if status == "confirmed" else 1
    analyzer = str(finding.get("analyzer") or "").lower()
    # Prefer specialized backend/manifest analyzers over generic source analyzer
    analyzer_rank = 1 if "source" in analyzer else 0
    fid = str(finding.get("id") or "")
    return (sev, conf, status_rank, analyzer_rank, fid)


def compute_risk_interpretation(finding: dict) -> Dict[str, Any]:
    """Explain severity (impact) separately from confidence (detection certainty)."""
    sev = str(finding.get("severity") or "Informational").strip()
    conf = str(finding.get("confidence") or "Medium").strip()
    is_fp = is_finding_false_positive(finding)
    status = "False Positive" if is_fp else (str(finding.get("status") or "Potential").strip() or "Potential")
    has_evidence = bool(str(finding.get("evidence") or "").strip())

    score = _SEVERITY_WEIGHT.get(sev, 5) + _CONFIDENCE_WEIGHT.get(conf, 5)
    if status == "Confirmed":
        score += 10
    if has_evidence:
        score += 3
    if is_fp:
        score = 0

    if is_fp:
        priority = "Deprioritized (False Positive)"
    elif score >= 60:
        priority = "P1 — Immediate Review"
    elif score >= 40:
        priority = "P2 — High Priority"
    elif score >= 22:
        priority = "P3 — Medium Priority"
    else:
        priority = "P4 — Informational / Low"

    sev_rationale = (
        f"Severity '{sev}' reflects potential security impact if the condition is reachable."
    )
    conf_rationale = (
        f"Confidence '{conf}' reflects static pattern/context certainty; "
        + (
            "status is Confirmed."
            if status == "Confirmed"
            else "status remains Potential and requires human validation."
        )
    )
    return {
        "risk_score": score,
        "risk_priority": priority,
        "validation_status": status,
        "severity_rationale": sev_rationale,
        "confidence_rationale": conf_rationale,
    }


def correlate_findings(findings: List[dict]) -> Dict[str, Any]:
    """Group overlapping detections while preserving all original findings and IDs.

    Returns a dict with:
      - raw_count: total input findings
      - group_count: number of distinct issue groups
      - duplicate_count: number of secondary duplicate detections across groups
      - findings: shallow-copied list of findings annotated with correlation & risk metadata
      - groups: list of issue-group dicts (primary finding + related/duplicate references)
    """
    annotated = [copy.deepcopy(f) for f in (findings or []) if isinstance(f, dict)]
    if not annotated:
        return {
            "raw_count": 0,
            "group_count": 0,
            "duplicate_count": 0,
            "cross_file_links_count": 0,
            "findings": [],
            "groups": [],
        }

    # Group only when file, line (when available), and security concept all match.
    buckets: Dict[Tuple[str, str, str], List[dict]] = {}
    for f in annotated:
        norm_f = _norm_file(f)
        norm_l = _norm_line(f)
        concept = _concept_for_finding(f)
        # If line_number is missing, include finding ID so unrelated findings aren't collapsed.
        line_key = norm_l if norm_l else f"noline:{f.get('id', '')}"
        key = (norm_f, line_key, concept)
        buckets.setdefault(key, []).append(f)

    # Index by (file, line) to link related-but-distinct issues on the same line.
    by_file_line: Dict[Tuple[str, str], List[Tuple[str, dict]]] = {}
    groups: List[Dict[str, Any]] = []
    duplicate_count = 0

    for idx, ((norm_f, line_key, concept), members) in enumerate(buckets.items(), start=1):
        ordered = sorted(members, key=_primary_sort_key)
        primary = ordered[0]
        duplicates = ordered[1:]
        duplicate_count += len(duplicates)
        group_id = f"GRP-{idx:03d}"

        dup_refs = [
            {
                "id": str(d.get("id") or ""),
                "rule_id": str(d.get("rule_id") or ""),
                "analyzer": str(d.get("analyzer") or ""),
                "title": str(d.get("title") or ""),
                "relationship": "duplicate",
            }
            for d in duplicates
        ]

        primary["correlation_group_id"] = group_id
        primary["correlation_concept"] = concept
        primary["is_primary_in_group"] = True
        primary["correlation_type"] = "duplicate" if duplicates else "independent"
        primary["duplicate_references"] = dup_refs
        primary["related_references"] = []
        primary["cross_file_references"] = []
        primary.update(compute_risk_interpretation(primary))

        for d in duplicates:
            d["correlation_group_id"] = group_id
            d["correlation_concept"] = concept
            d["is_primary_in_group"] = False
            d["correlation_type"] = "duplicate"
            d["duplicate_references"] = [{
                "id": str(primary.get("id") or ""),
                "rule_id": str(primary.get("rule_id") or ""),
                "analyzer": str(primary.get("analyzer") or ""),
                "title": str(primary.get("title") or ""),
                "relationship": "primary",
            }]
            d["related_references"] = []
            d["cross_file_references"] = []
            d.update(compute_risk_interpretation(d))

        if norm_f and not line_key.startswith("noline:"):
            by_file_line.setdefault((norm_f, line_key), []).append((group_id, primary))

        groups.append({
            "group_id": group_id,
            "concept": concept,
            "primary": primary,
            "duplicates": duplicates,
            "related_groups": [],
        })

    # Link related-but-distinct issue groups that occur on the same file & line
    group_by_id = {g["group_id"]: g for g in groups}
    for (_nf, _nl), items in by_file_line.items():
        if len(items) < 2:
            continue
        for gid, primary in items:
            others = [
                {
                    "id": str(other_p.get("id") or ""),
                    "rule_id": str(other_p.get("rule_id") or ""),
                    "analyzer": str(other_p.get("analyzer") or ""),
                    "title": str(other_p.get("title") or ""),
                    "relationship": "related",
                }
                for other_gid, other_p in items
                if other_gid != gid
            ]
            if others:
                primary["related_references"] = others
                if primary["correlation_type"] == "independent":
                    primary["correlation_type"] = "related"
                group_by_id[gid]["related_groups"] = others

    # Link related findings across different files (manifest, source, config, backend)
    # without merging independent issue groups.
    cross_file_links_count = _link_cross_file_findings(groups)

    groups.sort(key=lambda g: (-int(g["primary"].get("risk_score", 0)), _primary_sort_key(g["primary"])))

    return {
        "raw_count": len(annotated),
        "group_count": len(groups),
        "duplicate_count": duplicate_count,
        "cross_file_links_count": cross_file_links_count,
        "findings": annotated,
        "groups": groups,
    }


def _cross_file_domains(finding: dict) -> List[str]:
    """Return security domains for cross-file correlation."""
    concept = _concept_for_finding(finding)
    title = str(finding.get("title") or "").lower()
    desc = str(finding.get("description") or "").lower()
    aff = _norm_file(finding)
    domains: List[str] = []

    if concept in ("insecure_http", "tls_verification_disabled") or (
        "androidmanifest.xml" in aff and "cleartext" in f"{title} {desc}"
    ):
        domains.append("cleartext_transport")

    if concept == "debug_mode" or (
        "androidmanifest.xml" in aff and "debuggable" in f"{title} {desc}"
    ):
        domains.append("debug_exposure")

    if concept in ("jwt_verification", "jwt_verification_disabled") or str(
        finding.get("rule_id") or ""
    ).upper() == "BJWT003":
        domains.append("jwt_auth_weakness")

    # Hardcoded secrets across source, config, and backend files
    if concept == "hardcoded_secret":
        domains.append("hardcoded_secret")

    return domains


def _link_cross_file_findings(groups: List[Dict[str, Any]]) -> int:
    """Attach cross_file_references between distinct-file groups sharing a domain."""
    by_domain: Dict[str, List[dict]] = {}
    for g in groups:
        p = g["primary"]
        for dom in _cross_file_domains(p):
            by_domain.setdefault(dom, []).append(p)

    links = 0
    for dom, primaries in by_domain.items():
        if len(primaries) < 2:
            continue
        for p in primaries:
            p_file = _norm_file(p)
            existing_ids = {r.get("id") for r in p.get("cross_file_references", [])}
            for other in primaries:
                if other is p:
                    continue
                if _norm_file(other) == p_file:
                    continue
                oid = str(other.get("id") or "")
                if oid in existing_ids:
                    continue
                p["cross_file_references"].append({
                    "id": oid,
                    "rule_id": str(other.get("rule_id") or ""),
                    "affected_file": str(other.get("affected_file") or ""),
                    "domain": dom,
                    "relationship": "cross_file",
                })
                existing_ids.add(oid)
                links += 1
    return links

