"""Offline Dependency & CVE Intelligence engine for APK Hunter.

Matches extracted SBOM components against an offline local advisory database
(no external network calls). Distinguishes confirmed version-range matches from
uncertain identifications where exact version metadata is missing or templated.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from app.core.app_paths import get_data_root
from app.core.sbom import SBOMComponent

_CUSTOM_ADVISORY_DIR: Optional[Path] = None


def _advisory_db_path() -> Path:
    if _CUSTOM_ADVISORY_DIR is not None:
        return _CUSTOM_ADVISORY_DIR / "advisories.json"
    return get_data_root() / "results" / "intelligence" / "advisories.json"


# Curated offline baseline advisories for common Android/backend packages.
BUILTIN_ADVISORIES: List[Dict[str, Any]] = [
    {
        "cve_id": "CVE-2021-44228",
        "ecosystem": "maven",
        "package": "org.apache.logging.log4j:log4j-core",
        "affected_lt": "2.17.0",
        "severity": "Critical",
        "title": "Apache Log4j2 Remote Code Execution (Log4Shell)",
        "remediation": "Upgrade log4j-core to >= 2.17.1.",
    },
    {
        "cve_id": "CVE-2021-0341",
        "ecosystem": "maven",
        "package": "com.squareup.okhttp3:okhttp",
        "affected_lt": "4.9.2",
        "severity": "High",
        "title": "OkHttp Hostname Verification Bypass Risk in Legacy Releases",
        "remediation": "Upgrade com.squareup.okhttp3:okhttp to >= 4.9.3 or latest 4.x.",
    },
    {
        "cve_id": "CVE-2023-3635",
        "ecosystem": "maven",
        "package": "com.squareup.okio:okio",
        "affected_lt": "3.4.0",
        "severity": "High",
        "title": "Okio GzipSource Integer Overflow / DoS",
        "remediation": "Upgrade com.squareup.okio:okio to >= 3.4.0.",
    },
    {
        "cve_id": "CVE-2022-25647",
        "ecosystem": "maven",
        "package": "com.google.code.gson:gson",
        "affected_lt": "2.8.9",
        "severity": "High",
        "title": "Gson Deserialization of Untrusted Data",
        "remediation": "Upgrade com.google.code.gson:gson to >= 2.8.9.",
    },
    {
        "cve_id": "CVE-2021-23337",
        "ecosystem": "npm",
        "package": "lodash",
        "affected_lt": "4.17.21",
        "severity": "High",
        "title": "Lodash Command Injection via template",
        "remediation": "Upgrade lodash to >= 4.17.21.",
    },
    {
        "cve_id": "CVE-2024-29041",
        "ecosystem": "npm",
        "package": "express",
        "affected_lt": "4.19.2",
        "severity": "Medium",
        "title": "Express Open Redirect in response.redirect()",
        "remediation": "Upgrade express to >= 4.19.2.",
    },
    {
        "cve_id": "CVE-2023-32681",
        "ecosystem": "pypi",
        "package": "requests",
        "affected_lt": "2.31.0",
        "severity": "Medium",
        "title": "Requests Proxy-Authorization Header Leak on Redirect",
        "remediation": "Upgrade requests to >= 2.31.0.",
    },
    {
        "cve_id": "CVE-2024-22195",
        "ecosystem": "pypi",
        "package": "jinja2",
        "affected_lt": "3.1.3",
        "severity": "Medium",
        "title": "Jinja2 HTML Attribute Injection in xmlattr Filter",
        "remediation": "Upgrade Jinja2 to >= 3.1.3.",
    },
    {
        "cve_id": "CVE-2024-33663",
        "ecosystem": "pypi",
        "package": "python-jose",
        "affected_lt": "3.4.0",
        "severity": "High",
        "title": "python-jose Algorithm Confusion with OpenSSH ECDSA Keys",
        "remediation": "Upgrade python-jose or migrate to PyJWT with explicit algorithm allowlists.",
    },
    {
        "cve_id": "CVE-2023-45803",
        "ecosystem": "pypi",
        "package": "urllib3",
        "affected_lt": "2.0.7",
        "severity": "Medium",
        "title": "urllib3 Request Body Not Stripped on Cross-Origin Redirect",
        "remediation": "Upgrade urllib3 to >= 2.0.7.",
    },
    {
        "cve_id": "CVE-2024-34069",
        "ecosystem": "pypi",
        "package": "werkzeug",
        "affected_lt": "3.0.3",
        "severity": "High",
        "title": "Werkzeug Debugger Remote Code Execution Risk",
        "remediation": "Upgrade werkzeug to >= 3.0.3 and ensure debug mode is disabled.",
    },
    {
        "cve_id": "CVE-2023-46233",
        "ecosystem": "npm",
        "package": "crypto-js",
        "affected_lt": "4.2.0",
        "severity": "Critical",
        "title": "crypto-js PBKDF2 Weak Key Derivation Default (SHA-1 / 1 Iteration)",
        "remediation": "Upgrade crypto-js to >= 4.2.0 or use WebCrypto / Node crypto.pbkdf2.",
    },
    {
        "cve_id": "CVE-2023-45142",
        "ecosystem": "golang",
        "package": "go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp",
        "affected_lt": "0.44.0",
        "severity": "High",
        "title": "otelhttp High-Cardinality Unbounded Metric Labels DoS",
        "remediation": "Upgrade otelhttp to >= 0.44.0.",
    },
]


def _parse_version_tuple(version: str) -> Optional[Tuple[int, ...]]:
    if not version:
        return None
    cleaned = version.strip().lstrip("vV")
    nums = re.findall(r"\d+", cleaned.split("-", 1)[0].split("+", 1)[0])
    if not nums:
        return None
    return tuple(int(n) for n in nums[:4])


def _is_version_less_than(current: str, fixed_version: str) -> Optional[bool]:
    cur_t = _parse_version_tuple(current)
    fix_t = _parse_version_tuple(fixed_version)
    if cur_t is None or fix_t is None:
        return None
    max_len = max(len(cur_t), len(fix_t))
    cur_pad = cur_t + (0,) * (max_len - len(cur_t))
    fix_pad = fix_t + (0,) * (max_len - len(fix_t))
    return cur_pad < fix_pad


@dataclass
class DependencyMatch:
    package: str
    version: str
    ecosystem: str
    cve_id: str
    severity: str
    title: str
    remediation: str
    match_confidence: str  # "Confirmed" (version in range) | "Uncertain" (missing/unparseable version)
    source: str = ""
    note: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "package": self.package,
            "version": self.version,
            "ecosystem": self.ecosystem,
            "cve_id": self.cve_id,
            "severity": self.severity,
            "title": self.title,
            "remediation": self.remediation,
            "match_confidence": self.match_confidence,
            "source": self.source,
            "note": self.note,
        }


def load_offline_advisories() -> List[Dict[str, Any]]:
    advisories = list(BUILTIN_ADVISORIES)
    custom_path = _advisory_db_path()
    if custom_path.exists():
        try:
            data = json.loads(custom_path.read_text(encoding="utf-8"))
            if isinstance(data, list):
                for item in data:
                    if isinstance(item, dict) and item.get("package") and item.get("cve_id"):
                        advisories.append(item)
        except Exception:
            pass
    return advisories


def analyze_dependencies(
    components: Sequence[SBOMComponent | Dict[str, Any]],
    *,
    advisories: Optional[Sequence[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Match extracted SBOM components against offline advisories without inventing version matches."""
    adv_list = list(advisories if advisories is not None else load_offline_advisories())
    matches: List[DependencyMatch] = []

    for raw in components:
        comp = raw if isinstance(raw, dict) else raw.to_dict()
        pkg = str(comp.get("name") or "").strip()
        ver = str(comp.get("version") or "").strip()
        eco = str(comp.get("ecosystem") or "generic").strip().lower()
        source = str(comp.get("source") or "")
        version_certain = bool(comp.get("version_certain", bool(ver)))
        if not pkg:
            continue

        for adv in adv_list:
            adv_eco = str(adv.get("ecosystem") or "").strip().lower()
            adv_pkg = str(adv.get("package") or "").strip().lower()
            if adv_eco and adv_eco != eco:
                continue
            if pkg.lower() != adv_pkg and not pkg.lower().endswith(f":{adv_pkg}"):
                continue

            fixed_lt = str(adv.get("affected_lt") or "").strip()
            if not ver or not version_certain:
                matches.append(
                    DependencyMatch(
                        package=pkg,
                        version=ver or "Unknown",
                        ecosystem=eco,
                        cve_id=str(adv.get("cve_id") or ""),
                        severity=str(adv.get("severity") or "Medium"),
                        title=str(adv.get("title") or ""),
                        remediation=str(adv.get("remediation") or ""),
                        match_confidence="Uncertain",
                        source=source,
                        note=f"Exact version unavailable; verify manually whether version is < {fixed_lt}.",
                    )
                )
                continue

            cmp_result = _is_version_less_than(ver, fixed_lt)
            if cmp_result is True:
                matches.append(
                    DependencyMatch(
                        package=pkg,
                        version=ver,
                        ecosystem=eco,
                        cve_id=str(adv.get("cve_id") or ""),
                        severity=str(adv.get("severity") or "Medium"),
                        title=str(adv.get("title") or ""),
                        remediation=str(adv.get("remediation") or ""),
                        match_confidence="Confirmed",
                        source=source,
                        note=f"Detected version {ver} < fixed {fixed_lt}.",
                    )
                )
            elif cmp_result is None:
                matches.append(
                    DependencyMatch(
                        package=pkg,
                        version=ver,
                        ecosystem=eco,
                        cve_id=str(adv.get("cve_id") or ""),
                        severity=str(adv.get("severity") or "Medium"),
                        title=str(adv.get("title") or ""),
                        remediation=str(adv.get("remediation") or ""),
                        match_confidence="Uncertain",
                        source=source,
                        note=f"Version string '{ver}' could not be parsed cleanly; verify against < {fixed_lt}.",
                    )
                )

    confirmed_count = sum(1 for m in matches if m.match_confidence == "Confirmed")
    uncertain_count = sum(1 for m in matches if m.match_confidence == "Uncertain")
    return {
        "component_count": len(components),
        "advisory_db_count": len(adv_list),
        "match_count": len(matches),
        "confirmed_vulnerable_count": confirmed_count,
        "uncertain_match_count": uncertain_count,
        "matches": [m.to_dict() for m in matches],
    }


_MANIFEST_SBOM_NAMES = {
    "build.gradle",
    "build.gradle.kts",
    "pom.xml",
    "package.json",
    "requirements.txt",
    "go.mod",
    "cargo.toml",
    "composer.json",
}


def scan_project_dependencies(
    files: Sequence[Dict[str, Any] | str],
    *,
    max_file_bytes: int = 5 * 1024 * 1024,
    cancel_check=None,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Extract dependencies from discovered project manifests and return findings + SBOM summary."""
    from app.core.sbom import _deduplicate_components, extract_dependencies_from_text
    from app.core.security_assistant import enrich_finding
    from app.engine.finding_manager import generate_finding_id

    collected = []
    for finfo in files or []:
        if cancel_check and cancel_check():
            break
        if isinstance(finfo, dict):
            fpath = str(finfo.get("path") or finfo.get("name") or "")
            rel = str(finfo.get("name") or fpath)
        else:
            fpath = str(finfo)
            rel = fpath
        base = rel.replace("\\", "/").rsplit("/", 1)[-1].lower()
        if base not in _MANIFEST_SBOM_NAMES and not base.endswith("-requirements.txt"):
            continue
        p = Path(fpath)
        if not p.is_file():
            continue
        try:
            if max_file_bytes > 0 and p.stat().st_size > max_file_bytes:
                continue
            raw = p.read_text(encoding="utf-8", errors="replace")
            collected.extend(extract_dependencies_from_text(rel, raw))
        except OSError:
            continue

    dedup_comps = _deduplicate_components(collected)
    report = analyze_dependencies(dedup_comps)
    sbom_findings: List[Dict[str, Any]] = []

    for m in report.get("matches") or []:
        is_confirmed = m.get("match_confidence") == "Confirmed"
        cve = str(m.get("cve_id") or "SBOM-CVE")
        pkg = str(m.get("package") or "")
        ver = str(m.get("version") or "Unknown")
        src = str(m.get("source") or "manifest")
        evidence = f"{pkg}@{ver} ({m.get('ecosystem')}) matched {cve}: {m.get('note', '')}"
        fid = generate_finding_id(
            rule_id="SBOM-CVE",
            affected_file=src,
            line_number=1,
            code_snippet=f"{pkg}=={ver}",
            evidence=evidence,
            prefix="SBOM",
        )
        sbom_findings.append(
            enrich_finding({
                "id": fid,
                "rule_id": "SBOM-CVE",
                "cve_id": cve,
                "severity": m.get("severity") or "Medium",
                "title": f"Vulnerable Dependency ({cve}): {pkg}",
                "description": str(m.get("title") or f"Dependency {pkg} matched offline advisory {cve}."),
                "affected_file": src,
                "line_number": 1,
                "code_snippet": f"{pkg} ({ver})",
                "evidence": evidence,
                "confidence": "High" if is_confirmed else "Low",
                "status": "Confirmed" if is_confirmed else "Potential",
                "proof_level": "Confirmed Version Match" if is_confirmed else "Uncertain Dependency Match",
                "impact": f"Known dependency vulnerability ({cve}) may affect the project if the vulnerable code path is reachable.",
                "remediation": str(m.get("remediation") or "Upgrade the affected dependency to a patched version."),
                "analyzer": "Dependency & SBOM Analyzer",
                "analysis_context": "backend_api",
                "security_standards": ["CWE-1104", "OWASP Top 10 A06:2021", cve],
            })
        )

    summary = {
        "component_count": len(dedup_comps),
        "match_count": report["match_count"],
        "confirmed_vulnerable_count": report["confirmed_vulnerable_count"],
        "uncertain_match_count": report["uncertain_match_count"],
        "components": [c.to_dict() for c in dedup_comps[:500]],
        "matches": report["matches"],
    }
    return sbom_findings, summary

