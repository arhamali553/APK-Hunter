"""
Professional reporting and export engine for APK Hunter (Phase 6).

Supports standalone HTML, structured JSON, SARIF 2.1.0, ReportLab PDF, and CSV
with atomic file writes, HTML escaping, CSV formula-injection protection,
secret redaction, severity filtering, and false-positive inclusion/exclusion.
"""

from __future__ import annotations

import copy
import csv
import datetime
import html
import io
import json
import os
import re
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Set
from xml.sax.saxutils import escape as xml_escape

from app.core.correlation import (
    _concept_for_finding,
    _norm_file,
    _norm_line,
    correlate_findings,
)
from app.core.risk_prioritization import score_finding
from app.core.scan_cache import ANALYZER_VERSION, RULE_VERSION
from app.core.false_positive import is_finding_false_positive
from app.core.security_assistant import (
    build_smart_remediation,
    enrich_finding,
    redact_secrets,
    summarize_scan_contexts,
)

APP_VERSION = "1.0.0"
CONFIDENCES: tuple[str, ...] = ("High", "Medium", "Low")


SEVERITIES: tuple[str, ...] = ("Critical", "High", "Medium", "Low", "Informational")
SUPPORTED_FORMATS: tuple[str, ...] = ("html", "json", "sarif", "pdf", "csv")

_SARIF_LEVEL_MAP = {
    "Critical": "error",
    "High": "error",
    "Medium": "warning",
    "Low": "note",
    "Informational": "note",
}

_SECRET_KV_RE = re.compile(
    r"(?i)(password|passwd|secret(?:[_-]?key)?|api[_-]?(?:key|secret)|"
    r"(?:access|auth|bearer|refresh|id|session|jwt)[_-]?token|token|"
    r"private[_-]?key|client[_-]?secret)\s*([=:])\s*([^\s\"',;}{]+|\"[^\"]{1,200}\"|'[^']{1,200}')"
)
_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*")


@dataclass
class ReportConfig:
    """User-configurable report export options with sensible defaults."""

    format: str = "html"
    severities: Set[str] = field(default_factory=lambda: set(SEVERITIES))
    include_false_positives: bool = False
    include_executive_summary: bool = True
    include_technical_details: bool = True
    include_remediation: bool = True
    include_metadata: bool = True
    include_beginner_explanations: bool = True


# ---------------------------------------------------------------------------
# Security & sanitization helpers
# ---------------------------------------------------------------------------

def redact_sensitive_text(text: Any) -> str:
    """Redact API keys, passwords, tokens, and private key blocks in text."""
    return redact_secrets(text)


def escape_csv_cell(value: Any) -> str:
    """Prevent CSV formula injection by neutralizing leading formula triggers."""
    s = "" if value is None else str(value)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


def _unique_temp_path(target: Path) -> Path:
    return target.with_name(f".{target.name}.{os.getpid()}.{threading.get_ident()}.tmp")


def atomic_write_bytes(path: str | Path, data: bytes) -> None:
    """Atomically write bytes to path using a thread-unique sibling temporary file + os.replace."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = _unique_temp_path(target)
    try:
        tmp_path.write_bytes(data)
        os.replace(tmp_path, target)
    except Exception:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        raise


def atomic_write_text(path: str | Path, content: str, encoding: str = "utf-8") -> None:
    """Atomically write UTF-8 text to path."""
    atomic_write_bytes(path, content.encode(encoding))


# ---------------------------------------------------------------------------
# Finding filtering & metadata helpers
# ---------------------------------------------------------------------------

def filter_findings(
    findings: Iterable[dict],
    config: Optional[ReportConfig] = None,
) -> List[dict]:
    """Filter findings by severity and false-positive inclusion without mutating originals."""
    cfg = config or ReportConfig()
    allowed_sevs = {s.lower() for s in (cfg.severities or set(SEVERITIES))}
    out: List[dict] = []
    for f in findings or []:
        if not isinstance(f, dict):
            continue
        sev = str(f.get("severity") or "Informational").strip()
        if sev.lower() not in allowed_sevs:
            continue
        if not cfg.include_false_positives and is_finding_false_positive(f):
            continue
        out.append(copy.deepcopy(f))
    return out


def _compute_severity_counts(findings: List[dict]) -> Dict[str, int]:
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        sev = str(f.get("severity") or "Informational").strip()
        counts[sev if sev in counts else "Informational"] += 1
    return counts


def _compute_confidence_counts(findings: List[dict]) -> Dict[str, int]:
    counts = {c: 0 for c in CONFIDENCES}
    for f in findings:
        conf = str(f.get("confidence") or "Medium").strip()
        counts[conf if conf in counts else "Medium"] += 1
    return counts


def _compute_status_counts(findings: List[dict]) -> Dict[str, int]:
    counts = {"Confirmed": 0, "Potential": 0, "False Positive": 0}
    for f in findings:
        if is_finding_false_positive(f):
            counts["False Positive"] += 1
        elif str(f.get("status") or "").strip().lower() == "confirmed":
            counts["Confirmed"] += 1
        else:
            counts["Potential"] += 1
    return counts


def _hydrate_raw_findings(result: dict) -> List[dict]:
    """Return findings list directly or stream from SQLite when `findings` is sparse."""
    raw = result.get("findings") or []
    if raw:
        return list(raw)
    db_scan_id = result.get("db_scan_id")
    if not db_scan_id:
        return []
    from app.core.findings_db import iter_findings_stream

    return list(iter_findings_stream(str(db_scan_id), include_false_positives=True))


def _extract_report_context(
    result: dict,
    config: ReportConfig,
    cancel_check: Optional[Callable[[], bool]] = None,
) -> Dict[str, Any]:
    from app.core.remediation import get_remediation_record

    if cancel_check and cancel_check():
        raise RuntimeError("Report export cancelled.")
    metadata = result.get("metadata") or {}
    summary = result.get("summary") or {}
    raw_findings = _hydrate_raw_findings(result)
    filtered = filter_findings(raw_findings, config)
    corr = correlate_findings(filtered)
    correlated_findings = []
    verification_counts = {
        "Verified Fixed": 0,
        "User-Declared Fixed": 0,
        "Unverified": 0,
        "Suppressed": 0,
        "Regressed / Reopened": 0,
    }
    for idx, f in enumerate(corr["findings"]):
        if cancel_check and (idx & 0x7F) == 0 and cancel_check():
            raise RuntimeError("Report export cancelled.")
        ef = enrich_finding(f)
        fid = str(ef.get("id") or "")
        rem_rec = get_remediation_record(fid) if fid else None
        if is_finding_false_positive(ef):
            v_state = "Suppressed"
        elif rem_rec and rem_rec.get("verification_state"):
            v_state = str(rem_rec.get("verification_state"))
        else:
            v_state = "Unverified"
        ef["verification_status"] = v_state
        ef["remediation_details"] = build_smart_remediation(ef)
        verification_counts[v_state] = verification_counts.get(v_state, 0) + 1
        correlated_findings.append(ef)

    context_summary = summarize_scan_contexts(result)
    sev_counts = _compute_severity_counts(correlated_findings)
    conf_counts = _compute_confidence_counts(correlated_findings)
    status_counts = _compute_status_counts(correlated_findings)
    raw_fp_count = sum(1 for f in raw_findings if isinstance(f, dict) and is_finding_false_positive(f))

    is_project = bool(
        result.get("project_path") or result.get("input_type") == "project_archive"
    )
    file_name = (
        str(metadata.get("file_name") or "").strip()
        or os.path.basename(str(result.get("project_path") or result.get("apk_path") or ""))
        or str(metadata.get("package_name") or "Unknown")
    )
    app_name = (
        str(metadata.get("app_name") or "").strip()
        or str(metadata.get("package_name") or "").strip()
        or file_name
    )
    file_type = "Project Archive (ZIP)" if is_project else "Android APK (.apk)"
    scan_mode = str(result.get("scan_mode") or metadata.get("scan_mode") or "Standard Scan")
    raw_sha = str(result.get("sha256") or metadata.get("sha256") or "").strip()
    sha256_display = raw_sha if raw_sha and raw_sha != "—" else "Not calculated"
    scan_ts = str(
        result.get("timestamp")
        or metadata.get("timestamp")
        or datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    )
    try:
        duration = float(summary.get("scan_duration", 0.0) or 0.0)
    except (TypeError, ValueError):
        duration = 0.0

    top_risks = [
        g["primary"]
        for g in corr["groups"]
        if not is_finding_false_positive(g["primary"])
        and str(g["primary"].get("severity") or "") in ("Critical", "High")
    ][:5]

    return {
        "app_name": app_name,
        "file_name": file_name,
        "file_type": file_type,
        "package_name": str(metadata.get("package_name") or "—"),
        "version_name": str(metadata.get("version_name") or "—"),
        "version_code": str(metadata.get("version_code") or "—"),
        "min_sdk": str(metadata.get("min_sdk") or "—"),
        "target_sdk": str(metadata.get("target_sdk") or "—"),
        "sha256": sha256_display,
        "scan_mode": scan_mode,
        "scan_timestamp": scan_ts,
        "scan_duration": round(duration, 3),
        "analyzer_version": str(metadata.get("analyzer_version") or ANALYZER_VERSION),
        "rule_version": str(metadata.get("rule_version") or RULE_VERSION),
        "app_version": APP_VERSION,
        "generated_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "generated_iso": datetime.datetime.now().isoformat(timespec="seconds"),
        "total_raw_findings": len(raw_findings),
        "raw_false_positive_count": raw_fp_count,
        "findings": correlated_findings,
        "correlation": corr,
        "severity_counts": sev_counts,
        "confidence_counts": conf_counts,
        "status_counts": status_counts,
        "verification_counts": verification_counts,
        "context_summary": context_summary,
        "top_risks": top_risks,
        "is_project": is_project,
    }


def _finding_status_label(finding: dict) -> str:
    if is_finding_false_positive(finding):
        return "False Positive"
    status = str(finding.get("status") or "Potential").strip()
    return status or "Potential"


# ---------------------------------------------------------------------------
# 1. Standalone HTML Report
# ---------------------------------------------------------------------------

def render_html_report(result: dict, config: Optional[ReportConfig] = None) -> str:
    """Generate a self-contained, offline, XSS-safe enterprise HTML5 security report."""
    cfg = config or ReportConfig(format="html")
    ctx = _extract_report_context(result, cfg)
    findings = ctx["findings"]
    corr = ctx["correlation"]
    sev_counts = ctx["severity_counts"]
    conf_counts = ctx["confidence_counts"]
    status_counts = ctx["status_counts"]
    total = len(findings)
    esc = html.escape

    sev_badges_html = ""
    for sev in SEVERITIES:
        cnt = sev_counts[sev]
        pct = int(round((cnt / total) * 100)) if total else 0
        sev_badges_html += (
            f'<div class="sev-card sev-{esc(sev.lower())}">'
            f'<div class="sev-label">{esc(sev)}</div>'
            f'<div class="sev-val">{cnt}</div>'
            f'<div class="bar"><span style="width:{pct}%"></span></div>'
            f"</div>"
        )

    meta_section = ""
    if cfg.include_metadata:
        meta_rows = [
            ("Project / App", ctx["app_name"]),
            ("File Name", ctx["file_name"]),
            ("File Type", ctx["file_type"]),
            ("Package", ctx["package_name"]),
            ("Scan Mode", ctx["scan_mode"]),
            ("Scan Date", ctx["scan_timestamp"]),
            ("Scan Duration", f"{ctx['scan_duration']:.2f}s"),
            ("SHA-256", ctx["sha256"]),
            ("Analyzer / Rule Version", f"APK Hunter v{ctx['app_version']} (Analyzer {ctx['analyzer_version']} / Rules {ctx['rule_version']})"),
            ("Generated At", ctx["generated_at"]),
        ]
        meta_cells = "".join(
            f"<tr><th>{esc(k)}</th><td class='mono'>{esc(v)}</td></tr>"
            for k, v in meta_rows
        )
        meta_section = f"""
        <section class="panel">
          <h2>Scan &amp; Report Metadata</h2>
          <table class="meta-table">{meta_cells}</table>
        </section>"""

    exec_section = ""
    if cfg.include_executive_summary:
        crit_high = sev_counts["Critical"] + sev_counts["High"]
        top_risks_html = ""
        if ctx["top_risks"]:
            risk_items = "".join(
                f"<li><span class='mono'>{esc(str(r.get('id', '')))}</span> "
                f"<strong>[{esc(str(r.get('severity', '')))} / {esc(str(r.get('confidence', '')))} Confidence]</strong> "
                f"{esc(str(r.get('title', '')))} "
                f"(<span class='mono'>{esc(str(r.get('affected_file', '')))}</span>)</li>"
                for r in ctx["top_risks"]
            )
            top_risks_html = f"<h3>Most Important Risks</h3><ul class='risk-list'>{risk_items}</ul>"

        summary_msg = (
            f"Static analysis of <strong>{esc(ctx['file_name'])}</strong> produced "
            f"<strong>{total}</strong> raw finding(s) across <strong>{corr['group_count']}</strong> "
            f"correlated issue group(s) (<strong>{corr['duplicate_count']}</strong> duplicate detection(s) across analyzers; "
            f"<strong>{crit_high}</strong> Critical/High)."
            if total
            else f"No security findings matched the selected criteria for <strong>{esc(ctx['file_name'])}</strong>."
        )
        exec_section = f"""
        <section class="panel">
          <h2>Executive Summary &amp; Risk Overview</h2>
          <p>{summary_msg}</p>
          <div class="stat-pills">
            <span class="pill">Raw Findings: <strong>{total}</strong></span>
            <span class="pill">Correlated Issue Groups: <strong>{corr['group_count']}</strong></span>
            <span class="pill">Duplicate Detections: <strong>{corr['duplicate_count']}</strong></span>
            <span class="pill">Confirmed: <strong>{status_counts['Confirmed']}</strong></span>
            <span class="pill">Potential: <strong>{status_counts['Potential']}</strong></span>
            <span class="pill">False Positives (Total Scan): <strong>{ctx['raw_false_positive_count']}</strong></span>
            <span class="pill">Confidence (H/M/L): <strong>{conf_counts['High']}/{conf_counts['Medium']}/{conf_counts['Low']}</strong></span>
          </div>
          <div class="sev-grid">{sev_badges_html}</div>
          <p class="note"><strong>Risk Interpretation:</strong> <em>Severity</em> reflects potential security impact if reachable, whereas <em>Confidence</em> reflects static pattern/context certainty. <em>Potential</em> findings require human validation and do not automatically prove exploitability.</p>
          {top_risks_html}
        </section>"""

    if findings:
        grouped = {
            s: [f for f in findings if str(f.get("severity") or "Informational") == s]
            for s in SEVERITIES
        }
        sections_html = []
        for sev_group in SEVERITIES:
            group_list = grouped[sev_group]
            if not group_list:
                continue
            cards = []
            for f in group_list:
                fid = esc(str(f.get("id") or "—"))
                sev = esc(str(f.get("severity") or "Informational"))
                title = esc(str(f.get("title") or "Untitled Finding"))
                status = esc(_finding_status_label(f))
                conf = esc(str(f.get("confidence") or "Medium"))
                vstat = esc(str(f.get("verification_status") or "Unverified"))
                rule_id = esc(str(f.get("rule_id") or "—"))
                affected = esc(str(f.get("affected_file") or "Location not specified"))
                line_no = f.get("line_number")
                loc = f"{affected}:{esc(str(line_no))}" if line_no not in (None, "", 0) else affected
                desc = esc(redact_sensitive_text(f.get("description") or ""))
                simple_exp = esc(redact_sensitive_text(f.get("simple_explanation") or ""))
                why_matters = esc(redact_sensitive_text(f.get("why_it_matters") or ""))
                evidence = esc(redact_sensitive_text(f.get("evidence") or ""))
                impact = esc(redact_sensitive_text(f.get("impact") or ""))
                remediation = esc(redact_sensitive_text(f.get("remediation") or ""))
                analyzer = esc(str(f.get("analyzer") or "—"))
                ctx_lbl = esc(str(f.get("analysis_context_label") or ""))
                standards = ", ".join(esc(str(s)) for s in (f.get("security_standards") or []))
                risk_priority = esc(str(f.get("risk_priority") or ""))
                corr_gid = esc(str(f.get("correlation_group_id") or ""))
                corr_type = esc(str(f.get("correlation_type") or "independent"))
                rationale = esc(
                    f"{f.get('severity_rationale', '')} {f.get('confidence_rationale', '')}".strip()
                )

                refs = list(f.get("duplicate_references") or []) + list(f.get("related_references") or [])
                refs_html = ""
                if refs:
                    ref_str = ", ".join(
                        f"{esc(r['id'])} ({esc(r['rule_id'])}, {esc(r['relationship'])})"
                        for r in refs
                    )
                    refs_html = f'<p class="refs"><strong>Related Findings ({corr_gid} / {corr_type}):</strong> <span class="mono">{ref_str}</span></p>'

                beginner_html = ""
                if cfg.include_beginner_explanations and (simple_exp or why_matters):
                    beginner_html = (
                        f"{f'<p><strong>In Simple Terms:</strong> {simple_exp}</p>' if simple_exp else ''}"
                        f"{f'<p><strong>Why It Matters:</strong> {why_matters}</p>' if why_matters else ''}"
                    )

                tech_html = ""
                if cfg.include_technical_details:
                    tech_html = f"""
                    <div class="detail-grid">
                      <div><span class="lbl">Rule ID:</span> <span class="mono">{rule_id}</span></div>
                      <div><span class="lbl">Analyzer / Context:</span> {analyzer} ({ctx_lbl})</div>
                      <div><span class="lbl">Confidence:</span> {conf}</div>
                      <div><span class="lbl">Verification:</span> {vstat}</div>
                      <div><span class="lbl">Priority:</span> {risk_priority}</div>
                      <div><span class="lbl">Location:</span> <span class="mono">{loc}</span></div>
                      <div><span class="lbl">Correlation:</span> {corr_gid} ({corr_type})</div>
                      {f'<div><span class="lbl">Standards:</span> {standards}</div>' if standards else ''}
                    </div>
                    {f'<p><strong>Technical Explanation:</strong> {desc}</p>' if desc else ''}
                    {f'<p class="note">{rationale}</p>' if rationale else ''}
                    {f'<pre class="code-box">{evidence}</pre>' if evidence else ''}
                    {f'<p><strong>Potential Impact:</strong> {impact}</p>' if impact else ''}
                    {refs_html}"""

                rem_html = ""
                if cfg.include_remediation and remediation:
                    rem_det = f.get("remediation_details") or {}
                    steps_list = rem_det.get("steps") or []
                    steps_html = ""
                    if steps_list:
                        steps_html = "<ol>" + "".join(f"<li>{esc(redact_sensitive_text(st))}</li>" for st in steps_list[:4]) + "</ol>"
                    rem_html = (
                        f'<div class="rem"><strong>Recommended Remediation:</strong> {remediation}'
                        f'{steps_html}</div>'
                    )

                cards.append(f"""
                <article class="finding">
                  <header class="finding-hdr">
                    <span class="badge sev-{sev.lower()}">{sev}</span>
                    <span class="fid mono">{fid}</span>
                    <h3>{title}</h3>
                    <span class="status-pill">{status} | {conf} Conf. | {vstat}</span>
                  </header>
                  {beginner_html}
                  {tech_html}
                  {rem_html}
                </article>""")
            sections_html.append(f"<h3 class='sev-group-hdr'>{esc(sev_group)} ({len(group_list)})</h3>\n" + "\n".join(cards))
        findings_html = "\n".join(sections_html)
    else:
        findings_html = '<div class="empty">No findings to display for the selected filters.</div>'

    ctx_sum = ctx.get("context_summary") or {}
    ctx_disclaimers = "".join(
        f"<li><strong>Context Scope:</strong> {esc(d)}</li>"
        for d in (ctx_sum.get("disclaimers") or [])
    )
    ctx_limitations = "".join(
        f"<li>{esc(lim)}</li>"
        for lim in (ctx_sum.get("limitations") or [])
    )
    ctx_unsupported = "".join(
        f"<li>{esc(u)}</li>"
        for u in (ctx_sum.get("unsupported_checks") or [])
    )
    methodology_html = f"""
    <section class="panel">
      <h2>Methodology &amp; Limitations</h2>
      <ul class="meth-list">
        <li><strong>Static Analysis Scope:</strong> APK Hunter inspects Android manifest metadata, permissions, decompiled/source files, and backend/configuration files using deterministic pattern and structural rules.</li>
        <li><strong>No Dynamic Execution:</strong> APK Hunter never executes, installs, or launches uploaded APKs or source code, and performs no network requests against analyzed endpoints.</li>
        <li><strong>Human Validation Required:</strong> Static findings marked <em>Potential</em> indicate code or configuration patterns that require human review in context and do not automatically prove exploitability.</li>
        {ctx_disclaimers}
        {ctx_limitations}
      </ul>
      {f'<h3>Unsupported Checks in This Context</h3><ul class="meth-list">{ctx_unsupported}</ul>' if ctx_unsupported else ''}
    </section>"""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>APK Hunter Report — {esc(ctx['app_name'])}</title>
<style>
  :root {{
    --bg: #0f1113; --panel: #151819; --card: #1c2023; --border: #272c30;
    --text: #e7e9eb; --muted: #8a929a; --accent: #c9a227;
    --red: #e5534b; --amber: #d29922; --green: #3fb950;
  }}
  @media print {{
    :root {{
      --bg: #ffffff; --panel: #ffffff; --card: #f7f8fa; --border: #d0d7de;
      --text: #1f2328; --muted: #57606a; --accent: #9a6700;
    }}
    body {{ background: #fff; color: #1f2328; }}
    .finding {{ break-inside: avoid; }}
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: var(--bg); color: var(--text); line-height: 1.5; padding: 24px;
  }}
  .wrap {{ max-width: 1120px; margin: 0 auto; }}
  .hero {{
    border-bottom: 2px solid var(--accent); padding-bottom: 14px; margin-bottom: 20px;
    display: flex; justify-content: space-between; align-items: baseline; flex-wrap: wrap; gap: 12px;
  }}
  .hero h1 {{ margin: 0; font-size: 24px; }}
  .hero .sub {{ color: var(--muted); font-size: 13px; }}
  .panel {{
    background: var(--panel); border: 1px solid var(--border); border-radius: 8px;
    padding: 18px; margin-bottom: 18px;
  }}
  h2 {{ margin: 0 0 12px; font-size: 17px; color: var(--accent); }}
  h3 {{ margin: 12px 0 6px; font-size: 14px; }}
  .meta-table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  .meta-table th {{ text-align: left; color: var(--muted); width: 190px; padding: 5px 8px; }}
  .meta-table td {{ padding: 5px 8px; border-bottom: 1px solid var(--border); word-break: break-all; }}
  .stat-pills {{ display: flex; flex-wrap: wrap; gap: 8px; margin: 10px 0 12px; }}
  .pill {{
    background: var(--card); border: 1px solid var(--border); border-radius: 4px;
    padding: 4px 10px; font-size: 12px;
  }}
  .sev-grid {{
    display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 10px; margin-top: 12px;
  }}
  .sev-card {{
    background: var(--card); border: 1px solid var(--border); border-radius: 6px; padding: 10px 12px;
  }}
  .sev-label {{ font-size: 12px; color: var(--muted); }}
  .sev-val {{ font-size: 22px; font-weight: 700; margin: 2px 0 6px; }}
  .bar {{ height: 5px; background: var(--border); border-radius: 3px; overflow: hidden; }}
  .bar span {{ display: block; height: 100%; background: var(--accent); }}
  .sev-critical .sev-val, .sev-high .sev-val {{ color: var(--red); }}
  .sev-medium .sev-val {{ color: var(--amber); }}
  .note {{ font-size: 12px; color: var(--muted); margin: 8px 0; }}
  .risk-list, .meth-list {{ margin: 6px 0 0; padding-left: 20px; font-size: 13px; }}
  .finding {{
    background: var(--card); border: 1px solid var(--border); border-radius: 6px;
    padding: 14px; margin-bottom: 12px;
  }}
  .finding-hdr {{ display: flex; align-items: center; gap: 10px; flex-wrap: wrap; margin-bottom: 8px; }}
  .finding-hdr h3 {{ margin: 0; font-size: 15px; flex: 1; }}
  .badge {{
    font-size: 11px; font-weight: 700; padding: 2px 8px; border-radius: 4px;
    border: 1px solid var(--border); text-transform: uppercase;
  }}
  .badge.sev-critical, .badge.sev-high {{ color: var(--red); border-color: var(--red); }}
  .badge.sev-medium {{ color: var(--amber); border-color: var(--amber); }}
  .status-pill {{
    font-size: 11px; color: var(--muted); border: 1px solid var(--border);
    padding: 2px 8px; border-radius: 4px;
  }}
  .detail-grid {{
    display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 6px 14px; font-size: 13px; margin-bottom: 8px;
  }}
  .lbl {{ color: var(--muted); }}
  .mono {{ font-family: Consolas, "Courier New", monospace; font-size: 12px; }}
  .code-box {{
    background: var(--bg); border: 1px solid var(--border); border-radius: 4px;
    padding: 10px; overflow-x: auto; white-space: pre-wrap; word-break: break-word; font-size: 12px;
  }}
  .refs {{ font-size: 12px; color: var(--muted); margin: 6px 0; }}
  .rem {{ margin: 8px 0 0; padding: 8px 10px; border-left: 3px solid var(--green); background: var(--bg); }}
  .empty {{ color: var(--muted); padding: 16px; text-align: center; }}
  footer {{ color: var(--muted); font-size: 12px; text-align: center; margin-top: 20px; }}
</style>
</head>
<body>
<div class="wrap">
  <header class="hero">
    <h1>APK Hunter — Security Analysis Report</h1>
    <div class="sub">{esc(ctx['app_name'])} | {esc(ctx['scan_mode'])} | {esc(ctx['scan_timestamp'])}</div>
  </header>
  {meta_section}
  {exec_section}
  <section class="panel">
    <h2>Detailed Findings ({total} raw / {corr['group_count']} issue group(s))</h2>
    {findings_html}
  </section>
  {methodology_html}
  <footer>APK Hunter v{esc(ctx['app_version'])} | Generated {esc(ctx['generated_at'])} | Generated offline by APK Hunter</footer>
</div>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# 2. Structured JSON Export
# ---------------------------------------------------------------------------

def render_json_report(result: dict, config: Optional[ReportConfig] = None) -> str:
    """Serialize findings, correlation, and scan metadata into a stable UTF-8 JSON schema."""
    cfg = config or ReportConfig(format="json")
    ctx = _extract_report_context(result, cfg)
    corr = ctx["correlation"]

    serialized_findings: List[Dict[str, Any]] = []
    for f in ctx["findings"]:
        prio = score_finding(f)
        item: Dict[str, Any] = {
            "id": str(f.get("id") or ""),
            "rule_id": str(f.get("rule_id") or ""),
            "severity": str(f.get("severity") or "Informational"),
            "title": str(f.get("title") or ""),
            "status": _finding_status_label(f),
            "false_positive": is_finding_false_positive(f),
            "confidence": str(f.get("confidence") or "Medium"),
            "proof_level": str(f.get("proof_level") or ""),
            "affected_file": str(f.get("affected_file") or ""),
            "line_number": f.get("line_number"),
            "analyzer": str(f.get("analyzer") or ""),
            "analysis_context": str(f.get("analysis_context") or ""),
            "verification_status": str(f.get("verification_status") or "Unverified"),
            "security_standards": list(f.get("security_standards") or []),
            "risk_priority": str(f.get("risk_priority") or ""),
            "priority_score": prio["priority_score"],
            "priority_category": prio["priority_category"],
            "correlation_group_id": str(f.get("correlation_group_id") or ""),
            "correlation_type": str(f.get("correlation_type") or "independent"),
            "is_primary_in_group": bool(f.get("is_primary_in_group", True)),
            "related_findings": list(f.get("duplicate_references") or []) + list(f.get("related_references") or []),
        }
        if cfg.include_beginner_explanations:
            item["simple_explanation"] = redact_sensitive_text(f.get("simple_explanation") or "")
            item["why_it_matters"] = redact_sensitive_text(f.get("why_it_matters") or "")
        if cfg.include_technical_details:
            item["description"] = redact_sensitive_text(f.get("description") or "")
            item["evidence"] = redact_sensitive_text(f.get("evidence") or "")
            item["impact"] = redact_sensitive_text(f.get("impact") or "")
        if cfg.include_remediation:
            item["remediation"] = redact_sensitive_text(f.get("remediation") or "")
            rem_det = f.get("remediation_details") or {}
            item["remediation_guidance"] = {
                "root_cause": redact_sensitive_text(rem_det.get("root_cause") or ""),
                "steps": [redact_sensitive_text(s) for s in (rem_det.get("steps") or [])],
                "how_to_validate": [redact_sensitive_text(v) for v in (rem_det.get("how_to_validate") or [])],
            }
        serialized_findings.append(item)

    payload: Dict[str, Any] = {
        "schema_version": "1.1.0",
        "generated_at": ctx["generated_iso"],
        "project_identity": (
            f"apk:{ctx['package_name'].lower()}"
            if not ctx["is_project"] and ctx["package_name"] != "—"
            else f"project:{ctx['file_name'].lower()}"
        ),
        "correlation": {
            "raw_findings": corr["raw_count"],
            "correlated_issue_groups": corr["group_count"],
            "duplicate_detections": corr["duplicate_count"],
        },
        "findings": serialized_findings,
    }
    if cfg.include_metadata:
        payload["scan_metadata"] = {
            "app_name": ctx["app_name"],
            "file_name": ctx["file_name"],
            "file_type": ctx["file_type"],
            "package_name": ctx["package_name"],
            "version_name": ctx["version_name"],
            "version_code": ctx["version_code"],
            "min_sdk": ctx["min_sdk"],
            "target_sdk": ctx["target_sdk"],
            "sha256": ctx["sha256"],
            "scan_mode": ctx["scan_mode"],
            "scan_timestamp": ctx["scan_timestamp"],
            "scan_duration": ctx["scan_duration"],
            "app_version": ctx["app_version"],
            "analyzer_version": ctx["analyzer_version"],
            "rule_version": ctx["rule_version"],
        }
    if cfg.include_executive_summary:
        payload["summary"] = {
            "total_findings": len(serialized_findings),
            "correlated_issue_groups": corr["group_count"],
            "duplicate_detections": corr["duplicate_count"],
            "severity_counts": ctx["severity_counts"],
            "confidence_counts": ctx["confidence_counts"],
            "status_counts": ctx["status_counts"],
            "verification_counts": ctx["verification_counts"],
            "remaining_risks_count": sum(
                1 for f in serialized_findings
                if not f.get("false_positive") and f.get("verification_status") != "Verified Fixed"
            ),
            "false_positive_count": ctx["raw_false_positive_count"],
        }
    payload["analysis_limitations"] = ctx["context_summary"]

    return json.dumps(payload, indent=2, ensure_ascii=False)


# ---------------------------------------------------------------------------
# 3. SARIF 2.1.0 Export
# ---------------------------------------------------------------------------

def render_sarif_report(result: dict, config: Optional[ReportConfig] = None) -> str:
    """Generate a standards-compliant SARIF 2.1.0 JSON document."""
    cfg = config or ReportConfig(format="sarif")
    ctx = _extract_report_context(result, cfg)

    rules_by_id: Dict[str, Dict[str, Any]] = {}
    sarif_results: List[Dict[str, Any]] = []

    for f in ctx["findings"]:
        rule_id = str(f.get("rule_id") or f.get("id") or "APKHUNTER-RULE")
        sev = str(f.get("severity") or "Informational").strip()
        level = _SARIF_LEVEL_MAP.get(sev, "note")
        title = str(f.get("title") or rule_id)
        desc = redact_sensitive_text(f.get("description") or title)
        remediation = redact_sensitive_text(f.get("remediation") or "")

        if rule_id not in rules_by_id:
            rule_obj: Dict[str, Any] = {
                "id": rule_id,
                "name": title,
                "shortDescription": {"text": title},
                "fullDescription": {"text": desc},
                "defaultConfiguration": {"level": level},
            }
            if cfg.include_remediation and remediation:
                rule_obj["help"] = {"text": remediation}
            rules_by_id[rule_id] = rule_obj

        res_obj: Dict[str, Any] = {
            "ruleId": rule_id,
            "level": level,
            "message": {
                "text": redact_sensitive_text(
                    f.get("evidence") or f.get("description") or title
                )
            },
            "properties": {
                "findingId": str(f.get("id") or ""),
                "severity": sev,
                "status": _finding_status_label(f),
                "confidence": str(f.get("confidence") or "Medium"),
                "proofLevel": str(f.get("proof_level") or ""),
                "analyzer": str(f.get("analyzer") or ""),
                "correlationGroupId": str(f.get("correlation_group_id") or ""),
                "correlationType": str(f.get("correlation_type") or "independent"),
                "riskPriority": str(f.get("risk_priority") or ""),
            },
        }
        if cfg.include_remediation and remediation:
            res_obj["properties"]["remediation"] = remediation

        affected_file = str(f.get("affected_file") or "").strip()
        if affected_file:
            phys: Dict[str, Any] = {
                "artifactLocation": {"uri": affected_file.replace("\\", "/")}
            }
            line_no = f.get("line_number")
            if isinstance(line_no, int) and line_no >= 1:
                phys["region"] = {"startLine": line_no}
            res_obj["locations"] = [{"physicalLocation": phys}]

        # Add cross-file references as relatedLocations (SARIF 2.1.0)
        cross_refs = f.get("cross_file_references", [])
        if cross_refs:
            related_locations = []
            for ref in cross_refs:
                ref_file = str(ref.get("affected_file") or "").strip()
                if not ref_file:
                    continue
                rel_phys: Dict[str, Any] = {
                    "artifactLocation": {"uri": ref_file.replace("\\", "/")}
                }
                ref_line = ref.get("line_number")
                if isinstance(ref_line, int) and ref_line >= 1:
                    rel_phys["region"] = {"startLine": ref_line}
                related_locations.append({
                    "physicalLocation": rel_phys,
                    "message": {
                        "text": redact_sensitive_text(
                            f"Related finding: {ref.get('rule_id', '')} in {ref_file} "
                            f"(domain: {ref.get('domain', '')})"
                        )
                    },
                    "properties": {
                        "relatedFindingId": str(ref.get("id") or ""),
                        "relatedRuleId": str(ref.get("rule_id") or ""),
                        "relationship": str(ref.get("relationship") or "cross_file"),
                        "domain": str(ref.get("domain") or ""),
                    }
                })
            if related_locations:
                res_obj["relatedLocations"] = related_locations
                # Also include summary in properties for tools that don't support relatedLocations
                res_obj["properties"]["crossFileReferences"] = [
                    {
                        "id": str(ref.get("id") or ""),
                        "rule_id": str(ref.get("rule_id") or ""),
                        "affected_file": str(ref.get("affected_file") or ""),
                        "domain": str(ref.get("domain") or ""),
                        "relationship": str(ref.get("relationship") or "cross_file"),
                    }
                    for ref in cross_refs
                    if str(ref.get("affected_file") or "").strip()
                ]

        sarif_results.append(res_obj)

    sarif_doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "APK Hunter",
                        "version": "1.0.0",
                        "informationUri": "https://github.com/apk-hunter",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2, ensure_ascii=False)


# ---------------------------------------------------------------------------
# 4. CSV Export (with formula-injection protection & redaction)
# ---------------------------------------------------------------------------

def render_csv_report(result: dict, config: Optional[ReportConfig] = None) -> str:
    """Generate UTF-8 BOM CSV with formula-injection protection."""
    cfg = config or ReportConfig(format="csv")
    ctx = _extract_report_context(result, cfg)

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "Finding ID", "Rule ID", "Severity", "Title", "Description",
        "Affected File", "Line Number", "Confidence", "Status",
        "Correlation Group", "Correlation Type", "Risk Priority",
        "Evidence", "Impact", "Remediation", "Analyzer",
    ])
    for f in ctx["findings"]:
        writer.writerow([
            escape_csv_cell(f.get("id", "")),
            escape_csv_cell(f.get("rule_id", "")),
            escape_csv_cell(f.get("severity", "")),
            escape_csv_cell(f.get("title", "")),
            escape_csv_cell(redact_sensitive_text(f.get("description", "")) if cfg.include_technical_details else ""),
            escape_csv_cell(f.get("affected_file", "")),
            escape_csv_cell("" if f.get("line_number") is None else f.get("line_number")),
            escape_csv_cell(f.get("confidence", "")),
            escape_csv_cell(_finding_status_label(f)),
            escape_csv_cell(f.get("correlation_group_id", "")),
            escape_csv_cell(f.get("correlation_type", "independent")),
            escape_csv_cell(f.get("risk_priority", "")),
            escape_csv_cell(redact_sensitive_text(f.get("evidence", "")) if cfg.include_technical_details else ""),
            escape_csv_cell(redact_sensitive_text(f.get("impact", "")) if cfg.include_technical_details else ""),
            escape_csv_cell(redact_sensitive_text(f.get("remediation", "")) if cfg.include_remediation else ""),
            escape_csv_cell(f.get("analyzer", "")),
        ])
    return "\ufeff" + buf.getvalue()


# ---------------------------------------------------------------------------
# 5. Professional PDF Report (ReportLab)
# ---------------------------------------------------------------------------

def write_pdf_report(
    result: dict,
    path: str | Path,
    config: Optional[ReportConfig] = None,
    progress_callback: Optional[Callable[[int], None]] = None,
    cancel_check: Optional[Callable[[], bool]] = None,
) -> None:
    """Build a multi-page ReportLab PDF report and write it atomically."""
    from reportlab.graphics.charts.barcharts import HorizontalBarChart
    from reportlab.graphics.shapes import Drawing
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import cm
    from reportlab.platypus import (
        PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle,
    )

    cfg = config or ReportConfig(format="pdf")
    ctx = _extract_report_context(result, cfg, cancel_check=cancel_check)
    findings = ctx["findings"]
    corr = ctx["correlation"]
    sev_counts = ctx["severity_counts"]
    conf_counts = ctx["confidence_counts"]
    status_counts = ctx["status_counts"]

    if cancel_check and cancel_check():
        raise RuntimeError("Report export cancelled.")
    if progress_callback:
        progress_callback(15)

    target_pdf = Path(path)
    target_pdf.parent.mkdir(parents=True, exist_ok=True)
    tmp_pdf = _unique_temp_path(target_pdf)
    doc = SimpleDocTemplate(
        str(tmp_pdf),
        pagesize=A4,
        rightMargin=1.8 * cm,
        leftMargin=1.8 * cm,
        topMargin=1.8 * cm,
        bottomMargin=2.0 * cm,
        title=f"APK Hunter Report - {ctx['app_name']}",
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ReportTitle", parent=styles["Heading1"], fontSize=20, spaceAfter=6,
        textColor=colors.HexColor("#1F2328"),
    )
    h2_style = ParagraphStyle(
        "SectionH2", parent=styles["Heading2"], fontSize=13, spaceBefore=8, spaceAfter=6,
        textColor=colors.HexColor("#9A6700"),
    )
    body_style = ParagraphStyle(
        "BodyWrap", parent=styles["Normal"], fontSize=8.5, leading=11, wordWrap="CJK",
    )
    mono_style = ParagraphStyle(
        "MonoWrap", parent=styles["Normal"], fontName="Courier", fontSize=7.5,
        leading=10, wordWrap="CJK",
    )

    def _p(text: Any, style=body_style) -> Paragraph:
        return Paragraph(xml_escape(str(text or "")).replace("\n", "<br/>"), style)

    story: List[Any] = []

    # Cover / Header Section
    story.append(Paragraph("APK Hunter — Security Analysis Report", title_style))
    story.append(_p(f"Project / Target: {ctx['app_name']} ({ctx['file_name']})"))
    story.append(_p(f"Scan Date: {ctx['scan_timestamp']} | Scan Mode: {ctx['scan_mode']}"))
    story.append(_p(f"SHA-256: {ctx['sha256']}", mono_style))
    story.append(Spacer(1, 0.4 * cm))

    # Scan Metadata
    if cfg.include_metadata:
        story.append(Paragraph("Scan Metadata", h2_style))
        meta_rows = [
            ["Package / Project", _p(ctx["package_name"])],
            ["File Type", _p(ctx["file_type"])],
            ["Version", _p(f"{ctx['version_name']} ({ctx['version_code']})")],
            ["SDK", _p(f"Min {ctx['min_sdk']} / Target {ctx['target_sdk']}")],
            ["SHA-256", _p(ctx["sha256"], mono_style)],
            ["Scan Mode", _p(ctx["scan_mode"])],
            ["Scan Date", _p(ctx["scan_timestamp"])],
            ["Duration", _p(f"{ctx['scan_duration']:.2f}s")],
            ["Analyzer / Rules", _p(f"APK Hunter v{ctx['app_version']} (Analyzer {ctx['analyzer_version']} / Rules {ctx['rule_version']})")],
        ]
        mt = Table(meta_rows, colWidths=[3.8 * cm, 13.6 * cm])
        mt.setStyle(TableStyle([
            ("FONTSIZE", (0, 0), (-1, -1), 8.5),
            ("TEXTCOLOR", (0, 0), (0, -1), colors.HexColor("#57606A")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ]))
        story.append(mt)
        story.append(Spacer(1, 0.4 * cm))

    # Executive Summary + Severity Chart
    if cfg.include_executive_summary:
        story.append(Paragraph("Executive Summary & Risk Overview", h2_style))
        story.append(_p(
            f"Raw findings: {len(findings)} | Correlated issue groups: {corr['group_count']} | "
            f"Duplicate detections: {corr['duplicate_count']} | "
            f"Confirmed: {status_counts['Confirmed']} | Potential: {status_counts['Potential']} | "
            f"False Positives (scan total): {ctx['raw_false_positive_count']}."
        ))
        story.append(_p(
            f"Severity distribution — Critical: {sev_counts['Critical']}, High: {sev_counts['High']}, "
            f"Medium: {sev_counts['Medium']}, Low: {sev_counts['Low']}, "
            f"Informational: {sev_counts['Informational']}."
        ))
        story.append(_p(
            f"Confidence distribution — High: {conf_counts['High']}, Medium: {conf_counts['Medium']}, "
            f"Low: {conf_counts['Low']}. Severity represents potential impact; Confidence represents detection certainty."
        ))
        if ctx["top_risks"]:
            top_txt = "; ".join(
                f"{r.get('id', '')} [{r.get('severity', '')}/{r.get('confidence', '')}] {r.get('title', '')}"
                for r in ctx["top_risks"]
            )
            story.append(_p(f"<b>Most Important Risks:</b> {xml_escape(top_txt)}"))
        story.append(Spacer(1, 0.25 * cm))

        drawing = Drawing(420, 120)
        chart = HorizontalBarChart()
        chart.x = 85
        chart.y = 15
        chart.height = 90
        chart.width = 300
        ordered_sevs = list(reversed(SEVERITIES))
        chart.data = [[sev_counts[s] for s in ordered_sevs]]
        chart.categoryAxis.categoryNames = ordered_sevs
        chart.valueAxis.valueMin = 0
        chart.valueAxis.valueMax = max(1, max(sev_counts.values()))
        chart.bars[0].fillColor = colors.HexColor("#C9A227")
        drawing.add(chart)
        story.append(drawing)
        story.append(Spacer(1, 0.3 * cm))

    if progress_callback:
        progress_callback(45)

    # Findings Grouped by Severity (batched table rows to bound ReportLab RAM)
    if findings:
        story.append(Paragraph("Findings Overview", h2_style))
        pdf_batch_size = 200
        for start_i in range(0, len(findings), pdf_batch_size):
            batch_rows = findings[start_i: start_i + pdf_batch_size]
            tbl_data: List[List[Any]] = [["ID", "Severity", "Finding", "Affected File", "Status"]]
            for f in batch_rows:
                tbl_data.append([
                    _p(f.get("id", ""), mono_style),
                    _p(f.get("severity", "")),
                    _p(f.get("title", "")),
                    _p(f.get("affected_file", ""), mono_style),
                    _p(_finding_status_label(f)),
                ])
            ft = Table(
                tbl_data,
                colWidths=[2.4 * cm, 2.2 * cm, 6.4 * cm, 4.2 * cm, 2.2 * cm],
                repeatRows=1,
            )
            ft.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#272C30")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F6F8FA")]),
                ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#D0D7DE")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]))
            story.append(ft)
        story.append(PageBreak())

        story.append(Paragraph("Detailed Findings by Severity", h2_style))
        grouped = {s: [f for f in findings if str(f.get("severity") or "Informational") == s] for s in SEVERITIES}
        for idx_sev, sev in enumerate(SEVERITIES):
            group_list = grouped[sev]
            if not group_list:
                continue
            story.append(Paragraph(f"{sev} ({len(group_list)})", h2_style))
            for f in group_list:
                story.append(_p(f"<b>{xml_escape(str(f.get('id', '')))} — {xml_escape(str(f.get('title', '')))}</b>"))
                rows: List[List[Any]] = [
                    ["Validation / Confidence", _p(f"{_finding_status_label(f)} / {f.get('confidence', 'Medium')} ({f.get('risk_priority', '')})")],
                    ["Rule / Analyzer", _p(f"{f.get('rule_id', '—')} / {f.get('analyzer', '—')}")],
                    ["Affected File", _p(f.get("affected_file", "Location not specified"), mono_style)],
                    ["Correlation", _p(f"{f.get('correlation_group_id', '')} ({f.get('correlation_type', 'independent')})")],
                ]
                refs = list(f.get("duplicate_references") or []) + list(f.get("related_references") or [])
                if refs:
                    rows.append(["Related Findings", _p(", ".join(f"{r['id']} ({r['rule_id']}, {r['relationship']})" for r in refs), mono_style)])
                if cfg.include_beginner_explanations:
                    rows.append(["Simple Explanation", _p(redact_sensitive_text(f.get("simple_explanation", "")))])
                    rows.append(["Why It Matters", _p(redact_sensitive_text(f.get("why_it_matters", "")))])
                if cfg.include_technical_details:
                    rows.append(["Description", _p(redact_sensitive_text(f.get("description", "")))])
                    rows.append(["Evidence", _p(redact_sensitive_text(f.get("evidence", "")), mono_style)])
                    rows.append(["Impact", _p(redact_sensitive_text(f.get("impact", "")))])
                if cfg.include_remediation:
                    rows.append(["Remediation", _p(redact_sensitive_text(f.get("remediation", "")))])
                rows.append(["Verification Status", _p(f.get("verification_status", "Unverified"))])

                dt = Table(rows, colWidths=[3.4 * cm, 14.0 * cm])
                dt.setStyle(TableStyle([
                    ("TEXTCOLOR", (0, 0), (0, -1), colors.HexColor("#57606A")),
                    ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#E1E4E8")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("TOPPADDING", (0, 0), (-1, -1), 3),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                ]))
                story.append(dt)
                story.append(Spacer(1, 0.3 * cm))
            if progress_callback:
                progress_callback(45 + int((idx_sev + 1) * 9))
    else:
        story.append(Paragraph("Security Findings", h2_style))
        story.append(_p("No security findings were detected for the selected criteria."))

    story.append(Spacer(1, 0.4 * cm))
    story.append(Paragraph("Analysis Scope, Context Limitations & Remaining Risks", h2_style))
    ctx_sum = ctx.get("context_summary") or {}
    story.append(_p(
        "APK Hunter performs static analysis across Android manifests, permissions, source code, and backend configurations. "
        "It never executes, installs, or launches uploaded APKs or source code, and makes no network requests to analyzed targets. "
        "Potential findings indicate static patterns requiring human validation and do not automatically prove exploitability."
    ))
    for d in (ctx_sum.get("disclaimers") or []):
        story.append(_p(f"• {d}"))
    for u in (ctx_sum.get("unsupported_checks") or []):
        story.append(_p(f"• Unsupported check: {u}"))

    def _draw_footer(canvas, doc_obj):
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#57606A"))
        canvas.drawString(
            1.8 * cm, 1.1 * cm,
            f"APK Hunter v{ctx['app_version']} | {ctx['generated_at']} | Generated offline by APK Hunter"
        )
        canvas.drawRightString(A4[0] - 1.8 * cm, 1.1 * cm, f"Page {doc_obj.page}")
        canvas.restoreState()

    try:
        if cancel_check and cancel_check():
            raise RuntimeError("Report export cancelled.")
        doc.build(story, onFirstPage=_draw_footer, onLaterPages=_draw_footer)
        if cancel_check and cancel_check():
            raise RuntimeError("Report export cancelled.")
        if progress_callback:
            progress_callback(90)
        os.replace(tmp_pdf, target_pdf)
    except Exception:
        try:
            if tmp_pdf.exists():
                tmp_pdf.unlink()
        except OSError:
            pass
        raise
    if progress_callback:
        progress_callback(100)


# ---------------------------------------------------------------------------
# Streaming large-dataset writers (O(1) RAM overhead for JSON / CSV / SARIF)
# ---------------------------------------------------------------------------

def _iter_result_findings(result: dict, cfg: ReportConfig):
    """Yield filtered findings from DB stream (when available and result sparse) or in-memory list."""
    raw = result.get("findings") or []
    db_scan_id = result.get("db_scan_id")
    allowed = [s for s in SEVERITIES if s in (cfg.severities or set(SEVERITIES))]
    if not raw and db_scan_id:
        from app.core.findings_db import iter_findings_stream

        for item in iter_findings_stream(
            str(db_scan_id),
            severities=allowed,
            include_false_positives=cfg.include_false_positives,
        ):
            yield enrich_finding(copy.deepcopy(item))
        return

    allowed_lower = {s.lower() for s in allowed}
    for f in raw:
        if not isinstance(f, dict):
            continue
        sev = str(f.get("severity") or "Informational").strip()
        if sev.lower() not in allowed_lower:
            continue
        if not cfg.include_false_positives and is_finding_false_positive(f):
            continue
        yield enrich_finding(copy.deepcopy(f))


def _serialize_finding_json_item(f: dict, cfg: ReportConfig) -> Dict[str, Any]:
    prio = score_finding(f)
    item: Dict[str, Any] = {
        "id": str(f.get("id") or ""),
        "rule_id": str(f.get("rule_id") or ""),
        "severity": str(f.get("severity") or "Informational"),
        "title": str(f.get("title") or ""),
        "status": _finding_status_label(f),
        "false_positive": is_finding_false_positive(f),
        "confidence": str(f.get("confidence") or "Medium"),
        "proof_level": str(f.get("proof_level") or ""),
        "affected_file": str(f.get("affected_file") or ""),
        "line_number": f.get("line_number"),
        "analyzer": str(f.get("analyzer") or ""),
        "analysis_context": str(f.get("analysis_context") or ""),
        "verification_status": str(f.get("verification_status") or "Unverified"),
        "security_standards": list(f.get("security_standards") or []),
        "risk_priority": str(f.get("risk_priority") or ""),
        "priority_score": prio["priority_score"],
        "priority_category": prio["priority_category"],
        "correlation_group_id": str(f.get("correlation_group_id") or ""),
        "correlation_type": str(f.get("correlation_type") or "independent"),
        "is_primary_in_group": bool(f.get("is_primary_in_group", True)),
        "related_findings": list(f.get("duplicate_references") or []) + list(f.get("related_references") or []),
    }
    if cfg.include_beginner_explanations:
        item["simple_explanation"] = redact_sensitive_text(f.get("simple_explanation") or "")
        item["why_it_matters"] = redact_sensitive_text(f.get("why_it_matters") or "")
    if cfg.include_technical_details:
        item["description"] = redact_sensitive_text(f.get("description") or "")
        item["evidence"] = redact_sensitive_text(f.get("evidence") or "")
        item["impact"] = redact_sensitive_text(f.get("impact") or "")
    if cfg.include_remediation:
        item["remediation"] = redact_sensitive_text(f.get("remediation") or "")
        rem_det = f.get("remediation_details") or {}
        item["remediation_guidance"] = {
            "root_cause": redact_sensitive_text(rem_det.get("root_cause") or ""),
            "steps": [redact_sensitive_text(s) for s in (rem_det.get("steps") or [])],
            "how_to_validate": [redact_sensitive_text(v) for v in (rem_det.get("how_to_validate") or [])],
        }
    return item


def write_streaming_csv_report(
    result: dict,
    target: Path,
    cfg: ReportConfig,
    progress_callback: Optional[Callable[[int], None]] = None,
    cancel_check: Optional[Callable[[], bool]] = None,
) -> Path:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = _unique_temp_path(target)
    total_hint = max(1, len(result.get("findings") or []) or int((result.get("summary") or {}).get("total_findings", 0) or 1))
    try:
        with open(tmp_path, "w", encoding="utf-8-sig", newline="") as fh:
            writer = csv.writer(fh)
            writer.writerow([
                "Finding ID", "Rule ID", "Severity", "Title", "Description",
                "Affected File", "Line Number", "Confidence", "Status",
                "Correlation Group", "Correlation Type", "Risk Priority",
                "Evidence", "Impact", "Remediation", "Analyzer",
            ])
            for idx, f in enumerate(_iter_result_findings(result, cfg), 1):
                if cancel_check and (idx & 0x3F) == 1 and cancel_check():
                    raise RuntimeError("Report export cancelled.")
                writer.writerow([
                    escape_csv_cell(f.get("id", "")),
                    escape_csv_cell(f.get("rule_id", "")),
                    escape_csv_cell(f.get("severity", "")),
                    escape_csv_cell(f.get("title", "")),
                    escape_csv_cell(redact_sensitive_text(f.get("description", "")) if cfg.include_technical_details else ""),
                    escape_csv_cell(f.get("affected_file", "")),
                    escape_csv_cell("" if f.get("line_number") is None else f.get("line_number")),
                    escape_csv_cell(f.get("confidence", "")),
                    escape_csv_cell(_finding_status_label(f)),
                    escape_csv_cell(f.get("correlation_group_id", "")),
                    escape_csv_cell(f.get("correlation_type", "independent")),
                    escape_csv_cell(f.get("risk_priority", "")),
                    escape_csv_cell(redact_sensitive_text(f.get("evidence", "")) if cfg.include_technical_details else ""),
                    escape_csv_cell(redact_sensitive_text(f.get("impact", "")) if cfg.include_technical_details else ""),
                    escape_csv_cell(redact_sensitive_text(f.get("remediation", "")) if cfg.include_remediation else ""),
                    escape_csv_cell(f.get("analyzer", "")),
                ])
                if progress_callback and idx % 500 == 0:
                    progress_callback(min(95, 10 + int((idx / total_hint) * 85)))
        if cancel_check and cancel_check():
            raise RuntimeError("Report export cancelled.")
        os.replace(tmp_path, target)
    except Exception:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        raise
    if progress_callback:
        progress_callback(100)
    return target


def write_streaming_json_report(
    result: dict,
    target: Path,
    cfg: ReportConfig,
    progress_callback: Optional[Callable[[int], None]] = None,
    cancel_check: Optional[Callable[[], bool]] = None,
) -> Path:
    from app.core.remediation import get_remediation_record

    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = _unique_temp_path(target)
    metadata = result.get("metadata") or {}
    summary = result.get("summary") or {}
    total_hint = max(1, len(result.get("findings") or []) or int(summary.get("total_findings", 0) or 1))
    file_name = (
        str(metadata.get("file_name") or "").strip()
        or os.path.basename(str(result.get("project_path") or result.get("apk_path") or ""))
        or str(metadata.get("package_name") or "Target")
    )
    pkg = str(metadata.get("package_name") or "—")
    is_proj = bool(result.get("project_path") or result.get("input_type") in ("project_archive", "project_directory"))
    sev_counts = {s: 0 for s in SEVERITIES}
    conf_counts = {c: 0 for c in CONFIDENCES}
    status_counts = {"Confirmed": 0, "Potential": 0, "False Positive": 0}
    verification_counts = {
        "Verified Fixed": 0,
        "User-Declared Fixed": 0,
        "Unverified": 0,
        "Suppressed": 0,
        "Regressed / Reopened": 0,
    }
    corr_keys: set[tuple[str, str, str]] = set()
    remaining_risks_count = 0
    raw_findings_list = result.get("findings") or []
    if not raw_findings_list and result.get("db_scan_id"):
        from app.core.findings_db import count_findings
        raw_fp_count = count_findings(str(result["db_scan_id"]), false_positive_only=True)
    else:
        raw_fp_count = sum(1 for f in raw_findings_list if isinstance(f, dict) and is_finding_false_positive(f))
    count = 0

    try:
        with open(tmp_path, "w", encoding="utf-8") as fh:
            header_meta = {
                "schema_version": "1.1.0",
                "generated_at": datetime.datetime.now().isoformat(timespec="seconds"),
                "project_identity": (
                    f"apk:{pkg.lower()}" if not is_proj and pkg != "—" else f"project:{file_name.lower()}"
                ),
            }
            fh.write("{\n")
            for k, v in header_meta.items():
                fh.write(f'  {json.dumps(k)}: {json.dumps(v, ensure_ascii=False)},\n')
            fh.write('  "findings": [\n')

            first = True
            for f in _iter_result_findings(result, cfg):
                count += 1
                if cancel_check and (count & 0x3F) == 1 and cancel_check():
                    raise RuntimeError("Report export cancelled.")
                sev = str(f.get("severity") or "Informational").strip()
                sev_counts[sev if sev in sev_counts else "Informational"] += 1
                conf = str(f.get("confidence") or "Medium").strip()
                conf_counts[conf if conf in conf_counts else "Medium"] += 1
                lbl = _finding_status_label(f)
                status_counts[lbl if lbl in status_counts else "Potential"] += 1
                fid = str(f.get("id") or "")
                rem_rec = get_remediation_record(fid) if fid else None
                is_fp = is_finding_false_positive(f)
                if is_fp:
                    v_state = "Suppressed"
                elif rem_rec and rem_rec.get("verification_state"):
                    v_state = str(rem_rec.get("verification_state"))
                else:
                    v_state = "Unverified"
                verification_counts[v_state] = verification_counts.get(v_state, 0) + 1
                f["verification_status"] = v_state
                f["remediation_details"] = build_smart_remediation(f)
                if not is_fp and v_state != "Verified Fixed":
                    remaining_risks_count += 1
                corr_keys.add((_concept_for_finding(f), _norm_file(f), _norm_line(f)))
                item = _serialize_finding_json_item(f, cfg)
                if not first:
                    fh.write(",\n")
                fh.write("    " + json.dumps(item, ensure_ascii=False))
                first = False
                if progress_callback and count % 500 == 0:
                    progress_callback(min(92, 10 + int((count / total_hint) * 80)))

            if cancel_check and cancel_check():
                raise RuntimeError("Report export cancelled.")

            group_count = len(corr_keys)
            dup_count = max(0, count - group_count)
            fh.write("\n  ],\n")
            tail: Dict[str, Any] = {
                "correlation": {
                    "raw_findings": count,
                    "correlated_issue_groups": group_count,
                    "duplicate_detections": dup_count,
                },
            }
            if cfg.include_metadata:
                tail["scan_metadata"] = {
                    "app_name": str(metadata.get("app_name") or pkg or file_name),
                    "file_name": file_name,
                    "file_type": "Project Archive (ZIP)" if is_proj else "Android APK (.apk)",
                    "package_name": pkg,
                    "version_name": str(metadata.get("version_name") or "—"),
                    "version_code": str(metadata.get("version_code") or "—"),
                    "min_sdk": str(metadata.get("min_sdk") or "—"),
                    "target_sdk": str(metadata.get("target_sdk") or "—"),
                    "sha256": str(result.get("sha256") or metadata.get("sha256") or "Not calculated"),
                    "scan_mode": str(result.get("scan_mode") or metadata.get("scan_mode") or "Standard Scan"),
                    "scan_timestamp": str(result.get("timestamp") or metadata.get("timestamp") or header_meta["generated_at"]),
                    "scan_duration": float(summary.get("scan_duration", 0.0) or 0.0),
                    "app_version": APP_VERSION,
                    "analyzer_version": ANALYZER_VERSION,
                    "rule_version": RULE_VERSION,
                }
            if cfg.include_executive_summary:
                tail["summary"] = {
                    "total_findings": count,
                    "correlated_issue_groups": group_count,
                    "duplicate_detections": dup_count,
                    "severity_counts": sev_counts,
                    "confidence_counts": conf_counts,
                    "status_counts": status_counts,
                    "verification_counts": verification_counts,
                    "remaining_risks_count": remaining_risks_count,
                    "false_positive_count": raw_fp_count,
                }
            tail["analysis_limitations"] = summarize_scan_contexts(result)
            tail_str = json.dumps(tail, indent=2, ensure_ascii=False)
            # Strip opening '{' from tail_str and append cleanly
            fh.write(tail_str[tail_str.find("\n") + 1:])
            fh.write("\n")
        os.replace(tmp_path, target)
    except Exception:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        raise
    if progress_callback:
        progress_callback(100)
    return target


def write_streaming_sarif_report(
    result: dict,
    target: Path,
    cfg: ReportConfig,
    progress_callback: Optional[Callable[[int], None]] = None,
    cancel_check: Optional[Callable[[], bool]] = None,
) -> Path:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = _unique_temp_path(target)
    total_hint = max(1, len(result.get("findings") or []) or int((result.get("summary") or {}).get("total_findings", 0) or 1))
    rules_by_id: Dict[str, Dict[str, Any]] = {}
    count = 0

    try:
        with open(tmp_path, "w", encoding="utf-8") as fh:
            fh.write(
                '{\n  "version": "2.1.0",\n'
                '  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",\n'
                '  "runs": [{\n'
                '    "results": [\n'
            )
            first = True
            for f in _iter_result_findings(result, cfg):
                count += 1
                if cancel_check and (count & 0x3F) == 1 and cancel_check():
                    raise RuntimeError("Report export cancelled.")
                rule_id = str(f.get("rule_id") or f.get("id") or "APKHUNTER-RULE")
                sev = str(f.get("severity") or "Informational").strip()
                level = _SARIF_LEVEL_MAP.get(sev, "note")
                title = str(f.get("title") or rule_id)
                desc = redact_sensitive_text(f.get("description") or title)
                remediation = redact_sensitive_text(f.get("remediation") or "")

                if rule_id not in rules_by_id:
                    rule_obj: Dict[str, Any] = {
                        "id": rule_id,
                        "name": title,
                        "shortDescription": {"text": title},
                        "fullDescription": {"text": desc},
                        "defaultConfiguration": {"level": level},
                    }
                    if cfg.include_remediation and remediation:
                        rule_obj["help"] = {"text": remediation}
                    rules_by_id[rule_id] = rule_obj

                res_obj: Dict[str, Any] = {
                    "ruleId": rule_id,
                    "level": level,
                    "message": {"text": redact_sensitive_text(f.get("evidence") or f.get("description") or title)},
                    "properties": {
                        "findingId": str(f.get("id") or ""),
                        "severity": sev,
                        "status": _finding_status_label(f),
                        "confidence": str(f.get("confidence") or "Medium"),
                    },
                }
                affected = str(f.get("affected_file") or "").strip()
                if affected:
                    region: Dict[str, Any] = {}
                    try:
                        ln = int(f.get("line_number") or 0)
                        if ln > 0:
                            region["startLine"] = ln
                    except (TypeError, ValueError):
                        pass
                    loc: Dict[str, Any] = {"physicalLocation": {"artifactLocation": {"uri": affected.replace("\\", "/")}}}
                    if region:
                        loc["physicalLocation"]["region"] = region
                    res_obj["locations"] = [loc]

                if not first:
                    fh.write(",\n")
                fh.write("      " + json.dumps(res_obj, ensure_ascii=False))
                first = False
                if progress_callback and count % 500 == 0:
                    progress_callback(min(92, 10 + int((count / total_hint) * 80)))

            driver_obj = {
                "name": "APK Hunter",
                "version": "1.0.0",
                "informationUri": "https://github.com/apk-hunter",
                "rules": list(rules_by_id.values()),
            }
            fh.write('\n    ],\n    "tool": {"driver": ')
            fh.write(json.dumps(driver_obj, ensure_ascii=False))
            fh.write('}\n  }]\n}\n')
        if cancel_check and cancel_check():
            raise RuntimeError("Report export cancelled.")
        os.replace(tmp_path, target)
    except Exception:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        raise
    if progress_callback:
        progress_callback(100)
    return target


# ---------------------------------------------------------------------------
# Unified export entry point
# ---------------------------------------------------------------------------

def export_report(
    result: dict,
    output_path: str | Path,
    config: Optional[ReportConfig] = None,
    progress_callback: Optional[Callable[[int], None]] = None,
    cancel_check: Optional[Callable[[], bool]] = None,
) -> Path:
    """Render and atomically write a report in the configured format."""
    if not isinstance(result, dict):
        raise ValueError("Scan result must be a dictionary.")

    if cancel_check and cancel_check():
        raise RuntimeError("Report export cancelled.")

    cfg = config or ReportConfig()
    fmt = str(cfg.format or "html").strip().lower()
    if fmt not in SUPPORTED_FORMATS:
        raise ValueError(f"Unsupported report format: {fmt!r}")

    if progress_callback:
        progress_callback(10)

    target = Path(output_path)
    if fmt == "pdf":
        write_pdf_report(result, target, cfg, progress_callback=progress_callback, cancel_check=cancel_check)
        return target

    raw_count = len(result.get("findings") or [])
    use_stream = (raw_count >= 1000) or (raw_count == 0 and bool(result.get("db_scan_id")))
    if use_stream and fmt == "csv":
        return write_streaming_csv_report(result, target, cfg, progress_callback=progress_callback, cancel_check=cancel_check)
    if use_stream and fmt == "json":
        return write_streaming_json_report(result, target, cfg, progress_callback=progress_callback, cancel_check=cancel_check)
    if use_stream and fmt == "sarif":
        return write_streaming_sarif_report(result, target, cfg, progress_callback=progress_callback, cancel_check=cancel_check)

    if fmt == "html":
        content = render_html_report(result, cfg)
    elif fmt == "json":
        content = render_json_report(result, cfg)
    elif fmt == "sarif":
        content = render_sarif_report(result, cfg)
    else:
        content = render_csv_report(result, cfg)

    if cancel_check and cancel_check():
        raise RuntimeError("Report export cancelled.")
    if progress_callback:
        progress_callback(70)
    atomic_write_text(target, content, encoding="utf-8")
    if progress_callback:
        progress_callback(100)
    return target

