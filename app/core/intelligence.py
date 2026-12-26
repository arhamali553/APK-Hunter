"""
Phase 8 Detection Accuracy & Confidence Intelligence Engine.

Evaluates surrounding code context, mitigating/safe patterns, supporting
indicators, and file context to refine confidence and proof_level without
silently suppressing findings or auto-promoting Potential to Confirmed.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List


_TEST_PATH_RE = re.compile(
    r"(?i)(?:^|[\\/])(?:tests?|specs?|__tests__|mocks?|fixtures?|examples?|samples?)(?:[\\/]|$)"
    r"|(?:^|[\\/])test_[^\\/]+\.\w+$|_test\.\w+$|\.spec\.\w+$|\.test\.\w+$"
)

_PLACEHOLDER_SECRET_RE = re.compile(
    r"(?i)(?:your[_-]?|my[_-]?(?:api|secret|token)|changeme|change[_-]?me|replace[_-]?me|"
    r"placeholder|example|sample|dummy|fake|test[_-]?(?:key|secret|token|pass)|"
    r"todo|fixme|xxxx+|0000+|\*\*\*\*|<[^>]+>)"
)

_SAFE_XML_NS_RE = re.compile(
    r"(?i)https?://(?:schemas\.android\.com|www\.w3\.org|schemas\.xmlsoap\.org|purl\.org|ns\.adobe\.com)/"
)

_LOCALHOST_URL_RE = re.compile(
    r"(?i)http://(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])(?::\d+)?(?:/|$|\s|[\"'])"
)

_TAINT_INDICATOR_RE = re.compile(
    r"(?i)(?:request\.(?:args|form|json|data|values|get_json)|"
    r"\$_(?:GET|POST|REQUEST|COOKIE)|req\.(?:body|query|params)|"
    r"input\s*\(|sys\.argv|intent\.get\w*Extra)"
)

_SAFE_SUBPROCESS_LIST_RE = re.compile(
    r"(?i)subprocess\.(?:run|call|Popen)\s*\(\s*\["
)
_SHELL_TRUE_RE = re.compile(r"(?i)shell\s*=\s*True")
_SHELL_FALSE_RE = re.compile(r"(?i)shell\s*=\s*False")
_JS_REGEX_EXEC_RE = re.compile(r"(?i)(?:/[^/\n]+/[gimsuy]*|re(?:gex)?\w*)\.exec\s*\(")
_USED_FOR_SECURITY_FALSE_RE = re.compile(r"(?i)usedforsecurity\s*=\s*False")


def is_comment_line(line: str) -> bool:
    """Return True if a stripped source line is a pure comment."""
    s = (line or "").strip()
    if not s:
        return True
    return s.startswith(("#", "//", "/*", "*", "<!--", "rem ", "REM "))


def is_safe_xml_namespace_url(line: str) -> bool:
    """Return True if an HTTP URL on this line is solely an XML schema namespace."""
    return bool(_SAFE_XML_NS_RE.search(line or ""))


def assess_finding_context(
    *,
    rule_id: str,
    base_confidence: str,
    line: str,
    context_lines: List[str],
    file_path: str,
) -> Dict[str, Any]:
    """Evaluate surrounding context to refine confidence, proof_level, and rationale.

    Always keeps validation status as ``Potential`` (never marks Confirmed
    solely from static pattern matching).
    """
    rid = (rule_id or "").upper()
    conf = base_confidence if base_confidence in ("High", "Medium", "Low") else "Medium"
    proof_level = "Static Pattern Match"
    supporting: List[str] = []
    mitigating: List[str] = []
    window = "\n".join(context_lines or [line])

    # 1. File-path context (test/mock/example files)
    if _TEST_PATH_RE.search(file_path or ""):
        mitigating.append("Located in test, mock, or example path")
        if conf == "High":
            conf = "Medium"
        elif conf == "Medium":
            conf = "Low"

    # 2. Hardcoded secret / credential rules
    if rid in ("SECRET001", "BENV001", "BENV002", "BENV003", "BJWT003"):
        if _PLACEHOLDER_SECRET_RE.search(line or ""):
            mitigating.append("Value appears to be a placeholder or sample credential")
            conf = "Low"
            proof_level = "Weak Pattern Indicator"
        else:
            supporting.append("Non-placeholder literal assigned to credential/secret identifier")
            if not mitigating and conf == "Medium":
                proof_level = "Contextual Pattern Match"

    # 3. Command execution rules
    elif rid in ("CMD001", "BCMD001", "BCMD002"):
        if _JS_REGEX_EXEC_RE.search(line or ""):
            mitigating.append("Appears to be RegExp.exec() rather than OS command execution")
            conf = "Low"
            proof_level = "Weak Pattern Indicator"
        elif _SHELL_TRUE_RE.search(window):
            supporting.append("Explicit shell=True increases command injection risk")
            conf = "High"
            proof_level = "Contextual Pattern + Dangerous Flag"
        elif _SAFE_SUBPROCESS_LIST_RE.search(line or "") and not _SHELL_TRUE_RE.search(window):
            if _SHELL_FALSE_RE.search(window) or not _TAINT_INDICATOR_RE.search(window):
                mitigating.append("Uses argument list without shell=True")
                conf = "Low"
                proof_level = "Weak Pattern Indicator"
        if _TAINT_INDICATOR_RE.search(window) and not mitigating:
            supporting.append("User-controlled input indicator detected in nearby context")
            conf = "High"
            proof_level = "Contextual Pattern + Input Indicator"

    # 4. SQL injection rules
    elif rid in ("SQL001", "BSQL001", "BSQL002"):
        if _TAINT_INDICATOR_RE.search(window):
            supporting.append("User-controlled input indicator detected near dynamic query")
            conf = "High"
            proof_level = "Contextual Pattern + Input Indicator"

    # 5. Insecure HTTP URL rules
    elif rid in ("HTTP001", "BHTTP001"):
        if _LOCALHOST_URL_RE.search(line or ""):
            mitigating.append("Loopback/localhost development URL")
            conf = "Low"
            proof_level = "Weak Pattern Indicator"
        elif _SAFE_XML_NS_RE.search(line or ""):
            mitigating.append("Standard XML namespace URI (non-network transport)")
            conf = "Low"
            proof_level = "Weak Pattern Indicator"

    # 6. Weak cryptography rules
    elif rid in ("CRYPTO001", "BCRY001"):
        if _USED_FOR_SECURITY_FALSE_RE.search(window):
            mitigating.append("Marked usedforsecurity=False")
            conf = "Low"
            proof_level = "Weak Pattern Indicator"

    # 7. JWT & TLS rules
    elif rid in ("BJWT002", "BHTTP002"):
        if not mitigating:
            supporting.append("Explicit security verification-disabling configuration detected")
            proof_level = "Contextual Configuration Match"

    if not supporting and not mitigating:
        reason = f"Static pattern match for {rid}; manual review recommended."
    elif mitigating:
        reason = "Confidence reduced due to mitigating context: " + "; ".join(mitigating) + "."
    else:
        reason = "Supporting context: " + "; ".join(supporting) + "."

    return {
        "confidence": conf,
        "proof_level": proof_level,
        "confidence_reason": reason,
        "supporting_indicators": supporting,
        "mitigating_indicators": mitigating,
    }

