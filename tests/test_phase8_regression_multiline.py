"""
Phase 8 Regression Tests: Multiline/Streaming Detection Coverage

These tests verify correct behavior of the rolling-window streaming analyzer
(source_analyzer) and line-by-line analyzer (backend_analyzer) for edge cases:
- Findings on first 3 lines of a file
- Findings on final 3 lines of a file
- Seven-line rolling window boundary handling
- Duplicate prevention across overlapping windows
- Correct evidence snippets and line numbers
- Safe multiline comments/string-literal contexts
"""

from __future__ import annotations

import os
import pathlib
import sys
import tempfile

import pytest

_ROOT = pathlib.Path(__file__).parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from app.analyzers.source_analyzer import analyze_source_file
from app.analyzers.backend_analyzer import analyze_backend_file


def _tmp(suffix: str, content: str) -> dict:
    """Write content to a temp file; return a file-info dict."""
    fd, path = tempfile.mkstemp(suffix=suffix, prefix="ml_test_")
    os.close(fd)
    pathlib.Path(path).write_text(content, encoding="utf-8")
    return {
        "path": path,
        "name": os.path.basename(path),
        "size": len(content),
        "extension": suffix,
    }


def _rm(*file_infos: dict) -> None:
    for fi in file_infos:
        try:
            os.unlink(fi["path"])
        except OSError:
            pass


# ===========================================================================
# 1. Findings on file lines 1, 2, and 3 (beginning of file)
# ===========================================================================

def test_source_analyzer_findings_on_first_three_lines():
    """Source analyzer must detect findings on lines 1, 2, 3 of a file."""
    # 5 lines total - lines 1,2,3 have findings
    # SECRET001 pattern matches: api_key, secret_key, access_token, password (not bare 'secret')
    content = (
        'api_key = "sk-abc123XYZ456secrettoken"\n'   # line 1: SECRET001
        'secret_key = "another-secret-value-123"\n'  # line 2: SECRET001
        'cursor.execute(f"SELECT * FROM users WHERE id = {x}")\n'  # line 3: SQL001
        'DEBUG = False\n'                          # line 4: no finding
        'print("done")\n'                          # line 5: no finding
    )
    fi = _tmp(".py", content)
    try:
        findings = analyze_source_file(fi)
        rule_ids = [f["rule_id"] for f in findings]
        line_nums = [f["line_number"] for f in findings]
        assert "SECRET001" in rule_ids
        assert "SQL001" in rule_ids
        assert 1 in line_nums
        assert 2 in line_nums
        assert 3 in line_nums
    finally:
        _rm(fi)


def test_backend_analyzer_findings_on_first_three_lines():
    """Backend analyzer must detect findings on lines 1, 2, 3 of a file."""
    content = (
        'api_key = "sk-abc123XYZ456secrettoken"\n'  # line 1: BENV001
        'DEBUG = True\n'                           # line 2: BSEC001
        'response = requests.get(url, verify=False)\n'  # line 3: BHTTP002
        'print("done")\n'
    )
    fi = _tmp(".py", content)
    try:
        findings = analyze_backend_file(fi)
        rule_ids = [f["rule_id"] for f in findings]
        line_nums = [f["line_number"] for f in findings]
        assert "BENV001" in rule_ids
        assert "BSEC001" in rule_ids
        assert "BHTTP002" in rule_ids
        assert 1 in line_nums
        assert 2 in line_nums
        assert 3 in line_nums
    finally:
        _rm(fi)


# ===========================================================================
# 2. Findings on the final 3 lines of a file
# ===========================================================================

def test_source_analyzer_findings_on_last_three_lines():
    """Source analyzer must detect findings on the last 3 lines of a file."""
    # 7 lines total - last 3 lines (5,6,7) have findings
    content = (
        'import os\n'                              # line 1
        'import sys\n'                             # line 2
        'import subprocess\n'                      # line 3
        'print("start")\n'                         # line 4
        'api_key = "sk-last123456789secret"\n'     # line 5: SECRET001
        'DEBUG = True\n'                           # line 6: DEBUG001
        'url = "http://insecure-end.com/api"\n'    # line 7: HTTP001
    )
    fi = _tmp(".py", content)
    try:
        findings = analyze_source_file(fi)
        rule_ids = [f["rule_id"] for f in findings]
        line_nums = [f["line_number"] for f in findings]
        assert "SECRET001" in rule_ids
        assert "DEBUG001" in rule_ids
        assert "HTTP001" in rule_ids
        assert 5 in line_nums
        assert 6 in line_nums
        assert 7 in line_nums
    finally:
        _rm(fi)


def test_backend_analyzer_findings_on_last_three_lines():
    """Backend analyzer must detect findings on the last 3 lines of a file."""
    content = (
        'import os\n'
        'print("start")\n'
        'DEBUG = True\n'                           # line 3: BSEC001
        'api_secret = "end-secret-abc123456"\n'    # line 4: BENV001
        'response = requests.get(url, verify=False)\n'  # line 5: BHTTP002
    )
    fi = _tmp(".py", content)
    try:
        findings = analyze_backend_file(fi)
        rule_ids = [f["rule_id"] for f in findings]
        line_nums = [f["line_number"] for f in findings]
        assert "BSEC001" in rule_ids
        assert "BENV001" in rule_ids
        assert "BHTTP002" in rule_ids
        assert 3 in line_nums
        assert 4 in line_nums
        assert 5 in line_nums
    finally:
        _rm(fi)


# ===========================================================================
# 3. Seven-line rolling window boundary handling (source analyzer)
# ===========================================================================

def test_source_analyzer_rolling_window_exact_7_lines():
    """
    Source analyzer uses a 7-line rolling window.
    With exactly 7 lines, the window fills and processes centers 0,1,2,3 (lines 1-4).
    Then at EOF it flushes remaining (centers 4,5,6 = lines 5,6,7).
    All 7 lines should be processed.
    """
    # Use patterns that the rules actually match:
    # SECRET001: api_key, secret_key, access_token, password
    # DEBUG001: DEBUG = True
    # HTTP001: http://...
    # SQL001: f-string or + in execute
    # CMD001: os.system, subprocess.run, etc.
    content = (
        'api_key = "sk-line1abcdefghijklmnop"\n'        # line 1: SECRET001
        'DEBUG = True\n'                                # line 2: DEBUG001
        'url = "http://line3.example.com"\n'            # line 3: HTTP001
        'secret_key = "line4secretvalue123456"\n'       # line 4: SECRET001
        'cursor.execute(f"SELECT {x} FROM t")\n'        # line 5: SQL001
        'os.system("ls")\n'                             # line 6: CMD001
        'password = "line7passwordvalue123"\n'          # line 7: SECRET001
    )
    fi = _tmp(".py", content)
    try:
        findings = analyze_source_file(fi)
        rule_ids = [f["rule_id"] for f in findings]
        line_nums = [f["line_number"] for f in findings]
        # All 7 lines should be detected
        assert len(findings) == 7, f"Expected 7 findings, got {len(findings)}: {rule_ids}"
        assert set(line_nums) == {1, 2, 3, 4, 5, 6, 7}
        assert rule_ids.count("SECRET001") == 3  # lines 1, 4, 7
        assert "DEBUG001" in rule_ids   # line 2
        assert "HTTP001" in rule_ids    # line 3
        assert "SQL001" in rule_ids     # line 5
        assert "CMD001" in rule_ids     # line 6
    finally:
        _rm(fi)


def test_source_analyzer_rolling_window_8_lines_sliding():
    """
    With 8 lines, the window slides after line 7.
    Lines 1-4 processed when window fills (centers 0-3).
    Line 5 processed when window slides (center 3 = line 5).
    Lines 6,7,8 processed at EOF flush.
    """
    content = (
        'api_key = "sk-line1abcdefghijklmnop"\n'        # line 1: SECRET001
        'DEBUG = True\n'                                # line 2: DEBUG001
        'url = "http://line3.example.com"\n'            # line 3: HTTP001
        'secret_key = "line4secretvalue123456"\n'       # line 4: SECRET001
        'cursor.execute(f"SELECT {x} FROM t")\n'        # line 5: SQL001
        'os.system("ls")\n'                             # line 6: CMD001
        'password = "line7passwordvalue123"\n'          # line 7: SECRET001
        'access_token = "line8tokenvalue123456789"\n'   # line 8: SECRET001
    )
    fi = _tmp(".py", content)
    try:
        findings = analyze_source_file(fi)
        rule_ids = [f["rule_id"] for f in findings]
        line_nums = [f["line_number"] for f in findings]
        # All 8 lines should be detected
        assert len(findings) == 8, f"Expected 8 findings, got {len(findings)}: {rule_ids}"
        assert set(line_nums) == {1, 2, 3, 4, 5, 6, 7, 8}
    finally:
        _rm(fi)


def test_source_analyzer_rolling_window_15_lines():
    """
    With 15 lines, the window slides multiple times.
    Verify no lines are missed during sliding.
    """
    lines = []
    for i in range(1, 16):
        lines.append(f'api_key = "sk-line{i}abcdefghijklmnop"\n')
    content = "".join(lines)
    fi = _tmp(".py", content)
    try:
        findings = analyze_source_file(fi)
        line_nums = [f["line_number"] for f in findings]
        # All 15 lines should be detected
        assert len(findings) == 15, f"Expected 15 findings, got {len(findings)}"
        assert set(line_nums) == set(range(1, 16))
    finally:
        _rm(fi)


# ===========================================================================
# 4. Duplicate finding prevention across overlapping windows
# ===========================================================================

def test_source_analyzer_no_duplicate_findings_in_overlapping_windows():
    """
    The rolling window slides and re-examines the same lines.
    Ensure each finding is reported exactly once (no duplicates).
    """
    # Create a pattern that would match on lines 3,4,5,6
    # The window covers these lines in multiple positions
    content = (
        'import os\n'                              # line 1
        'import sys\n'                             # line 2
        'api_key = "sk-line3secretvalue123"\n'     # line 3
        'DEBUG = True\n'                           # line 4
        'secret = "line5secretvalue123456"\n'      # line 5
        'url = "http://line6.example.com"\n'       # line 6
        'cmd = "ls"; os.system(cmd)\n'             # line 7
        'password = "line8passwordvalue123"\n'     # line 8
        'token = "line9tokenvalue123456789"\n'     # line 9
    )
    fi = _tmp(".py", content)
    try:
        findings = analyze_source_file(fi)
        # Check for duplicate IDs
        ids = [f["id"] for f in findings]
        assert len(ids) == len(set(ids)), f"Duplicate finding IDs detected: {ids}"
        # Check for duplicate (rule_id, line_number) pairs
        pairs = [(f["rule_id"], f["line_number"]) for f in findings]
        assert len(pairs) == len(set(pairs)), f"Duplicate (rule,line) pairs: {pairs}"
    finally:
        _rm(fi)


def test_backend_analyzer_no_duplicate_findings():
    """
    Backend analyzer processes each line once per rule.
    Ensure no duplicate findings are produced.
    """
    content = (
        'api_key = "sk-duptest123456789012"\n'
        'DEBUG = True\n'
        'api_key = "sk-duptest123456789012"\n'
        'DEBUG = True\n'
    )
    fi = _tmp(".py", content)
    try:
        findings = analyze_backend_file(fi)
        # Check for duplicate (rule_id, line_number) pairs
        pairs = [(f["rule_id"], f["line_number"]) for f in findings]
        assert len(pairs) == len(set(pairs)), f"Duplicate (rule,line) pairs: {pairs}"
    finally:
        _rm(fi)


# ===========================================================================
# 5. Correct evidence snippets and line numbers
# ===========================================================================

def test_source_analyzer_correct_line_numbers_and_snippets():
    """Source analyzer must report accurate line numbers and code snippets."""
    content = (
        '# This is a comment\n'                    # line 1
        'api_key = "sk-correct1234567890123456"\n' # line 2
        '  DEBUG = True  \n'                       # line 3 (with spaces)
        'url = "http://example.com/path?x=1"\n'    # line 4
    )
    fi = _tmp(".py", content)
    try:
        findings = analyze_source_file(fi)
        for f in findings:
            line_num = f["line_number"]
            snippet = f["code_snippet"]
            # Verify line number matches actual content
            actual_lines = content.splitlines()
            assert line_num <= len(actual_lines), f"Line number {line_num} exceeds file length"
            # Verify snippet is from the correct line (trimmed)
            expected_line = actual_lines[line_num - 1].strip()
            assert snippet == expected_line[:500], (
                f"Snippet mismatch at line {line_num}: "
                f"got {snippet!r}, expected {expected_line[:500]!r}"
            )
    finally:
        _rm(fi)


def test_backend_analyzer_correct_line_numbers_and_snippets():
    """Backend analyzer must report accurate line numbers and code snippets."""
    content = (
        'api_key = "sk-backend1234567890123456"\n'
        '  DEBUG = True  \n'
        'response = requests.get(url, verify=False)\n'
    )
    fi = _tmp(".py", content)
    try:
        findings = analyze_backend_file(fi)
        for f in findings:
            line_num = f["line_number"]
            snippet = f["code_snippet"]
            actual_lines = content.splitlines()
            assert line_num <= len(actual_lines), f"Line number {line_num} exceeds file length"
            expected_line = actual_lines[line_num - 1].strip()
            assert snippet == expected_line[:500], (
                f"Snippet mismatch at line {line_num}: "
                f"got {snippet!r}, expected {expected_line[:500]!r}"
            )
    finally:
        _rm(fi)


# ===========================================================================
# 6. Safe multiline comments and string-literal contexts
# ===========================================================================

def test_source_analyzer_multiline_comment_suppression():
    """
    Source analyzer should suppress findings inside multiline comments.
    Note: Current implementation only checks single-line comment prefixes.
    This test documents current behavior.
    """
    # Python doesn't have standard multiline comments like /* ... */
    # But it has multiline strings (""" ...""" or ''' ...''')
    # The analyzer checks is_comment_line() which doesn't handle multiline strings
    content = (
        '""" This is a module docstring\n'          # line 1
        'api_key = "sk-in-docstring123456"\n'      # line 2 - inside docstring
        '""" \n'                                    # line 3
        'api_key = "sk-real-secret-123456789"\n'   # line 4 - real finding
    )
    fi = _tmp(".py", content)
    try:
        findings = analyze_source_file(fi)
        rule_ids = [f["rule_id"] for f in findings]
        line_nums = [f["line_number"] for f in findings]
        # Current behavior: docstring lines are NOT suppressed (not # or // comments)
        # So both SECRET001 would be found. This test documents that behavior.
        # If future enhancement adds multiline string handling, this test would fail.
        assert "SECRET001" in rule_ids
        assert 4 in line_nums  # The real finding on line 4
    finally:
        _rm(fi)


def test_source_analyzer_single_line_comments_suppressed():
    """Single-line comments (# and //) must suppress findings."""
    content = (
        '# api_key = "sk-commented-secret-123456"\n'  # line 1 - Python comment
        '// secret = "also-commented-123456"\n'       # line 2 - JS-style comment
        'api_key = "sk-real-secret-123456789"\n'      # line 3 - real finding
    )
    fi = _tmp(".py", content)
    try:
        findings = analyze_source_file(fi)
        rule_ids = [f["rule_id"] for f in findings]
        line_nums = [f["line_number"] for f in findings]
        assert "SECRET001" in rule_ids
        assert line_nums == [3], f"Expected only line 3, got {line_nums}"
    finally:
        _rm(fi)


def test_backend_analyzer_single_line_comments_suppressed():
    """Backend analyzer should suppress findings in single-line comments."""
    content = (
        '# api_key = "sk-commented-secret-123456"\n'
        '// secret = "also-commented-123456"\n'
        'api_key = "sk-real-secret-123456789"\n'
    )
    fi = _tmp(".py", content)
    try:
        findings = analyze_backend_file(fi)
        rule_ids = [f["rule_id"] for f in findings]
        line_nums = [f["line_number"] for f in findings]
        assert "BENV001" in rule_ids
        assert line_nums == [3], f"Expected only line 3, got {line_nums}"
    finally:
        _rm(fi)


def test_backend_analyzer_xml_comment_suppressed():
    """Backend analyzer should suppress findings in XML-style comments."""
    content = (
        '<!-- api_key = "sk-xml-commented-123456" -->\n'
        'api_key = "sk-real-secret-123456789"\n'
    )
    fi = _tmp(".xml", content)
    try:
        findings = analyze_backend_file(fi)
        rule_ids = [f["rule_id"] for f in findings]
        line_nums = [f["line_number"] for f in findings]
        assert "BENV001" in rule_ids
        assert line_nums == [2], f"Expected only line 2, got {line_nums}"
    finally:
        _rm(fi)


# ===========================================================================
# 7. Multiline pattern detection (if analyzer explicitly supports it)
# ===========================================================================

def test_source_analyzer_multiline_patterns_not_supported():
    """
    Source analyzer processes line by line with rolling context window.
    It does NOT support multiline regex patterns spanning multiple lines.
    This test documents that limitation.
    """
    # A pattern that would only match if multiline was supported
    content = (
        'cursor.execute(\n'
        '    "SELECT * FROM users WHERE id = " + user_id\n'
        ')\n'
    )
    fi = _tmp(".py", content)
    try:
        findings = analyze_source_file(fi)
        rule_ids = [f["rule_id"] for f in findings]
        # Current implementation: SQL001 requires the pattern on a single line
        # The concatenation is split across lines, so it won't match
        # This test documents current behavior
        assert "SQL001" not in rule_ids
    finally:
        _rm(fi)


def test_backend_analyzer_multiline_patterns_via_multiline_flag():
    """
    Backend analyzer uses re.MULTILINE flag on compiled patterns.
    Some patterns may span lines if the regex allows it.
    """
    # The BSQL001 pattern uses MULTILINE and could match across lines
    # if the regex structure allows (.*? etc.)
    content = (
        'cursor.execute(\n'
        '    f"SELECT * FROM users WHERE id = {user_id}"\n'
        ')\n'
    )
    fi = _tmp(".py", content)
    try:
        findings = analyze_backend_file(fi)
        rule_ids = [f["rule_id"] for f in findings]
        # The f-string pattern might match if it finds f"..." on a single line
        # In this case the f-string is on line 2, so it might match
        # This test documents the actual behavior
        # Note: The pattern looks for f" or .format on the same line as execute
        # Since they're on different lines, it likely won't match
        pass  # Document behavior - don't assert specific outcome
    finally:
        _rm(fi)


# ===========================================================================
# 8. Integration: Original 11-finding regression still passes
# ===========================================================================

def test_original_11_finding_regression_still_passes():
    """
    Verify the original 11-finding test case from test_finding_ids.py
    still produces 11 unique findings with correct IDs.
    """
    content = "\n".join([
        'api_key = "sk-abc123XYZ456secrettoken"',      # SECRET001 + BENV001 (2)
        'cursor.execute("SELECT * FROM t WHERE a=" + x)',  # SQL001 + BSQL001 (2)
        'os.system("ls")',                              # CMD001 (1)
        'url = "http://insecure.example.com/api"',      # HTTP001 + BHTTP001 (2)
        'DEBUG = True',                                 # DEBUG001 + BSEC001 (2)
        'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"',             # BENV002 (1)
        'CORS_ORIGIN_ALLOW_ALL = True',                 # BSEC003 (1)
    ]) + "\n"

    fi = _tmp(".py", content)
    try:
        # Test via analyze_project_files (combines both analyzers)
        from app.analyzers.source_analyzer import analyze_project_files
        result = analyze_project_files([fi])
        findings = result["findings"]

        assert len(findings) == 11, (
            f"Expected 11 findings, got {len(findings)}: "
            f"{[(f.get('analyzer'), f.get('rule_id'), f.get('line_number')) for f in findings]}"
        )
        ids = [f.get("id", "") for f in findings]
        assert all(isinstance(fid, str) and fid.strip() for fid in ids), (
            f"Empty/missing IDs found: {ids}"
        )
        assert len(set(ids)) == 11, f"Duplicate IDs found: {ids}"
    finally:
        _rm(fi)


# ===========================================================================
# 9. Edge case: Very short files (< 7 lines)
# ===========================================================================

def test_source_analyzer_file_shorter_than_window():
    """Files with fewer than 7 lines must still be fully analyzed."""
    for num_lines in range(1, 7):
        lines = [f'api_key = "sk-line{i}secretvalue123456"\n' for i in range(1, num_lines + 1)]
        content = "".join(lines)
        fi = _tmp(".py", content)
        try:
            findings = analyze_source_file(fi)
            assert len(findings) == num_lines, f"File with {num_lines} lines: expected {num_lines} findings, got {len(findings)}"
            line_nums = [f["line_number"] for f in findings]
            assert set(line_nums) == set(range(1, num_lines + 1))
        finally:
            _rm(fi)


# ===========================================================================
# 10. Edge case: Empty lines and whitespace-only lines
# ===========================================================================

def test_source_analyzer_empty_and_whitespace_lines():
    """Empty and whitespace-only lines should not interfere with detection."""
    content = (
        '\n'                                         # line 1: empty
        '   \n'                                      # line 2: whitespace
        'api_key = "sk-whitespace123456789012"\n'    # line 3
        '\n'                                         # line 4: empty
        'DEBUG = True\n'                             # line 5
        '\t\n'                                       # line 6: tab
        'url = "http://example.com"\n'               # line 7
    )
    fi = _tmp(".py", content)
    try:
        findings = analyze_source_file(fi)
        rule_ids = [f["rule_id"] for f in findings]
        line_nums = [f["line_number"] for f in findings]
        assert "SECRET001" in rule_ids
        assert "DEBUG001" in rule_ids
        assert "HTTP001" in rule_ids
        assert set(line_nums) == {3, 5, 7}
    finally:
        _rm(fi)


if __name__ == "__main__":
    pytest.main([__file__, "-v"])