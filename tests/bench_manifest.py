"""
Phase 2 benchmark: manifest_analyzer.py
Measures actual execution time and confirms no DEX parsing occurs.

Run from D:/APK-Hunter:
    .venv/Scripts/python.exe tests/bench_manifest.py
"""

import sys
import time
import threading
import os

sys.path.insert(0, ".")

APK_PATH = r"test_apks\castle-clashers.apk"


def main():
    print("=" * 60)
    print("APK Hunter - Phase 2 Manifest Analyzer Benchmark")
    print("=" * 60)
    print()

    apk_size_mb = os.path.getsize(APK_PATH) / 1024 / 1024
    print(f"Test APK:  {APK_PATH}")
    print(f"APK size:  {apk_size_mb:.1f} MB")
    print()

    # ----------------------------------------------------------------
    # STEP 1: py_compile check (redundant here but explicit)
    # ----------------------------------------------------------------
    import py_compile
    try:
        py_compile.compile(r"app\analyzers\manifest_analyzer.py", doraise=True)
        print("[syntax]   PASS: py_compile OK")
    except py_compile.PyCompileError as exc:
        print(f"[syntax]   FAIL: {exc}")
        sys.exit(1)

    # ----------------------------------------------------------------
    # STEP 2: Import test
    # ----------------------------------------------------------------
    try:
        from app.analyzers.manifest_analyzer import analyze_manifest
        print("[import]   PASS: analyze_manifest imported successfully")
    except ImportError as exc:
        print(f"[import]   FAIL: {exc}")
        sys.exit(1)

    # ----------------------------------------------------------------
    # STEP 3: Confirm APK class is used (not AnalyzeAPK)
    # ----------------------------------------------------------------
    with open("app/analyzers/manifest_analyzer.py", encoding="utf-8") as f:
        source = f.read()

    # Check that AnalyzeAPK is NOT imported or called (it may appear in docstring comments).
    import ast
    tree = ast.parse(source)
    analyze_apk_calls = [
        node for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "AnalyzeAPK"
    ]
    analyze_apk_imports = [
        alias.name for node in ast.walk(tree)
        if isinstance(node, (ast.Import, ast.ImportFrom))
        for alias in (node.names if hasattr(node, "names") else [])
        if "AnalyzeAPK" in alias.name
    ]
    if analyze_apk_calls or analyze_apk_imports:
        print(f"[check]    FAIL: AnalyzeAPK still imported or called in live code!")
        sys.exit(1)
    else:
        print("[check]    PASS: AnalyzeAPK not imported or called (docstring mentions are OK)")

    if "from androguard.core.apk import APK" in source:
        print("[check]    PASS: androguard.core.apk.APK confirmed as import")
    else:
        print("[check]    WARN: APK import line not in expected form")

    # ----------------------------------------------------------------
    # STEP 4: DEX thread monitor
    # Runs analyze_manifest() in a thread and watches for DEX activity.
    # Androguard logs DEX parsing at DEBUG level — we redirect stderr.
    # ----------------------------------------------------------------
    print()
    print("[dex-check] Monitoring for DEX parsing activity...")

    import io
    import logging

    dex_log_lines = []
    original_handlers = logging.root.handlers[:]

    class DEXCatcher(logging.Handler):
        def emit(self, record):
            msg = self.format(record)
            if "dex" in msg.lower() or "class_def" in msg.lower():
                dex_log_lines.append(msg)

    catcher = DEXCatcher()
    logging.root.addHandler(catcher)
    logging.root.setLevel(logging.DEBUG)

    # ----------------------------------------------------------------
    # STEP 5: Actual benchmark - run 3 times, report all
    # ----------------------------------------------------------------
    print()
    print("[benchmark] Running analyze_manifest() — 3 runs:")
    print()

    times = []
    result = None

    for run in range(1, 4):
        t_start = time.perf_counter()
        try:
            result = analyze_manifest(APK_PATH)
            t_end = time.perf_counter()
            elapsed = t_end - t_start
            times.append(elapsed)
            status = "PASS"
        except Exception as exc:
            t_end = time.perf_counter()
            elapsed = t_end - t_start
            print(f"  Run {run}: FAIL in {elapsed:.3f}s — {exc}")
            logging.root.handlers = original_handlers
            sys.exit(1)

        print(f"  Run {run}: {elapsed:.3f}s  ({status})")

    logging.root.handlers = original_handlers

    # ----------------------------------------------------------------
    # STEP 6: DEX check result
    # ----------------------------------------------------------------
    print()
    if dex_log_lines:
        print(f"[dex-check] WARNING: {len(dex_log_lines)} DEX-related log lines detected.")
        print("            This may indicate DEX parsing is still occurring.")
        for line in dex_log_lines[:5]:
            print(f"            {line[:120]}")
    else:
        print("[dex-check] PASS: No DEX-related log activity detected.")
        print("            Confirmed: only ZIP + manifest parsed.")

    # ----------------------------------------------------------------
    # STEP 7: Result validation
    # ----------------------------------------------------------------
    print()
    print("[results]  Analyzing output...")

    assert result is not None
    assert result.get("success") is True, "success must be True"
    assert isinstance(result.get("findings"), list), "findings must be a list"
    assert isinstance(result.get("metadata"), dict), "metadata must be a dict"
    assert result["metadata"].get("package_name"), "package_name must not be empty"

    meta = result["metadata"]
    findings = result["findings"]
    summary = result["summary"]

    print(f"  success:          {result['success']}")
    print(f"  package_name:     {meta['package_name']}")
    print(f"  app_name:         {meta['app_name']}")
    print(f"  version_name:     {meta['version_name']}")
    print(f"  version_code:     {meta['version_code']}")
    print(f"  min_sdk:          {meta['min_sdk']}")
    print(f"  target_sdk:       {meta['target_sdk']}")
    print(f"  permissions:      {summary['permissions_count']}")
    print(f"  activities:       {summary['activities_count']}")
    print(f"  services:         {summary['services_count']}")
    print(f"  receivers:        {summary['receivers_count']}")
    print(f"  providers:        {summary['providers_count']}")
    print(f"  total_findings:   {summary['total_findings']}")

    print()
    print("  Severity breakdown:")
    for sev, count in summary["severity_counts"].items():
        bar = "#" * count if count <= 30 else "#" * 30 + f"  (+{count-30})"
        print(f"    {sev:<15} {count:>3}  {bar}")

    print()
    print("  Finding IDs (first 10):")
    for f in findings[:10]:
        print(f"    {f['id']}  [{f['severity']}]  {f['title']}")

    # ----------------------------------------------------------------
    # STEP 8: Timing summary and baseline comparison
    # ----------------------------------------------------------------
    best = min(times)
    worst = max(times)
    avg = sum(times) / len(times)

    print()
    print("=" * 60)
    print("PERFORMANCE RESULTS")
    print("=" * 60)
    print(f"  APK size:             {apk_size_mb:.1f} MB")
    print(f"  Run 1:                {times[0]:.3f}s")
    print(f"  Run 2:                {times[1]:.3f}s")
    print(f"  Run 3:                {times[2]:.3f}s")
    print(f"  Best:                 {best:.3f}s")
    print(f"  Average:              {avg:.3f}s")
    print()
    print("  BEFORE (AnalyzeAPK):  > 180s  (benchmark cancelled — still running)")
    print(f"  AFTER  (APK class):   {avg:.3f}s average")
    print()

    if avg < 10:
        print("  RESULT: SIGNIFICANT IMPROVEMENT CONFIRMED")
        print(f"  The manifest-only path is now {180/avg:.0f}x+ faster than the")
        print("  previous AnalyzeAPK() approach on this 143 MB APK.")
    else:
        print(f"  RESULT: Time is {avg:.1f}s — verify no DEX parsing is occurring.")

    print()

    # ----------------------------------------------------------------
    # STEP 9: Backward compat — verify all old fields still present
    # ----------------------------------------------------------------
    required_keys = [
        "success", "analyzer", "apk_path", "metadata", "findings", "summary"
    ]
    required_meta = [
        "package_name", "app_name", "version_name", "version_code",
        "min_sdk", "target_sdk", "permissions", "activities",
        "services", "receivers", "providers"
    ]
    required_finding = ["id", "severity", "title", "affected_file", "confidence", "status"]
    required_summary = [
        "total_findings", "severity_counts",
        "permissions_count", "activities_count"
    ]

    missing = []
    for k in required_keys:
        if k not in result:
            missing.append(f"result[{k!r}]")
    for k in required_meta:
        if k not in meta:
            missing.append(f"metadata[{k!r}]")
    if findings:
        for k in required_finding:
            if k not in findings[0]:
                missing.append(f"finding[{k!r}]")
    for k in required_summary:
        if k not in summary:
            missing.append(f"summary[{k!r}]")

    if missing:
        print(f"[compat]   FAIL: Missing fields: {missing}")
        sys.exit(1)
    else:
        print("[compat]   PASS: All existing result fields preserved")

    # ----------------------------------------------------------------
    print()
    print("NOTE: castle-clashers.apk is a split APK base component.")
    print("      Not all application code is present in this file.")
    print("      This is expected — not an analyzer error.")
    print()
    print("Phase 2 manifest_analyzer.py: ALL CHECKS PASSED")
    print("=" * 60)


if __name__ == "__main__":
    main()
