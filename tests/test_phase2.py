r"""
Integration test: APK Hunter Phase 2.
Run from D:\APK-Hunter with:
    .venv\Scripts\python.exe tests\test_phase2.py
"""

import sys
import time

sys.path.insert(0, ".")

APK_PATH = r"test_apks/castle-clashers.apk"


def run():
    print("=== APK Hunter - Phase 2 Integration Test ===")
    print()
    errors = []

    # --- 1. Validation ---
    print("[1] APK validation...")
    try:
        from app.core.apk_loader import validate_apk_path
        validate_apk_path(APK_PATH)
        print("    PASS: validate_apk_path OK")
    except Exception as exc:
        errors.append(f"[1] validate_apk_path: {exc}")
        print(f"    FAIL: {exc}")

    # --- 2. Invalid file ---
    print("[2] Invalid APK rejection...")
    try:
        from app.core.apk_loader import validate_apk_path
        validate_apk_path("does_not_exist.apk")
        errors.append("[2] Should have raised FileNotFoundError")
        print("    FAIL: should have raised")
    except (FileNotFoundError, ValueError):
        print("    PASS: correctly rejected missing file")
    except Exception as exc:
        errors.append(f"[2] Wrong exception: {exc}")
        print(f"    FAIL wrong exception: {exc}")

    # --- 3. SHA-256 ---
    print("[3] SHA-256 calculation...")
    t0 = time.perf_counter()
    try:
        from app.core.apk_loader import calculate_sha256
        sha = calculate_sha256(APK_PATH)
        t1 = time.perf_counter()
        assert len(sha) == 64, "SHA-256 must be 64 hex chars"
        print(f"    PASS: {sha[:16]}...  ({t1 - t0:.3f}s)")
    except Exception as exc:
        t1 = time.perf_counter()
        errors.append(f"[3] SHA-256: {exc}")
        print(f"    FAIL: {exc}")
        sha = None

    # --- 4. Lightweight metadata load ---
    print("[4] Lightweight APK metadata (no DEX)...")
    t2 = time.perf_counter()
    try:
        from app.core.apk_loader import load_apk_metadata
        meta = load_apk_metadata(APK_PATH)
        t3 = time.perf_counter()
        assert meta.get("package_name"), "package_name must not be empty"
        print(f"    PASS: {t3 - t2:.3f}s")
        print(f"      package:     {meta['package_name']}")
        print(f"      app_name:    {meta['app_name']}")
        print(f"      min_sdk:     {meta['min_sdk']}")
        print(f"      target_sdk:  {meta['target_sdk']}")
        print(f"      permissions: {len(meta['permissions'])}")
    except Exception as exc:
        t3 = time.perf_counter()
        errors.append(f"[4] load_apk_metadata: {exc}")
        print(f"    FAIL: {exc}")
        meta = None

    # --- 5. PerformanceTracker ---
    print("[5] PerformanceTracker...")
    try:
        from app.core.performance import PerformanceTracker
        pt = PerformanceTracker()
        pt.start("test_stage")
        time.sleep(0.05)
        dur = pt.stop("test_stage")
        assert 0.03 < dur < 0.5, f"Unexpected duration: {dur}"
        total = pt.get_total_time()
        assert total > 0
        print(f"    PASS: stage={dur:.3f}s  total={total:.3f}s")
    except Exception as exc:
        errors.append(f"[5] PerformanceTracker: {exc}")
        print(f"    FAIL: {exc}")

    # --- 6. FindingManager ---
    print("[6] FindingManager deduplication...")
    try:
        from app.engine.finding_manager import FindingManager
        fm = FindingManager()
        f1 = {
            "severity": "High", "title": "Test Finding",
            "affected_file": "test.xml", "evidence": "evidence",
            "confidence": "High", "impact": "impact", "remediation": "fix",
        }
        r1 = fm.add(f1, "TEST")
        r2 = fm.add(f1, "TEST")  # duplicate
        assert r1 is True, "First add should succeed"
        assert r2 is False, "Duplicate should be rejected"
        assert fm.count() == 1
        print(f"    PASS: dedup working, count={fm.count()}")
    except Exception as exc:
        errors.append(f"[6] FindingManager: {exc}")
        print(f"    FAIL: {exc}")

    # --- 7. Quick Scan ---
    print("[7] Quick Scan end-to-end...")
    if meta is None or sha is None:
        print("    SKIP: metadata not available")
    else:
        t4 = time.perf_counter()
        try:
            from app.engine.quick_scan import run_quick_scan
            result = run_quick_scan(APK_PATH, meta, sha)
            t5 = time.perf_counter()
            assert result.get("success"), f"Quick scan not successful: {result}"
            assert isinstance(result.get("findings"), list)
            scan_time = t5 - t4
            print(f"    PASS: {scan_time:.3f}s  ({len(result['findings'])} findings)")
            sev = result["summary"]["severity_counts"]
            for s, c in sev.items():
                if c > 0:
                    print(f"      {s}: {c}")
            print("      Timings:")
            for k, v in result["summary"]["timings"].items():
                print(f"        {k}: {v:.3f}s")
        except Exception as exc:
            errors.append(f"[7] Quick Scan: {exc}")
            print(f"    FAIL: {exc}")
            result = None

    # --- 8. Scan cache write + read ---
    print("[8] Scan cache write / read...")
    if meta is None or sha is None or result is None:
        print("    SKIP: prior step failed")
    else:
        try:
            from app.core.scan_cache import save_cached_result, load_cached_result
            save_cached_result(sha, "quick", result)
            cached = load_cached_result(sha, "quick")
            assert cached is not None, "Cache returned None after write"
            assert len(cached.get("findings", [])) == len(result["findings"])
            print(f"    PASS: cache OK, findings={len(cached['findings'])}")
        except Exception as exc:
            errors.append(f"[8] Scan cache: {exc}")
            print(f"    FAIL: {exc}")

    # --- 9. Cache hit performance ---
    print("[9] Cache hit speed...")
    if sha is None:
        print("    SKIP")
    else:
        try:
            from app.core.scan_cache import load_cached_result
            t6 = time.perf_counter()
            cached2 = load_cached_result(sha, "quick")
            t7 = time.perf_counter()
            assert cached2 is not None
            print(f"    PASS: cache hit in {t7 - t6:.4f}s")
        except Exception as exc:
            errors.append(f"[9] Cache hit: {exc}")
            print(f"    FAIL: {exc}")

    # --- 10. Manifest analyzer (backward compat) ---
    print("[10] manifest_analyzer.analyze_manifest() (backward compat)...")
    t8 = time.perf_counter()
    try:
        from app.analyzers.manifest_analyzer import analyze_manifest
        mr = analyze_manifest(APK_PATH)
        t9 = time.perf_counter()
        assert mr.get("success"), "analyze_manifest did not return success"
        assert isinstance(mr.get("findings"), list)
        print(f"    PASS: {t9 - t8:.3f}s  ({len(mr['findings'])} findings)")
    except Exception as exc:
        t9 = time.perf_counter()
        errors.append(f"[10] analyze_manifest: {exc}")
        print(f"    FAIL: {exc}")

    # --- Summary ---
    print()
    print("=" * 50)
    if errors:
        print(f"FAILURES ({len(errors)}):")
        for e in errors:
            print(f"  - {e}")
        sys.exit(1)
    else:
        print("ALL TESTS PASSED")
        print()
        print("NOTE: castle-clashers.apk is a split APK base component.")
        print("Some code and assets from other split APKs are absent.")
        print("This is a known limitation, not an analyzer bug.")
        sys.exit(0)


if __name__ == "__main__":
    run()

