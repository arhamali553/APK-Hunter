"""
Test for app/core/performance.py
Run from D:/APK-Hunter:
    .venv/Scripts/python.exe tests/test_performance.py
"""

import sys
import time

sys.path.insert(0, ".")


def main():
    print("=" * 55)
    print("PerformanceTracker — Verification Test")
    print("=" * 55)
    failures = []

    # --- 1. Import ---
    try:
        from app.core.performance import PerformanceTracker
        print("[import]     PASS")
    except ImportError as exc:
        print(f"[import]     FAIL: {exc}")
        sys.exit(1)

    # --- 2. Basic start/stop ---
    tracker = PerformanceTracker()

    tracker.start("manifest_analyzer")
    time.sleep(0.12)
    d1 = tracker.stop("manifest_analyzer")

    tracker.start("permission_analyzer")
    time.sleep(0.07)
    d2 = tracker.stop("permission_analyzer")

    tracker.start("component_analyzer")
    time.sleep(0.05)
    d3 = tracker.stop("component_analyzer")

    total = tracker.get_total_time()

    # Validate durations are plausible
    for label, val, lo, hi in [
        ("manifest_analyzer", d1, 0.10, 0.50),
        ("permission_analyzer", d2, 0.05, 0.40),
        ("component_analyzer", d3, 0.03, 0.30),
    ]:
        if lo <= val <= hi:
            print(f"[timing]     PASS  {label}: {val:.4f}s")
        else:
            msg = f"{label}: {val:.4f}s outside [{lo}, {hi}]"
            failures.append(msg)
            print(f"[timing]     FAIL  {msg}")

    if total <= 0:
        failures.append("get_total_time() returned <= 0")
        print(f"[total]      FAIL: {total}")
    else:
        print(f"[total]      PASS  get_total_time(): {total:.4f}s")

    # --- 3. all_timings() ---
    timings = tracker.all_timings()
    expected_keys = {"manifest_analyzer", "permission_analyzer", "component_analyzer"}
    if set(timings.keys()) == expected_keys:
        print(f"[all_timings] PASS  keys: {sorted(timings.keys())}")
    else:
        failures.append(f"all_timings keys mismatch: {set(timings.keys())}")
        print(f"[all_timings] FAIL")

    # --- 4. get() for completed and missing stages ---
    if tracker.get("manifest_analyzer") == d1:
        print("[get]        PASS  get() returns correct duration")
    else:
        failures.append("get() returned wrong value")
        print("[get]        FAIL")

    if tracker.get("nonexistent_stage") is None:
        print("[get-miss]   PASS  get() returns None for unknown stage")
    else:
        failures.append("get() should return None for unknown stage")
        print("[get-miss]   FAIL")

    # --- 5. Double-stop safety (must not overwrite first result) ---
    first = tracker.get("manifest_analyzer")
    tracker.stop("manifest_analyzer")
    second = tracker.get("manifest_analyzer")
    if first == second:
        print("[double-stop] PASS  repeated stop() does not overwrite")
    else:
        failures.append("Double stop overwrote the duration")
        print("[double-stop] FAIL")

    # --- 6. Stop on never-started stage ---
    result = tracker.stop("was_never_started")
    if result == 0.0:
        print("[stop-miss]  PASS  stop() on unknown stage returns 0.0")
    else:
        failures.append(f"stop() on unknown returned {result!r}")
        print("[stop-miss]  FAIL")

    # --- 7. error flag ---
    tracker.start("failing_stage")
    time.sleep(0.02)
    tracker.stop("failing_stage", error=True)
    if tracker.has_errors():
        print("[error-flag] PASS  has_errors() correctly detects error stage")
    else:
        failures.append("has_errors() returned False after error stop")
        print("[error-flag] FAIL")

    # --- 8. summary() ---
    s = tracker.summary()
    if "manifest_analyzer" in s and "TOTAL" in s and "[ERROR]" in s:
        print("[summary]    PASS  summary() contains expected content")
    else:
        failures.append(f"summary() output unexpected: {s[:80]}")
        print("[summary]    FAIL")

    # --- 9. Display the full summary ---
    print()
    print("--- Full tracker.summary() output ---")
    print(s)
    print("--- all_timings() dict ---")
    for k, v in tracker.all_timings().items():
        print(f"  {k}: {v:.4f}s")

    # --- Result ---
    print()
    print("=" * 55)
    if failures:
        print(f"FAILURES ({len(failures)}):")
        for f in failures:
            print(f"  - {f}")
        sys.exit(1)
    else:
        print("ALL TESTS PASSED")
    print("=" * 55)


if __name__ == "__main__":
    main()

