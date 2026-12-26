"""
Lightweight performance timing and resource profiling utility for APK Hunter.

Thread safety: each scan worker creates its own PerformanceTracker instance,
so no locking is required.
"""

from __future__ import annotations

import ctypes
import os
import time
from typing import Any, Dict, Optional


def get_process_memory_mb(*, peak: bool = False) -> float:
    """Return process working-set memory in MB via Windows psapi (stdlib only).

    Note: GetCurrentProcess() returns a pseudo-handle (-1) that does not
    require CloseHandle(). When ``peak=True``, returns PeakWorkingSetSize.
    """
    if os.name == "nt":
        try:
            class _PROCESS_MEMORY_COUNTERS(ctypes.Structure):
                _fields_ = [
                    ("cb", ctypes.c_ulong),
                    ("PageFaultCount", ctypes.c_ulong),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            counters = _PROCESS_MEMORY_COUNTERS()
            counters.cb = ctypes.sizeof(_PROCESS_MEMORY_COUNTERS)
            kernel32 = ctypes.windll.kernel32
            psapi = ctypes.windll.psapi
            kernel32.GetCurrentProcess.restype = ctypes.c_void_p
            psapi.GetProcessMemoryInfo.argtypes = [
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.c_ulong,
            ]
            handle = kernel32.GetCurrentProcess()
            if psapi.GetProcessMemoryInfo(
                handle, ctypes.byref(counters), counters.cb
            ):
                raw = counters.PeakWorkingSetSize if peak else counters.WorkingSetSize
                return round(raw / (1024 * 1024), 2)
        except Exception:
            pass
    return 0.0


class PerformanceTracker:
    """
    Records wall-clock durations, counters, and peak memory for scan stages.
    When ``enabled=False``, profiling calls are near-zero-overhead no-ops.
    """

    def __init__(self, *, enabled: bool = True) -> None:
        self.enabled: bool = bool(enabled)
        self._start_time: float = time.perf_counter()
        self._timings: Dict[str, dict] = {}
        self._metrics: Dict[str, Any] = {
            "files_processed": 0,
            "cache_hits": 0,
            "cache_misses": 0,
            "findings_generated": 0,
            "working_set_mb": get_process_memory_mb(peak=False) if self.enabled else 0.0,
            "peak_memory_mb": get_process_memory_mb(peak=True) if self.enabled else 0.0,
        }

    def start(self, name: str) -> None:
        """Mark the start of a named stage."""
        if not self.enabled:
            return
        self._timings[name] = {
            "start": time.perf_counter(),
            "duration": None,
            "error": False,
        }

    def stop(self, name: str, *, error: bool = False) -> float:
        """Mark the end of a named stage and sample peak memory."""
        if not self.enabled or name not in self._timings:
            return 0.0
        entry = self._timings[name]
        if entry["duration"] is not None:
            return entry["duration"]
        duration = round(time.perf_counter() - entry["start"], 4)
        entry["duration"] = duration
        entry["error"] = error
        self.sample_memory()
        return duration

    def set_metric(self, key: str, value: Any) -> None:
        if not self.enabled:
            return
        self._metrics[key] = value

    def increment(self, key: str, delta: int = 1) -> None:
        if not self.enabled:
            return
        self._metrics[key] = int(self._metrics.get(key, 0) or 0) + delta

    def sample_memory(self) -> float:
        if not self.enabled:
            return 0.0
        cur = get_process_memory_mb(peak=False)
        peak = get_process_memory_mb(peak=True)
        self._metrics["working_set_mb"] = cur
        if peak > float(self._metrics.get("peak_memory_mb", 0.0) or 0.0):
            self._metrics["peak_memory_mb"] = peak
        return peak

    def get(self, name: str) -> Optional[float]:
        entry = self._timings.get(name)
        if entry is None:
            return None
        return entry.get("duration")

    def get_total_time(self) -> float:
        return round(time.perf_counter() - self._start_time, 4)

    def all_timings(self) -> Dict[str, float]:
        return {
            name: entry["duration"]
            for name, entry in self._timings.items()
            if entry["duration"] is not None
        }

    def all_metrics(self) -> Dict[str, Any]:
        return dict(self._metrics)

    def summary(self) -> str:
        lines = ["Performance Summary:"]
        for name, entry in self._timings.items():
            duration = entry.get("duration")
            if duration is None:
                status = "  (running)"
            elif entry.get("error"):
                status = f"  {duration:.3f}s  [ERROR]"
            else:
                status = f"  {duration:.3f}s"
            lines.append(f"  {name}: {status}")
        lines.append(f"  TOTAL: {self.get_total_time():.3f}s")
        lines.append(
            f"  FILES: {self._metrics['files_processed']} | "
            f"CACHE HITS/MISSES: {self._metrics['cache_hits']}/{self._metrics['cache_misses']} | "
            f"PEAK MEM: {self._metrics['peak_memory_mb']} MB"
        )
        return "\n".join(lines)

    def has_errors(self) -> bool:
        return any(e.get("error") for e in self._timings.values())
