"""Adaptive system resource monitoring and budget enforcement for APK Hunter.

Inspects live RAM, CPU, and disk availability via `psutil` (with safe stdlib
fallbacks) and dynamically sizes worker concurrency, read chunk sizes, and
safety ceilings so extreme-scale scans run reliably on low-resource PCs (e.g.
8 GB RAM / older CPUs) without exhausting operating-system resources.
"""

from __future__ import annotations

import json
import os
import shutil
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from app.core.app_paths import get_data_root

_BUDGET_LOCK = threading.Lock()
_CUSTOM_BUDGET_DIR: Optional[Path] = None


def _budget_path() -> Path:
    base = _CUSTOM_BUDGET_DIR if _CUSTOM_BUDGET_DIR is not None else (get_data_root() / "results" / "settings")
    base.mkdir(parents=True, exist_ok=True)
    return base / "resource_budget.json"


@dataclass
class ResourceBudget:
    """Configurable safety & throughput budget for extreme-scale analysis."""

    adaptive_mode: bool = True
    allow_large_uploads: bool = True   # Allow >100 MB APK/ZIP uploads up to 2 GB RAM/disk cap
    memory_limit_mb: int = 1024         # Soft RSS cap for scan process (0 = auto)
    max_ram_percent: float = 82.0       # Pause/throttle if system RAM % exceeds this
    min_free_disk_mb: int = 512         # Abort archive extraction/temp writes below this
    cpu_cap_percent: float = 85.0       # Concurrency throttling threshold
    time_budget_seconds: float = 0.0    # 0 = unlimited
    max_workers: int = 0                # 0 = auto based on CPU + free RAM
    chunk_size_bytes: int = 0           # 0 = auto (256 KB .. 4 MB)
    max_nesting_depth: int = 3          # Bounded nested archive inspection depth
    max_archive_entries: int = 100000   # Extreme-scale archive entry ceiling
    max_expanded_bytes: int = 4 * 1024 * 1024 * 1024  # 4 GB expanded safety cap
    max_upload_bytes: int = 2 * 1024 * 1024 * 1024    # 2 GB adaptive upload ceiling
    max_single_source_bytes: int = 64 * 1024 * 1024   # 64 MB streaming per-file cap
    stream_chunk_lines: int = 50000     # Progress & cancel check cadence

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ResourceBudget":
        defaults = cls().to_dict()
        merged: Dict[str, Any] = {}
        for k, v in defaults.items():
            raw = data.get(k, v) if isinstance(data, dict) else v
            try:
                if isinstance(v, bool):
                    merged[k] = bool(raw)
                elif isinstance(v, int):
                    merged[k] = int(raw)
                elif isinstance(v, float):
                    merged[k] = float(raw)
                else:
                    merged[k] = raw
            except (TypeError, ValueError):
                merged[k] = v
        return cls(**merged)


def load_resource_budget() -> ResourceBudget:
    with _BUDGET_LOCK:
        path = _budget_path()
        if not path.is_file():
            return ResourceBudget()
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                return ResourceBudget.from_dict(raw)
        except (OSError, ValueError, TypeError):
            pass
        return ResourceBudget()


def save_resource_budget(budget: ResourceBudget | Dict[str, Any]) -> ResourceBudget:
    obj = budget if isinstance(budget, ResourceBudget) else ResourceBudget.from_dict(budget)
    path = _budget_path()
    tmp = path.with_suffix(f".tmp.{os.getpid()}.{threading.get_ident()}")
    with _BUDGET_LOCK:
        tmp.write_text(json.dumps(obj.to_dict(), indent=2), encoding="utf-8")
        os.replace(tmp, path)
    return obj


def sample_system_resources(target_path: Optional[str | Path] = None) -> Dict[str, Any]:
    """Sample live process RSS, OS memory, CPU count/load, and free disk space."""
    rss_mb = 0.0
    total_ram_mb = 8192.0
    avail_ram_mb = 2048.0
    ram_percent = 50.0
    cpu_percent = 0.0
    cpu_count = max(1, os.cpu_count() or 2)

    try:
        import psutil

        vm = psutil.virtual_memory()
        total_ram_mb = round(vm.total / (1024 * 1024), 1)
        avail_ram_mb = round(vm.available / (1024 * 1024), 1)
        ram_percent = float(vm.percent)
        rss_mb = round(psutil.Process(os.getpid()).memory_info().rss / (1024 * 1024), 2)
        cpu_percent = float(psutil.cpu_percent(interval=None))
    except Exception:
        pass

    disk_target = Path(target_path) if target_path else get_data_root()
    try:
        probe = disk_target if disk_target.exists() else get_data_root()
        usage = shutil.disk_usage(probe)
        free_disk_mb = round(usage.free / (1024 * 1024), 1)
    except OSError:
        free_disk_mb = 1024.0

    return {
        "rss_mb": rss_mb,
        "total_ram_mb": total_ram_mb,
        "avail_ram_mb": avail_ram_mb,
        "ram_percent": ram_percent,
        "cpu_percent": cpu_percent,
        "cpu_count": cpu_count,
        "free_disk_mb": free_disk_mb,
    }


class AdaptiveResourceManager:
    """Computes safe concurrency/chunk parameters and enforces runtime budgets."""

    def __init__(
        self,
        budget: Optional[ResourceBudget] = None,
        *,
        target_path: Optional[str | Path] = None,
    ) -> None:
        self.budget = budget or load_resource_budget()
        self.target_path = target_path
        self._start_time = time.monotonic()

    def snapshot(self) -> Dict[str, Any]:
        return sample_system_resources(self.target_path)

    def recommended_workers(self) -> int:
        """Choose bounded worker thread count suited to CPU and free memory."""
        snap = self.snapshot()
        cpus = int(snap["cpu_count"])
        avail_mb = float(snap["avail_ram_mb"])

        if self.budget.max_workers > 0:
            cap = self.budget.max_workers
        else:
            # Leave at least 1 core for UI/OS on 2-4 core laptops; cap at 6.
            cap = max(1, min(6, cpus - 1 if cpus > 2 else cpus))

        if avail_mb < 512 or float(snap["ram_percent"]) >= self.budget.max_ram_percent:
            return 1
        if avail_mb < 1200:
            return min(cap, 2)
        if float(snap["cpu_percent"]) > self.budget.cpu_cap_percent:
            return max(1, cap // 2)
        return max(1, cap)

    def recommended_chunk_bytes(self) -> int:
        """Choose streaming I/O buffer size (256 KB on constrained systems .. 2 MB)."""
        if self.budget.chunk_size_bytes > 0:
            return max(64 * 1024, self.budget.chunk_size_bytes)
        avail_mb = float(self.snapshot()["avail_ram_mb"])
        if avail_mb < 768:
            return 256 * 1024
        if avail_mb < 2048:
            return 512 * 1024
        return 1024 * 1024

    def adaptive_upload_limit_bytes(self) -> int:
        """Return safe upload/archive ceiling proportional to available disk & RAM."""
        snap = self.snapshot()
        free_disk_bytes = int(max(0.0, snap["free_disk_mb"] - self.budget.min_free_disk_mb) * 1024 * 1024)
        # Never consume more than 50% of remaining safe free disk or configured ceiling
        safe_disk_cap = max(100 * 1024 * 1024, free_disk_bytes // 2)
        return min(self.budget.max_upload_bytes, safe_disk_cap)

    def check_budget(self, *, require_disk_mb: int = 0) -> Tuple[bool, str]:
        """Check whether memory, disk, and time budgets allow continuing.

        Returns `(True, "")` when healthy, or `(False, reason)` when a resource
        ceiling or time budget is exceeded so scans can degrade or stop cleanly.
        """
        if self.budget.time_budget_seconds > 0:
            elapsed = time.monotonic() - self._start_time
            if elapsed > self.budget.time_budget_seconds:
                return False, (
                    f"Time budget exceeded ({elapsed:.1f}s > {self.budget.time_budget_seconds:.1f}s)."
                )

        snap = self.snapshot()
        if self.budget.memory_limit_mb > 0 and snap["rss_mb"] > self.budget.memory_limit_mb:
            return False, (
                f"Process memory budget exceeded ({snap['rss_mb']:.1f} MB > {self.budget.memory_limit_mb} MB)."
            )
        if snap["ram_percent"] > max(95.0, self.budget.max_ram_percent + 8.0) and snap["avail_ram_mb"] < 192:
            return False, (
                f"System memory critically low ({snap['avail_ram_mb']:.0f} MB free, {snap['ram_percent']:.0f}% used)."
            )
        needed_disk = max(self.budget.min_free_disk_mb, require_disk_mb)
        if snap["free_disk_mb"] < needed_disk:
            return False, (
                f"Insufficient free disk space ({snap['free_disk_mb']:.0f} MB free < {needed_disk} MB required)."
            )
        return True, ""

    def should_throttle(self) -> bool:
        snap = self.snapshot()
        if snap["ram_percent"] >= self.budget.max_ram_percent:
            return True
        if snap["cpu_percent"] >= self.budget.cpu_cap_percent:
            return True
        return False
