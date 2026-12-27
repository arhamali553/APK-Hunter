"""Structured application logging and system health / readiness checks."""

from __future__ import annotations

import json
import logging
import os
import shutil
import threading
import uuid
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.core.app_paths import get_data_root
from app.core.reporting import redact_sensitive_text

_LOGGER_LOCK = threading.Lock()
_CUSTOM_LOG_DIR: Optional[Path] = None
_APP_LOGGER: Optional[logging.Logger] = None
_APP_LOG_PATH: Optional[Path] = None
_METRICS_LOCK = threading.Lock()
_LATENCIES_MS: Dict[str, List[float]] = {}
_COUNTERS: Dict[str, int] = {}


def _logs_dir() -> Path:
    base = _CUSTOM_LOG_DIR if _CUSTOM_LOG_DIR is not None else (get_data_root() / "logs")
    base.mkdir(parents=True, exist_ok=True)
    return base


def get_app_logger() -> logging.Logger:
    """Return a rotating structured logger writing redacted JSON lines."""
    global _APP_LOGGER, _APP_LOG_PATH
    with _LOGGER_LOCK:
        log_path = _logs_dir() / "apk_hunter.log.jsonl"
        if _APP_LOGGER is not None and _APP_LOG_PATH == log_path:
            return _APP_LOGGER

        logger = logging.getLogger("apk_hunter")
        logger.setLevel(logging.INFO)
        logger.propagate = False
        for h in list(logger.handlers):
            logger.removeHandler(h)
            try:
                h.close()
            except Exception:
                pass

        handler = RotatingFileHandler(
            log_path,
            maxBytes=5 * 1024 * 1024,
            backupCount=3,
            encoding="utf-8",
        )
        handler.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(handler)
        _APP_LOGGER = logger
        _APP_LOG_PATH = log_path
        return logger


_SENSITIVE_KEY_TOKENS = ("password", "passwd", "secret", "token", "api_key", "apikey", "private_key", "auth", "credential")


def log_app_event(
    event: str,
    *,
    level: str = "INFO",
    details: Optional[Dict[str, Any]] = None,
    correlation_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Emit a structured, secret-redacted JSON log entry."""
    safe_details: Dict[str, Any] = {}
    for k, v in (details or {}).items():
        key_str = str(k)
        key_low = key_str.lower()
        if any(tok in key_low for tok in _SENSITIVE_KEY_TOKENS):
            safe_details[key_str] = "[REDACTED]"
        elif isinstance(v, str):
            safe_details[key_str] = redact_sensitive_text(v)
        elif isinstance(v, (int, float, bool)) or v is None:
            safe_details[key_str] = v
        else:
            safe_details[key_str] = redact_sensitive_text(str(v))

    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "level": str(level or "INFO").upper(),
        "event": redact_sensitive_text(str(event or "app_event")),
        "correlation_id": str(correlation_id or uuid.uuid4().hex[:12]),
        "pid": os.getpid(),
        "details": safe_details,
    }
    logger = get_app_logger()
    line = json.dumps(record, ensure_ascii=False)
    lvl = record["level"]
    if lvl in ("ERROR", "CRITICAL"):
        record_counter("errors_total")
        logger.error(line)
    elif lvl in ("WARN", "WARNING"):
        logger.warning(line)
    else:
        logger.info(line)
    return record


def record_latency(operation: str, duration_ms: float) -> None:
    """Record an operation latency sample (bounded to last 500 samples per operation)."""
    with _METRICS_LOCK:
        arr = _LATENCIES_MS.setdefault(str(operation), [])
        arr.append(max(0.0, float(duration_ms)))
        if len(arr) > 500:
            del arr[: len(arr) - 500]


def record_counter(name: str, delta: int = 1) -> int:
    with _METRICS_LOCK:
        _COUNTERS[str(name)] = _COUNTERS.get(str(name), 0) + int(delta)
        return _COUNTERS[str(name)]


def _percentile(sorted_vals: List[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(round((pct / 100.0) * (len(sorted_vals) - 1)))))
    return round(sorted_vals[idx], 3)


def get_observability_snapshot() -> Dict[str, Any]:
    """Return p50/p95/p99 latencies, counters, and cache stats."""
    from app.core.scan_cache import get_cache_stats

    with _METRICS_LOCK:
        lat_summary = {}
        for op, samples in _LATENCIES_MS.items():
            s = sorted(samples)
            lat_summary[op] = {
                "count": len(s),
                "p50_ms": _percentile(s, 50),
                "p95_ms": _percentile(s, 95),
                "p99_ms": _percentile(s, 99),
            }
        counters = dict(_COUNTERS)

    return {
        "latencies": lat_summary,
        "counters": counters,
        "cache": get_cache_stats(),
    }


def check_system_health() -> Dict[str, Any]:
    """Run local readiness & health checks across DB, disk, memory, and engines."""
    from app.core.findings_db import verify_database_integrity
    from app.core.resource_manager import AdaptiveResourceManager
    from app.core.yara_engine import get_yara_status
    from app.core.clamav_integration import get_clamav_status

    db_ok, db_msg = verify_database_integrity()
    rm = AdaptiveResourceManager()
    snap = rm.snapshot()
    budget_ok, budget_msg = rm.check_budget()

    data_root = get_data_root()
    writable = os.access(data_root, os.W_OK)
    try:
        disk = shutil.disk_usage(data_root)
        free_disk_gb = round(disk.free / (1024 ** 3), 2)
    except OSError:
        free_disk_gb = 0.0

    yara_st = get_yara_status()
    clam_st = get_clamav_status()

    overall_ok = bool(db_ok and writable and budget_ok)
    return {
        "healthy": overall_ok,
        "status": "ready" if overall_ok else "degraded",
        "database": {"ok": db_ok, "detail": db_msg},
        "data_root": {"path": str(data_root), "writable": writable, "free_disk_gb": free_disk_gb},
        "resources": {"ok": budget_ok, "detail": budget_msg, "snapshot": snap},
        "engines": {
            "yara_available": bool(yara_st.get("available")),
            "clamav_available": bool(clam_st.get("available")),
        },
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }
