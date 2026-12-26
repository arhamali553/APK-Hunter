"""Optional YARA rule scanning engine for APK Hunter.

Uses `yara-python` if installed; otherwise reports `available=False` cleanly
without faking YARA execution. Also supports loading local `.yar`/`.yara`
rule packs safely with size and syntax validation.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

try:
    import yara as _yara  # type: ignore
except ImportError:  # pragma: no cover - optional dependency
    _yara = None  # type: ignore

_DEFAULT_RULES_DIR: Optional[Path] = None
_MAX_YARA_FILE_BYTES = 2 * 1024 * 1024


def is_yara_available() -> bool:
    return _yara is not None


def get_yara_status() -> Dict[str, Any]:
    return {
        "available": is_yara_available(),
        "engine": "yara-python" if is_yara_available() else "not_installed",
        "reason": "" if is_yara_available() else "Optional package 'yara-python' is not installed in this environment.",
    }


@dataclass
class YaraMatchResult:
    rule: str
    namespace: str
    tags: List[str] = field(default_factory=list)
    meta: Dict[str, Any] = field(default_factory=dict)
    target: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule": self.rule,
            "namespace": self.namespace,
            "tags": list(self.tags),
            "meta": dict(self.meta),
            "target": self.target,
        }


def compile_yara_rules(rule_paths: Sequence[Path]) -> tuple[Any, List[str]]:
    """Compile local `.yar`/`.yara` rule files if `yara-python` is available."""
    errors: List[str] = []
    if _yara is None:
        return None, ["yara-python is not installed."]

    filepaths: Dict[str, str] = {}
    for idx, rp in enumerate(rule_paths):
        p = Path(rp)
        if not p.exists() or not p.is_file():
            errors.append(f"Rule file not found: {p}")
            continue
        if p.suffix.lower() not in (".yar", ".yara"):
            errors.append(f"Skipped unsupported rule extension: {p.name}")
            continue
        if p.stat().st_size > _MAX_YARA_FILE_BYTES:
            errors.append(f"Rule file too large (>2 MB): {p.name}")
            continue
        filepaths[f"rule_{idx}_{p.stem}"] = str(p)

    if not filepaths:
        return None, errors

    try:
        compiled = _yara.compile(filepaths=filepaths)
        return compiled, errors
    except Exception as exc:
        errors.append(f"YARA compilation failed: {exc}")
        return None, errors


def scan_bytes_with_yara(
    data: bytes,
    *,
    compiled_rules: Any = None,
    rule_paths: Optional[Sequence[Path]] = None,
    target_label: str = "",
    timeout_seconds: int = 10,
) -> Dict[str, Any]:
    if _yara is None:
        return {
            "available": False,
            "executed": False,
            "matches": [],
            "errors": ["yara-python is not installed."],
        }

    rules = compiled_rules
    errors: List[str] = []
    if rules is None and rule_paths:
        rules, errors = compile_yara_rules(rule_paths)
    if rules is None:
        return {
            "available": True,
            "executed": False,
            "matches": [],
            "errors": errors or ["No compiled YARA rules provided."],
        }

    try:
        raw_matches = rules.match(data=data, timeout=timeout_seconds)
        matches = [
            YaraMatchResult(
                rule=str(getattr(m, "rule", "")),
                namespace=str(getattr(m, "namespace", "")),
                tags=list(getattr(m, "tags", []) or []),
                meta=dict(getattr(m, "meta", {}) or {}),
                target=target_label,
            ).to_dict()
            for m in raw_matches
        ]
        return {"available": True, "executed": True, "matches": matches, "errors": errors}
    except Exception as exc:
        errors.append(f"YARA scan error: {exc}")
        return {"available": True, "executed": False, "matches": [], "errors": errors}

