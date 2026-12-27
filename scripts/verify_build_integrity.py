"""Generate and verify SHA-256 integrity manifests for APK Hunter build artifacts."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Dict, Tuple


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def generate_manifest(target_dir: Path, output_path: Path | None = None) -> Dict[str, str]:
    """Compute relative-path SHA-256 hashes for all files under `target_dir`."""
    root = Path(target_dir).resolve()
    if not root.is_dir():
        raise NotADirectoryError(f"Target directory does not exist: {root}")

    entries: Dict[str, str] = {}
    for fp in sorted(root.rglob("*")):
        if not fp.is_file():
            continue
        if output_path and fp.resolve() == Path(output_path).resolve():
            continue
        rel = fp.relative_to(root).as_posix()
        entries[rel] = _sha256_file(fp)

    if output_path is not None:
        Path(output_path).write_text(
            json.dumps({"root": root.name, "files": entries}, indent=2),
            encoding="utf-8",
        )
    return entries


def verify_manifest(target_dir: Path, manifest_path: Path) -> Tuple[bool, list[str]]:
    """Verify all files in `target_dir` against a saved SHA-256 manifest."""
    root = Path(target_dir).resolve()
    data = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    expected = data.get("files") or {}
    errors: list[str] = []

    for rel, exp_hash in expected.items():
        fp = (root / rel).resolve()
        if not fp.is_relative_to(root) or not fp.is_file():
            errors.append(f"Missing file: {rel}")
            continue
        actual = _sha256_file(fp)
        if actual != exp_hash:
            errors.append(f"Checksum mismatch: {rel}")

    return len(errors) == 0, errors


if __name__ == "__main__":
    if len(sys.argv) < 3:
        raise SystemExit("Usage: verify_build_integrity.py <generate|verify> <dir> [manifest.json]")
    cmd = sys.argv[1].lower()
    tdir = Path(sys.argv[2])
    mpath = Path(sys.argv[3]) if len(sys.argv) > 3 else (tdir / "SHA256SUMS.json")
    if cmd == "generate":
        manifest = generate_manifest(tdir, mpath)
        print(f"Generated manifest ({len(manifest)} files): {mpath}")
    elif cmd == "verify":
        ok, errs = verify_manifest(tdir, mpath)
        if not ok:
            print("FAILED:", errs)
            raise SystemExit(1)
        print(f"VERIFIED: {mpath}")
    else:
        raise SystemExit(f"Unknown command: {cmd}")
