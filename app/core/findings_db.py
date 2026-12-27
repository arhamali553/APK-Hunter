"""SQLite WAL-backed findings storage, paginated queries, and resumable scan checkpoints.

Enables extreme-scale scans (100k+ findings, millions of lines, interrupted
directory/archive runs) with O(1) memory pagination, indexed filtering/sorting,
streaming exports, and safe checkpoint/resume on low-RAM Windows machines.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

from app.core.app_paths import get_data_root

_DB_LOCK = threading.Lock()
_CUSTOM_DB_DIR: Optional[Path] = None
_INITIALIZED_PATHS: set[str] = set()
_SQLITE_MAGIC = b"SQLite format 3\x00"

_SEV_RANK = {
    "Critical": 0,
    "High": 1,
    "Medium": 2,
    "Low": 3,
    "Informational": 4,
}
_CONF_RANK = {"High": 0, "Medium": 1, "Low": 2}


def _db_path() -> Path:
    base = _CUSTOM_DB_DIR if _CUSTOM_DB_DIR is not None else (get_data_root() / "results" / "db")
    base.mkdir(parents=True, exist_ok=True)
    return base / "findings.sqlite"


def _ensure_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        PRAGMA journal_mode=WAL;
        PRAGMA synchronous=NORMAL;
        PRAGMA temp_store=MEMORY;
        PRAGMA cache_size=-16384;
        PRAGMA mmap_size=67108864;

        CREATE TABLE IF NOT EXISTS scans (
            scan_id TEXT PRIMARY KEY,
            target TEXT,
            project_identity TEXT,
            scan_mode TEXT,
            status TEXT,
            partial INTEGER DEFAULT 0,
            limit_reason TEXT DEFAULT '',
            total_files INTEGER DEFAULT 0,
            processed_files INTEGER DEFAULT 0,
            failed_files INTEGER DEFAULT 0,
            skipped_files INTEGER DEFAULT 0,
            total_findings INTEGER DEFAULT 0,
            severity_counts_json TEXT DEFAULT '{}',
            resumed INTEGER DEFAULT 0,
            created_at REAL,
            updated_at REAL
        );

        CREATE TABLE IF NOT EXISTS findings (
            row_id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id TEXT NOT NULL,
            finding_id TEXT NOT NULL,
            rule_id TEXT,
            severity TEXT,
            severity_rank INTEGER DEFAULT 4,
            title TEXT,
            affected_file TEXT,
            line_number INTEGER DEFAULT 0,
            confidence TEXT,
            confidence_rank INTEGER DEFAULT 2,
            status TEXT,
            false_positive INTEGER DEFAULT 0,
            analysis_context TEXT,
            payload_json TEXT NOT NULL,
            UNIQUE(scan_id, finding_id)
        );

        CREATE INDEX IF NOT EXISTS idx_findings_scan_sev ON findings(scan_id, severity_rank, row_id);
        CREATE INDEX IF NOT EXISTS idx_findings_scan_rule ON findings(scan_id, rule_id);
        CREATE INDEX IF NOT EXISTS idx_findings_scan_file ON findings(scan_id, affected_file);
        CREATE INDEX IF NOT EXISTS idx_findings_scan_fp_sev ON findings(scan_id, false_positive, severity, row_id);
        CREATE INDEX IF NOT EXISTS idx_findings_scan_conf ON findings(scan_id, confidence_rank, row_id);

        CREATE TABLE IF NOT EXISTS scan_checkpoints (
            project_key TEXT NOT NULL,
            scan_mode TEXT NOT NULL,
            rel_path TEXT NOT NULL,
            file_sha256 TEXT,
            file_size INTEGER DEFAULT 0,
            status TEXT DEFAULT 'done',
            source_findings_json TEXT DEFAULT '[]',
            backend_findings_json TEXT DEFAULT '[]',
            updated_at REAL,
            PRIMARY KEY(project_key, scan_mode, rel_path)
        );
        """
    )


def _quarantine_corrupt_db(path: Path) -> None:
    """Preserve a corrupt SQLite DB and its WAL/SHM/journal sidecars before recreating."""
    ts = int(time.time() * 1000)
    backup = path.with_name(f"{path.stem}.corrupt.{ts}{path.suffix}")
    try:
        if path.exists():
            path.replace(backup)
    except OSError:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
    for suffix in ("-wal", "-shm", "-journal"):
        sidecar = Path(str(path) + suffix)
        if sidecar.exists():
            sidecar_backup = Path(str(backup) + suffix)
            try:
                sidecar.replace(sidecar_backup)
            except OSError:
                try:
                    sidecar.unlink(missing_ok=True)
                except OSError:
                    pass
    _INITIALIZED_PATHS.discard(str(path.resolve()))


def _is_valid_sqlite_header(path: Path) -> bool:
    try:
        if not path.exists() or path.stat().st_size == 0:
            return True
        with open(path, "rb") as fh:
            return fh.read(len(_SQLITE_MAGIC)) == _SQLITE_MAGIC
    except OSError:
        return False


def _execute_db(fn):
    """Run a DB callback inside `_DB_LOCK` & `_connect()`, recovering if page-level corruption occurs."""
    with _DB_LOCK:
        for attempt in range(2):
            try:
                with _connect() as conn:
                    return fn(conn)
            except sqlite3.DatabaseError:
                if attempt == 0:
                    _quarantine_corrupt_db(_db_path())
                    continue
                raise


def _build_findings_where(
    scan_id: str,
    *,
    search: str = "",
    severity: str = "",
    false_positive_only: Optional[bool] = None,
) -> Tuple[str, List[Any]]:
    where = ["scan_id = ?"]
    params: List[Any] = [str(scan_id)]
    if severity:
        where.append("severity = ?")
        params.append(severity)
    if false_positive_only is True:
        where.append("false_positive = 1")
    elif false_positive_only is False:
        where.append("false_positive = 0")
    q = (search or "").strip().lower()
    if q:
        escaped_q = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        like = f"%{escaped_q}%"
        where.append(
            "(LOWER(title) LIKE ? ESCAPE '\\' OR LOWER(rule_id) LIKE ? ESCAPE '\\' "
            "OR LOWER(affected_file) LIKE ? ESCAPE '\\' OR LOWER(finding_id) LIKE ? ESCAPE '\\' "
            "OR LOWER(severity) LIKE ? ESCAPE '\\' OR LOWER(status) LIKE ? ESCAPE '\\' "
            "OR LOWER(payload_json) LIKE ? ESCAPE '\\')"
        )
        params.extend([like, like, like, like, like, like, like])
    return " AND ".join(where), params


@contextmanager
def _connect() -> Iterator[sqlite3.Connection]:
    path = _db_path()
    resolved_key = str(path.resolve())
    if not _is_valid_sqlite_header(path):
        _quarantine_corrupt_db(path)

    needs_init = resolved_key not in _INITIALIZED_PATHS or not path.exists()
    conn = sqlite3.connect(str(path), timeout=15.0)
    try:
        conn.row_factory = sqlite3.Row
        if needs_init:
            try:
                _ensure_schema(conn)
            except sqlite3.DatabaseError:
                conn.close()
                _quarantine_corrupt_db(path)
                conn = sqlite3.connect(str(path), timeout=15.0)
                conn.row_factory = sqlite3.Row
                _ensure_schema(conn)
            _INITIALIZED_PATHS.add(resolved_key)
        else:
            conn.execute("PRAGMA temp_store=MEMORY;")
        yield conn
        conn.commit()
    except Exception:
        try:
            conn.rollback()
        except sqlite3.Error:
            pass
        raise
    finally:
        conn.close()


def store_scan_findings(
    scan_id: str,
    findings: Iterable[Dict[str, Any]],
    *,
    target: str = "",
    project_identity: str = "",
    scan_mode: str = "",
    status: str = "Completed",
    partial: bool = False,
    limit_reason: str = "",
    total_files: int = 0,
    processed_files: int = 0,
    failed_files: int = 0,
    skipped_files: int = 0,
    resumed: bool = False,
    batch_size: int = 1000,
) -> Dict[str, Any]:
    """Persist scan metadata and stream findings into SQLite in bounded batches."""
    sid = str(scan_id or f"SCAN-{int(time.time() * 1000)}")
    now = time.time()
    sev_counts = {k: 0 for k in _SEV_RANK}
    total_count = 0

    findings_seq = list(findings) if not isinstance(findings, (list, tuple)) else findings

    def _op(conn: sqlite3.Connection) -> Dict[str, Any]:
        nonlocal total_count, sev_counts
        sev_counts = {k: 0 for k in _SEV_RANK}
        total_count = 0
        conn.execute("DELETE FROM findings WHERE scan_id = ?", (sid,))

        batch: List[Tuple[Any, ...]] = []
        sql_insert = """
            INSERT OR IGNORE INTO findings (
                scan_id, finding_id, rule_id, severity, severity_rank,
                title, affected_file, line_number, confidence, confidence_rank,
                status, false_positive, analysis_context, payload_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """

        for idx, f in enumerate(findings_seq):
            if not isinstance(f, dict):
                continue
            fid = str(f.get("id") or f.get("finding_id") or f"ROW-{idx}")
            sev = str(f.get("severity") or "Informational").strip()
            if sev not in _SEV_RANK:
                sev = "Informational"
            conf = str(f.get("confidence") or "Medium").strip()
            if conf not in _CONF_RANK:
                conf = "Medium"
            is_fp = 1 if (
                f.get("false_positive") is True
                or str(f.get("status") or "").strip().lower() == "false positive"
            ) else 0
            try:
                line_no = int(f.get("line_number") or 0)
            except (TypeError, ValueError):
                line_no = 0

            row_tuple = (
                sid,
                fid,
                str(f.get("rule_id") or ""),
                sev,
                _SEV_RANK[sev],
                str(f.get("title") or ""),
                str(f.get("affected_file") or f.get("file_path") or ""),
                line_no,
                conf,
                _CONF_RANK[conf],
                str(f.get("status") or "Potential"),
                is_fp,
                str(f.get("analysis_context") or ""),
                json.dumps(f, default=str, ensure_ascii=False),
            )
            batch.append(row_tuple)
            sev_counts[sev] += 1
            total_count += 1
            if len(batch) >= batch_size:
                conn.executemany(sql_insert, batch)
                batch.clear()

        if batch:
            conn.executemany(sql_insert, batch)

        cur_actual = conn.execute(
            "SELECT COUNT(*) FROM findings WHERE scan_id = ?", (sid,)
        ).fetchone()
        stored_count = int(cur_actual[0]) if cur_actual else total_count

        conn.execute(
            """
            INSERT OR REPLACE INTO scans (
                scan_id, target, project_identity, scan_mode, status, partial,
                limit_reason, total_files, processed_files, failed_files, skipped_files,
                total_findings, severity_counts_json, resumed, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, COALESCE((SELECT created_at FROM scans WHERE scan_id = ?), ?), ?)
            """,
            (
                sid,
                target,
                project_identity,
                scan_mode,
                status,
                1 if partial else 0,
                limit_reason,
                int(total_files),
                int(processed_files),
                int(failed_files),
                int(skipped_files),
                stored_count,
                json.dumps(sev_counts),
                1 if resumed else 0,
                sid,
                now,
                now,
            ),
        )
        return stored_count

    stored_count = _execute_db(_op)

    return {
        "scan_id": sid,
        "stored_findings": stored_count,
        "severity_counts": sev_counts,
        "partial": bool(partial),
    }


def count_findings(
    scan_id: str,
    *,
    search: str = "",
    severity: str = "",
    false_positive_only: Optional[bool] = None,
) -> int:
    where_sql, params = _build_findings_where(
        scan_id,
        search=search,
        severity=severity,
        false_positive_only=false_positive_only,
    )
    sql = f"SELECT COUNT(*) FROM findings WHERE {where_sql}"

    def _op(conn: sqlite3.Connection) -> int:
        row = conn.execute(sql, params).fetchone()
        return int(row[0]) if row else 0

    return _execute_db(_op)


_SORT_COL_SQL = {
    0: "LOWER(finding_id)",
    1: "severity_rank",
    2: "LOWER(title)",
    3: "LOWER(affected_file)",
    4: "confidence_rank",
    5: "LOWER(status)",
}


def query_findings_page(
    scan_id: str,
    *,
    offset: int = 0,
    limit: int = 250,
    search: str = "",
    severity: str = "",
    sort_col: int = 1,
    sort_desc: bool = False,
) -> Tuple[List[Dict[str, Any]], int]:
    """Fetch a single paginated slice of findings without loading the full scan into RAM."""
    where_sql, params = _build_findings_where(scan_id, search=search, severity=severity)
    sort_expr = _SORT_COL_SQL.get(int(sort_col), "severity_rank")
    direction = "DESC" if sort_desc else "ASC"

    def _op(conn: sqlite3.Connection) -> Tuple[int, List[sqlite3.Row]]:
        total_cnt = int(conn.execute(f"SELECT COUNT(*) FROM findings WHERE {where_sql}", params).fetchone()[0])
        fetched = conn.execute(
            f"SELECT payload_json, false_positive, status FROM findings WHERE {where_sql} "
            f"ORDER BY {sort_expr} {direction}, row_id ASC LIMIT ? OFFSET ?",
            [*params, max(1, int(limit)), max(0, int(offset))],
        ).fetchall()
        return total_cnt, fetched

    total, rows = _execute_db(_op)

    items: List[Dict[str, Any]] = []
    for r in rows:
        try:
            d = json.loads(r["payload_json"])
            if isinstance(d, dict):
                d["false_positive"] = bool(r["false_positive"])
                d["status"] = str(r["status"] or d.get("status") or "Potential")
                items.append(d)
        except (TypeError, ValueError):
            continue
    return items, total


def iter_findings_stream(
    scan_id: str,
    *,
    batch_size: int = 500,
    severities: Optional[Sequence[str]] = None,
    include_false_positives: bool = False,
) -> Iterator[Dict[str, Any]]:
    """Yield findings in fixed-size SQLite batches for O(1) memory exports."""
    where = ["scan_id = ?"]
    params: List[Any] = [str(scan_id)]
    if not include_false_positives:
        where.append("false_positive = 0")
    if severities:
        placeholders = ",".join("?" for _ in severities)
        where.append(f"severity IN ({placeholders})")
        params.extend(list(severities))

    where_sql = " AND ".join(where)
    last_row_id = 0
    step = max(50, int(batch_size))

    while True:
        def _op(conn: sqlite3.Connection, lrid=last_row_id) -> List[sqlite3.Row]:
            return conn.execute(
                f"SELECT row_id, payload_json, false_positive, status FROM findings "
                f"WHERE {where_sql} AND row_id > ? ORDER BY row_id ASC LIMIT ?",
                [*params, lrid, step],
            ).fetchall()

        rows = _execute_db(_op)
        if not rows:
            break
        for r in rows:
            last_row_id = int(r["row_id"])
            try:
                d = json.loads(r["payload_json"])
                if isinstance(d, dict):
                    d["false_positive"] = bool(r["false_positive"])
                    d["status"] = str(r["status"] or d.get("status") or "Potential")
                    yield d
            except (TypeError, ValueError):
                continue


def update_finding_fp_in_db(scan_id: str, finding_id: str, is_fp: bool) -> bool:
    if not scan_id or not finding_id:
        return False
    new_status = "False Positive" if is_fp else "Potential"

    def _op(conn: sqlite3.Connection) -> bool:
        cur = conn.execute(
            "UPDATE findings SET false_positive = ?, status = ? WHERE scan_id = ? AND finding_id = ?",
            (1 if is_fp else 0, new_status, str(scan_id), str(finding_id)),
        )
        return cur.rowcount > 0

    return _execute_db(_op)


def get_scan_summary(scan_id: str) -> Optional[Dict[str, Any]]:
    def _op(conn: sqlite3.Connection):
        return conn.execute("SELECT * FROM scans WHERE scan_id = ?", (str(scan_id),)).fetchone()

    row = _execute_db(_op)
    if not row:
        return None
    d = dict(row)
    try:
        d["severity_counts"] = json.loads(d.pop("severity_counts_json", "{}") or "{}")
    except (TypeError, ValueError):
        d["severity_counts"] = {}
    d["partial"] = bool(d.get("partial"))
    d["resumed"] = bool(d.get("resumed"))
    return d


# ---------------------------------------------------------------------------
# Resumable Scan Checkpoints
# ---------------------------------------------------------------------------

def save_checkpoint_batch(
    project_key: str,
    scan_mode: str,
    entries: List[Dict[str, Any]],
) -> int:
    """Persist per-file checkpoint entries mid-scan so interrupted scans can resume safely."""
    if not project_key or not entries:
        return 0
    now = time.time()
    rows = [
        (
            str(project_key),
            str(scan_mode),
            str(e.get("rel_path") or ""),
            str(e.get("sha256") or ""),
            int(e.get("file_size") or 0),
            str(e.get("status") or "done"),
            json.dumps(e.get("source_findings") or [], default=str),
            json.dumps(e.get("backend_findings") or [], default=str),
            now,
        )
        for e in entries
        if e.get("rel_path")
    ]
    if not rows:
        return 0

    def _op(conn: sqlite3.Connection) -> int:
        conn.executemany(
            """
            INSERT OR REPLACE INTO scan_checkpoints (
                project_key, scan_mode, rel_path, file_sha256, file_size,
                status, source_findings_json, backend_findings_json, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            rows,
        )
        return len(rows)

    return _execute_db(_op)


def load_checkpoint_map(project_key: str, scan_mode: str) -> Dict[str, Dict[str, Any]]:
    if not project_key:
        return {}

    def _op(conn: sqlite3.Connection) -> List[sqlite3.Row]:
        return conn.execute(
            "SELECT * FROM scan_checkpoints WHERE project_key = ? AND scan_mode = ?",
            (str(project_key), str(scan_mode)),
        ).fetchall()

    rows = _execute_db(_op)
    out: Dict[str, Dict[str, Any]] = {}
    for r in rows:
        try:
            out[str(r["rel_path"])] = {
                "sha256": str(r["file_sha256"] or ""),
                "file_size": int(r["file_size"] or 0),
                "status": str(r["status"] or "done"),
                "source_findings": json.loads(r["source_findings_json"] or "[]"),
                "backend_findings": json.loads(r["backend_findings_json"] or "[]"),
            }
        except (TypeError, ValueError):
            continue
    return out


def clear_checkpoint(project_key: str, scan_mode: Optional[str] = None) -> int:
    if not project_key:
        return 0

    def _op(conn: sqlite3.Connection) -> int:
        if scan_mode is not None:
            cur = conn.execute(
                "DELETE FROM scan_checkpoints WHERE project_key = ? AND scan_mode = ?",
                (str(project_key), str(scan_mode)),
            )
        else:
            cur = conn.execute(
                "DELETE FROM scan_checkpoints WHERE project_key = ?",
                (str(project_key),),
            )
        return int(cur.rowcount)

    return _execute_db(_op)


# ---------------------------------------------------------------------------
# Database Integrity, Backup & Restore
# ---------------------------------------------------------------------------

def verify_database_integrity(db_path: Optional[Path] = None) -> Tuple[bool, str]:
    """Run SQLite PRAGMA quick_check on the findings database."""
    target = Path(db_path) if db_path is not None else _db_path()
    if not target.exists():
        return True, "Database file not yet created."
    if not _is_valid_sqlite_header(target):
        return False, "Invalid SQLite file header."
    try:
        conn = sqlite3.connect(str(target), timeout=10.0)
        try:
            row = conn.execute("PRAGMA quick_check;").fetchone()
            status = str(row[0] if row else "").strip().lower()
            if status == "ok":
                return True, "ok"
            return False, f"SQLite quick_check failed: {status}"
        finally:
            conn.close()
    except sqlite3.DatabaseError as exc:
        return False, f"SQLite integrity check error: {exc}"


def _derive_backup_fernet(passphrase: str, salt: bytes):
    import base64
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.fernet import Fernet

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=480000,
    )
    key = base64.urlsafe_b64encode(kdf.derive(passphrase.encode("utf-8")))
    return Fernet(key)


_ENC_BACKUP_MAGIC = b"APKHBAK1"


def backup_database(
    backup_dir: Optional[Path] = None,
    *,
    encryption_passphrase: Optional[str] = None,
) -> Dict[str, Any]:
    """Create a consistent online backup of findings.sqlite with SHA-256 checksum and optional encryption."""
    import hashlib
    import os

    src_path = _db_path()
    if not src_path.exists():
        with _DB_LOCK:
            with _connect():
                pass

    dest_root = Path(backup_dir) if backup_dir is not None else (src_path.parent / "backups")
    dest_root.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d_%H%M%S")
    dest_path = dest_root / f"findings_backup_{stamp}_{int(time.time() * 1000) % 1000}.sqlite"

    with _DB_LOCK:
        with _connect() as src_conn:
            dst_conn = sqlite3.connect(str(dest_path), timeout=15.0)
            try:
                src_conn.backup(dst_conn)
                dst_conn.commit()
            finally:
                dst_conn.close()

    ok_chk, chk_msg = verify_database_integrity(dest_path)
    if not ok_chk:
        dest_path.unlink(missing_ok=True)
        raise RuntimeError(f"Backup failed integrity check: {chk_msg}")

    encrypted = False
    final_path = dest_path
    if encryption_passphrase:
        salt = os.urandom(16)
        fernet = _derive_backup_fernet(encryption_passphrase, salt)
        token = fernet.encrypt(dest_path.read_bytes())
        enc_path = dest_path.with_suffix(".sqlite.enc")
        enc_path.write_bytes(_ENC_BACKUP_MAGIC + salt + token)
        dest_path.unlink(missing_ok=True)
        final_path = enc_path
        encrypted = True

    digest = hashlib.sha256(final_path.read_bytes()).hexdigest()
    return {
        "backup_path": str(final_path),
        "sha256": digest,
        "size_bytes": final_path.stat().st_size,
        "verified": True,
        "encrypted": encrypted,
    }


def ensure_daily_backup(
    backup_dir: Optional[Path] = None,
    *,
    retention_days: int = 7,
    max_backups: int = 10,
    encryption_passphrase: Optional[str] = None,
) -> Dict[str, Any]:
    """Create today's backup if missing, prune expired backups, and alert on failure."""
    src_path = _db_path()
    dest_root = Path(backup_dir) if backup_dir is not None else (src_path.parent / "backups")
    dest_root.mkdir(parents=True, exist_ok=True)
    today_prefix = f"findings_backup_{time.strftime('%Y%m%d')}_"
    existing_today = sorted(dest_root.glob(f"{today_prefix}*.sqlite*"))

    result: Dict[str, Any]
    if existing_today:
        result = {"created": False, "backup_path": str(existing_today[-1]), "pruned": 0}
    else:
        try:
            info = backup_database(dest_root, encryption_passphrase=encryption_passphrase)
            result = {"created": True, **info, "pruned": 0}
        except Exception as exc:
            try:
                from app.core.observability import log_app_event
                log_app_event("database_backup_failed", level="ERROR", details={"error": str(exc)})
            except Exception:
                pass
            raise

    # Retention pruning
    cutoff = time.time() - max(1, int(retention_days)) * 86400
    all_baks = sorted(
        list(dest_root.glob("findings_backup_*.sqlite")) + list(dest_root.glob("findings_backup_*.sqlite.enc")),
        key=lambda p: p.stat().st_mtime,
    )
    pruned = 0
    while all_baks and (len(all_baks) > max(1, int(max_backups)) or all_baks[0].stat().st_mtime < cutoff):
        if len(all_baks) <= 1:
            break
        old = all_baks.pop(0)
        try:
            old.unlink()
            pruned += 1
        except OSError:
            break
    result["pruned"] = pruned
    return result


def restore_database(
    backup_path: Path,
    *,
    expected_sha256: Optional[str] = None,
    encryption_passphrase: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify and atomically restore findings.sqlite from a plain or encrypted backup file."""
    import hashlib
    import os
    import tempfile

    src = Path(backup_path)
    if not src.is_file():
        raise FileNotFoundError(f"Backup file does not exist: {src}")

    raw_bytes = src.read_bytes()
    if expected_sha256:
        actual = hashlib.sha256(raw_bytes).hexdigest()
        if actual.lower() != expected_sha256.strip().lower():
            raise ValueError("Backup SHA-256 verification failed; restore aborted.")

    temp_plain: Optional[Path] = None
    sqlite_src = src
    try:
        if raw_bytes.startswith(_ENC_BACKUP_MAGIC):
            if not encryption_passphrase:
                raise ValueError("Encrypted backup requires encryption_passphrase.")
            salt = raw_bytes[len(_ENC_BACKUP_MAGIC) : len(_ENC_BACKUP_MAGIC) + 16]
            token = raw_bytes[len(_ENC_BACKUP_MAGIC) + 16 :]
            fernet = _derive_backup_fernet(encryption_passphrase, salt)
            plain_bytes = fernet.decrypt(token)
            fd, tmp_name = tempfile.mkstemp(prefix="apkh_restore_", suffix=".sqlite")
            os.close(fd)
            temp_plain = Path(tmp_name)
            temp_plain.write_bytes(plain_bytes)
            sqlite_src = temp_plain

        ok_chk, chk_msg = verify_database_integrity(sqlite_src)
        if not ok_chk:
            raise ValueError(f"Backup failed SQLite integrity check ({chk_msg}); restore aborted.")

        dest = _db_path()
        with _DB_LOCK:
            _INITIALIZED_PATHS.discard(str(dest.resolve()))
            for suffix in ("-wal", "-shm", "-journal"):
                Path(str(dest) + suffix).unlink(missing_ok=True)
            src_conn = sqlite3.connect(str(sqlite_src), timeout=15.0)
            dst_conn = sqlite3.connect(str(dest), timeout=15.0)
            try:
                src_conn.backup(dst_conn)
                dst_conn.commit()
            finally:
                dst_conn.close()
                src_conn.close()

        return {"restored": True, "database_path": str(dest), "source_backup": str(src)}
    finally:
        if temp_plain is not None:
            temp_plain.unlink(missing_ok=True)
