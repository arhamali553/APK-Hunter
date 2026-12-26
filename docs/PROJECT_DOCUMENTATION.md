# APK Hunter — Project Documentation

Desktop security analysis platform for **Android APKs**, **source project ZIP archives**, and **backend/API codebases**, built with Python `3.12.3` and `PySide6 6.12.0`.

---

## 1. Architecture Overview

- **Entry Point**: `main.py` (`QApplication`, `setQuitOnLastWindowClosed(True)`, `MainWindow`).
- **Analyzers (`app/analyzers/`)**: Manifest, permission, source-code, and backend/API static analyzers. No uploaded APK or source archive is ever executed, installed, or contacted over the network.
- **Scan Engine (`app/engine/`)**:
  - `quick_scan.py`, `standard_scan.py`, `deep_scan.py`
  - `finding_manager.py` — Deterministic finding IDs, severity/confidence/proof separation (`Confirmed` vs `Potential` vs `Informational`), and persistent false-positive restoration.
- **Core Services (`app/core/`)**:
  - `app_paths.py` — Resolves bundled read-only assets (`sys._MEIPASS` when frozen) vs. writable runtime data (`%LOCALAPPDATA%\APK-Hunter\results\` when frozen; `<repo_root>\results\` in dev mode).
  - `theme.py` — Centralized SOC design system (obsidian/charcoal surfaces, Electric Cyan `#00D4FF` primary accent, Amber `#F5A623` secondary, Red `#FF4D4F` Critical, Orange `#FF8C2B` High, Green `#2ED573` Safe/Verified).
  - `reporting.py` — Offline HTML, JSON, SARIF 2.1.0, PDF (ReportLab), and CSV (formula-injection protected) exports with sensitive-data redaction and correlation metadata.
  - `performance.py`, `scan_cache.py`, `incremental_cache.py` — Lightweight profiling, bounded atomic caches, and rule/analyzer version invalidation.
  - `correlation.py`, `intelligence.py` — Cross-file correlation and context-aware confidence scoring.
  - `workspace.py`, `policy.py`, `audit.py`, `project_metadata.py`, `scan_history.py`, `false_positive_store.py` — Phase 9 enterprise governance and persistence.
- **GUI (`app/gui/`)**:
  - `main_window.py` — TopBar, collapsible Sidebar, `AnimatedStackedWidget`, APK Analysis page, Source/Backend Analysis page (`ProjectScanWorker` & `SourceBackendScanWorker`), and cooperative worker shutdown.
  - `dashboard_view.py` & `cyber_widgets.py` — SOC Command Center (`AnimatedDonutChart`, `AnimatedBarChart`, `AnimatedTrendLineChart`, `CyberNodeCanvas` 2.5D topology).
  - `findings_view.py`, `workspace_panels.py`, `history_view.py`, `workspace_view.py`, `policy_view.py`, `audit_view.py`, `governance_dashboard.py`, `settings_view.py`, `report_dialog.py`, `command_palette.py`.

---

## 2. Persistence & Runtime Storage (`results/`)

In development mode, data is stored under `<repo_root>\results\`. In frozen EXE mode (`APK-Hunter.exe`), writable data is stored under `%LOCALAPPDATA%\APK-Hunter\results\` (or `%APK_HUNTER_DATA_DIR%\results\` if set), never inside `_internal\` or `Program Files`:

- `results/history/scan_history.json` — Persistent scan history & snapshots
- `results/false_positives/false_positives.json` — Persistent false-positive IDs
- `results/workspaces/workspaces.json` — Logical workspace definitions (view filter only)
- `results/policies/policies.json` — Security policies (read-only evaluation; never mutates findings)
- `results/audit/audit_YYYY-QN.jsonl` — Append-only SHA-256 hash-chained audit logs
- `results/project_metadata/project_metadata.json` — Project ownership, criticality, and compliance tags
- `results/cache/` — Scan & incremental analysis caches

---

## 3. Governance Behavior & Known Limitations

- **Settings & Precedence**: Global preferences live in `QSettings` (`SettingsView`). Workspaces act as logical view filters (`All Workspaces` shows all projects without modifying global `QSettings`).
- **Policy Evaluation**: `evaluate_policy()` is strictly read-only and never mutates stored finding `severity`, `confidence`, or `status`.
- **Audit Trail**: SHA-256 `prev_hash` chaining is **tamper-evident**, not tamper-proof against an attacker with full filesystem access. Retention pruning (`_MAX_FILES = 4`) deletes older archives; `verify_integrity_detailed()` reports `retained_window_valid` separately and sets `continuous_integrity_verified=False` whenever predecessors are pruned or legacy gaps exist.
- **Schema Compatibility**: All Phase 9 JSON stores use `version: 1` with `.get()` defaults and load legacy records without requiring destructive migration.

---

## 4. Running & Testing

```powershell
cd D:\APK-Hunter
# Launch desktop application
.\.venv\Scripts\python.exe -m app.main

# Run full automated test suite (offscreen Qt)
$env:QT_QPA_PLATFORM="offscreen"
.\.venv\Scripts\python.exe -m pytest tests\ -q
```

## 5. Standalone Windows Packaging

Built using `APK-Hunter.spec` (PyInstaller `6.22.3`, 64-bit `onedir`):

```powershell
.\.venv\Scripts\python.exe -m PyInstaller --noconfirm --clean --distpath D:\APK-Hunter\release --workpath D:\APK-Hunter\build APK-Hunter.spec
```

Output: `D:\APK-Hunter\release\APK-Hunter-v1.0\APK-Hunter.exe` (`166.22 MB` total release folder).

