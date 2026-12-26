# Phases 4–6 Consolidated Report (Dashboard, History, Reporting & Source/Backend Page)

**Sources Consolidated:** `PHASE5_AUDIT_REPORT.md` (2026-11-30), `PHASE5_REMAINING_FIXES_REPORT.md` (2026-11-30), `ENTERPRISE_REPORT_UPGRADE.md` (2026-12-01), `FIX_REPORT.md` (2026-12-02), `IMPLEMENTATION_CHECKLIST.md` & `SOURCE_BACKEND_CHECKLIST.md` (2026-12-04).  
**Status:** Implemented, Audited, Fixed & Tested

---

## 1. Phase 5: Dashboard, History, Comparison & Settings
- **Implemented**: `DashboardView` (`compute_dashboard_stats`), `ScanHistoryView` + `compare_scans`, `CommandPaletteDialog` (`Ctrl+K`), and `SettingsView` (`QSettings` persistence).
- **Phase 5 Audit Findings & Repairs**:
  - Initial Phase 5 audit passed `90` tests (`51.99s`) and flagged defensive guards needed in `_on_scan_completed()` for cancelled/failed dicts, immediate retention trimming on settings apply, and `manifest_xml` snapshot restoration.
  - All remaining fixes were implemented (`PHASE5_REMAINING_FIXES_REPORT.md`), bringing the suite to **`95 passed, 0 failed` (`24.33s`)**, plus `15/15` imports and `castle-clashers.apk` Quick Scan verification.

---

## 2. Phase 6 & Enterprise Report Quality Upgrade
- **Formats Implemented (`app/core/reporting.py`, `app/gui/report_dialog.py`)**:
  - **HTML**: Standalone offline responsive report with escaped untrusted text.
  - **JSON**: UTF-8 structured export preserving deterministic finding IDs and redacting secrets.
  - **SARIF 2.1.0**: Tool/rules/results mapping without inventing missing source locations.
  - **PDF**: Multipage ReportLab report with executive summary, severity distribution, wrapped evidence, and page numbers.
  - **CSV**: Formula-injection protected export.
- **Enterprise Quality & Accuracy Fixes (`ENTERPRISE_REPORT_UPGRADE.md`)**:
  1. **`BJWT002` False Positive Fix**: Removed bare `verify\s*=\s*False` from `BJWT002` (`JWT Signature Verification Disabled`), keeping TLS certificate verification checks under `BHTTP002`.
  2. **Correlation Layer**: Added finding correlation preserving all original findings/IDs while distinguishing duplicate detections, related distinct issues, and independent findings.
  3. **SHA-256 Metadata**: Fixed `ProjectScanWorker.run()` (`app/gui/project_worker.py`) to compute archive SHA-256 and display `"Not calculated"` when unavailable instead of `"—"`.
  4. **Confidence vs. Severity Separation**: Kept Severity (`Critical`..`Informational`), Confidence (`High`/`Medium`/`Low`), and Proof status (`Potential` vs `Confirmed`) strictly separated.

---

## 3. Dedicated Source / Backend Page & Symlink UX Fixes
- **Dedicated Page (`_source_backend_page`)**:
  - Separate `QStackedWidget` page with independent `_sb_*` panels, models, ZIP archive upload (`ProjectScanWorker`), multi-file upload (`SourceBackendScanWorker`), and `closeEvent` cleanup.
  - Fixed `tests/conftest.py` workspace isolation so Phase 5/6 history/dashboard tests never read user `results/workspaces/workspaces.json` (`237 passed` in full suite at completion).
- **Symlink UX & Workspace Combo Fix (`FIX_REPORT.md`)**:
  - Added symbolic-link detection (`get_archive_symlinks`) and `_confirm_symlink_handling` consent dialog (links are recorded and safely skipped, never followed).
  - Fixed sidebar combo `"Create Workspace..."` signal flow (`210 passed`).

---

## 4. Known Limitations
- Standalone `.env` files selected individually via multi-file upload are skipped by `classify_file('.env')` in `app/core/file_utils.py`, whereas `.env` files inside ZIP archives are analyzed via `ProjectScanWorker`.
- GUI tests executed under `QT_QPA_PLATFORM="offscreen"`.

