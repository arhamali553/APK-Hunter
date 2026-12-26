# APK Hunter — Phase History & Verification Timeline

Chronological record of development, audits, test counts, and verification status across all phases. Conflicting historical results are preserved alongside the final verified state.

| Milestone / Phase | Scope | Status | Test Evidence |
|---|---|---|---|
| **Phases 1–3** | Core APK/source scanning, deterministic IDs, FP persistence, manifest/permission panels, secret redaction, `QThread` shutdown | Implemented & Independently Audited | Verified in [phase-1-to-3.md](reports/phase-1-to-3.md) |
| **Phase 5 & Fixes** | Dashboard, Scan History, Scan Comparison, Command Palette (`Ctrl+K`), Settings | Implemented, Audited & Fixed | `90 passed` (initial audit) → `95 passed` after fixes ([phase-4-to-6.md](reports/phase-4-to-6.md)) |
| **Phase 6 & Enterprise Upgrade** | HTML/JSON/SARIF 2.1.0/PDF/CSV reports, `BJWT002` TLS/JWT fix, correlation, SHA-256 metadata, Source/Backend page, symlink UX | Implemented & Tested | `210 passed` (symlink/workspace fix), `237 passed` (Source/Backend page) |
| **Phase 7** | Performance profiling, streaming memory optimization, atomic incremental cache, cooperative cancellation | Implemented & Independently Audited (`PASS WITH LIMITATIONS`) | `115 passed` at Phase 7 audit ([phase-7-to-8.md](reports/phase-7-to-8.md)) |
| **Phase 8** | Context-aware intelligence, confidence/proof separation, cross-file correlation, multiline/comment suppression | Implemented, Hardened & Independently Audited | `154 passed` ([phase-7-to-8.md](reports/phase-7-to-8.md)) |
| **Phase 9 (M1–M10)** | Workspaces, Policies, Tamper-Evident Audit Trail (+ Hardening Repairs), Project Metadata, Governance Dashboard, Compatibility & Integration | Implemented, Audited & Repaired | M1 (`186`), M2 (`203`), Audit Hardening (`55/55` audit, `308/308` full), M9 (`316`), M10 (`318`) ([phase-9.md](reports/phase-9.md)) |
| **EXE Packaging & Teardown Fixes** | `app_paths.py`, `APK-Hunter.spec` (`onedir`), Windows `QApplication` session teardown fix (`tests/conftest.py`), `MainWindow.closeEvent` | Implemented & Tested | `APK-Hunter.exe` built (`166.22 MB`); natural exit `256ms` (`EXIT_CODE=0` when window shown) |
| **Futuristic Cyber SOC GUI Redesign** | Obsidian/Cyan SOC theme, `cyber_widgets.py` (charts + 2.5D topology), `DashboardView`, `TopBar` workspace badge, `AnimatedStackedWidget` | Implemented & Tested | **`321 passed, 0 failed, 0 skipped`** (`FINAL_PYTEST_EXIT_CODE=0`) ([final-verification.md](reports/final-verification.md)) |

### Historical vs. Final Status Notes
- **Pre-fix PySide6 teardown exit code**: Prior to adding session `QApplication` ownership and per-test `deleteLater()` cleanup in `tests/conftest.py`, full offscreen pytest runs printed `318 passed` but exited with `-1073740791` / `-1073741819` during C++ interpreter teardown. **Final verified status**: resolved in `tests/conftest.py`; two consecutive full runs and the post-SOC-redesign run all exited with **`0` (`321 passed`)**.
- **Pre-fix `Memory.md` note (`318/321`)**: Recorded an intermediate snapshot prior to final SOC test alignment; superseded by the final verified **`321/321` (`FINAL_PYTEST_EXIT_CODE=0`)** run.
- **EXE status**: `APK-Hunter.exe` was verified before the final SOC GUI redesign (`CloseMainWindow` after `MainWindowTitle` ready exited in `256ms`, `EXIT_CODE=0`); rebuilding the EXE after the SOC redesign is pending on request.

