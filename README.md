# APK Hunter

Desktop security analysis platform for **Android APKs**, **source project ZIP archives**, and **backend/API codebases**, built with Python and PySide6.

## Documentation

- [Documentation Index](docs/README.md)
- [Project Documentation](docs/PROJECT_DOCUMENTATION.md) — Architecture, modules, runtime storage, governance, and packaging
- [Phase History & Verification](docs/PHASE_HISTORY.md) — Chronological development, audits, and test status
- Consolidated Phase Reports: [Phases 1–3](docs/reports/phase-1-to-3.md) | [Phases 4–6](docs/reports/phase-4-to-6.md) | [Phases 7–8](docs/reports/phase-7-to-8.md) | [Phase 9](docs/reports/phase-9.md) | [Final Verification & SOC Redesign](docs/reports/final-verification.md)

## Quick Start

```powershell
cd D:\APK-Hunter
.\.venv\Scripts\python.exe -m app.main
```

## Running Tests

```powershell
cd D:\APK-Hunter
$env:QT_QPA_PLATFORM="offscreen"
.\.venv\Scripts\python.exe -m pytest tests\ -q
```

Latest verified full-suite result: **`321 passed, 0 failed, 0 skipped`** (`FINAL_PYTEST_EXIT_CODE=0`).
