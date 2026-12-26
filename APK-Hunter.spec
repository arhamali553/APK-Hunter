# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for APK Hunter v1.0 (Windows 64-bit onedir)."""

from pathlib import Path
from PyInstaller.utils.hooks import collect_data_files

PROJECT_ROOT = Path(SPECPATH).resolve()

datas = []
font_dir = PROJECT_ROOT / "assets" / "fonts"
if font_dir.is_dir():
    for font_file in font_dir.glob("*"):
        if font_file.is_file():
            datas.append((str(font_file), "assets/fonts"))

datas += collect_data_files("androguard")
datas += collect_data_files("apkInspector")
datas += collect_data_files("reportlab")

hiddenimports = [
    "androguard",
    "androguard.core",
    "androguard.core.apk",
    "androguard.core.axml",
    "androguard.core.dex",
    "apkInspector",
    "lxml.etree",
    "lxml._elementpath",
    "asn1crypto",
    "cryptography",
    "yaml",
    "mutf8",
    "psutil",
    "PIL",
    "reportlab.lib",
    "reportlab.platypus",
    "reportlab.pdfgen",
    "reportlab.graphics",
]

excludes = [
    "pytest",
    "_pytest",
    "IPython",
    "jedi",
    "parso",
    "tkinter",
    "PySide6.QtWebEngineCore",
    "PySide6.QtWebEngineWidgets",
    "PySide6.QtWebEngineQuick",
    "PySide6.Qt3DCore",
    "PySide6.Qt3DRender",
    "PySide6.QtMultimedia",
    "PySide6.QtQuick",
    "PySide6.QtQml",
    "PySide6.QtSql",
    "PySide6.QtTest",
    "PySide6.QtCharts",
    "PySide6.QtDataVisualization",
    "PySide6.QtDesigner",
]

a = Analysis(
    [str(PROJECT_ROOT / "main.py")],
    pathex=[str(PROJECT_ROOT)],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=excludes,
    noarchive=False,
    optimize=0,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="APK-Hunter",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="APK-Hunter-v1.0",
)

