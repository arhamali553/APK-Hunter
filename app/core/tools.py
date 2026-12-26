"""Detect which analysis tools are actually available on this machine."""
import importlib.util
import shutil
from dataclasses import dataclass


@dataclass
class ToolStatus:
    name: str
    available: bool
    label: str
    detail: str


def check_tools():
    tools = []

    found = importlib.util.find_spec("androguard") is not None
    tools.append(ToolStatus(
        "Androguard", found,
        "Available" if found else "Not found",
        "Python package" if found else "Package not installed",
    ))

    executables = [
        ("JADX", "jadx"),
        ("Apktool", "apktool"),
        ("ADB", "adb"),
        ("Android Emulator", "emulator"),
        ("mitmproxy", "mitmproxy"),
    ]
    for name, exe in executables:
        path = shutil.which(exe)
        tools.append(ToolStatus(
            name, path is not None,
            "Available" if path else "Not found",
            path or f"'{exe}' not found in PATH",
        ))

    tools.append(ToolStatus(
        "MobSF", False, "Not configured", "No MobSF instance configured",
    ))
    return tools