"""Security regression tests for APK Hunter backend hardening fixes."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from app.core import clamav_integration as clam_mod
from app.core import findings_db as fdb
from app.core import malware_protection as mp_mod
from app.core import malware_scanner as ms_mod
from app.core import sbom as sbom_mod
from app.core import scan_cache as sc_mod
from app.gui.workspace_panels import extract_manifest_summary


def test_scan_cache_rejects_path_traversal_in_key(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(sc_mod, "_cache_dir", lambda: tmp_path)
    p = sc_mod._cache_path("../../etc/passwd", "../../quick")
    assert p.resolve().is_relative_to(tmp_path.resolve())
    assert ".." not in p.name


def test_xml_entity_expansion_dtd_rejected_in_pom_and_manifest():
    xxe_pom = (
        '<?xml version="1.0"?>'
        '<!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;">]>'
        '<project><dependencies><dependency><groupId>g</groupId>'
        '<artifactId>&lol2;</artifactId><version>1.0</version>'
        '</dependency></dependencies></project>'
    )
    assert sbom_mod._parse_pom_xml(xxe_pom, "pom.xml") == []

    xxe_manifest = (
        '<?xml version="1.0"?>'
        '<!DOCTYPE manifest [<!ENTITY xxe "boom">]>'
        '<manifest package="&xxe;"/>'
    )
    summary = extract_manifest_summary({}, xml_text=xxe_manifest)
    assert summary["available"] is False
    assert "dtd/entity" in (summary.get("error") or "").lower()


def test_clamav_passes_end_of_options_marker(tmp_path: Path):
    weird_file = tmp_path / "--remove.apk"
    weird_file.write_bytes(b"PK\x03\x04test")

    captured_cmds: list[list[str]] = []

    class _FakeProc:
        returncode = 0
        stdout = ""
        stderr = ""

    def _fake_run(cmd, **_kwargs):
        captured_cmds.append(list(cmd))
        return _FakeProc()

    with patch.object(clam_mod, "get_clamav_status", return_value={"available": True, "binary": "clamscan.exe", "database": "C:\\db"}), \
         patch.object(clam_mod.subprocess, "run", side_effect=_fake_run):
        res = clam_mod.scan_file_with_clamav(weird_file)

    assert res["executed"] is True
    assert captured_cmds
    cmd = captured_cmds[0]
    assert "--" in cmd
    dash_idx = cmd.index("--")
    assert cmd[dash_idx + 1] == str(weird_file.resolve())


def test_quarantine_vault_path_containment(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(mp_mod, "_CUSTOM_PROTECTION_DIR", tmp_path)
    outside = tmp_path.parent / "outside_secret.txt"
    outside.write_text("do-not-touch", encoding="utf-8")

    # Craft tampered quarantine_index.json pointing outside vault
    q_dir = mp_mod._quarantine_dir()
    index_path = q_dir / "quarantine_index.json"
    index_path.write_text(
        json.dumps(
            {
                "version": 1,
                "records": [
                    {
                        "quarantine_id": "QUAR-EVIL-1",
                        "status": "Quarantined",
                        "file_name": "outside_secret.txt",
                        "original_path": str(tmp_path / "restored.txt"),
                        "vault_path": str(outside),
                        "sha256": "",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="escapes isolated vault"):
        mp_mod.restore_quarantined_file("QUAR-EVIL-1", user_approved=True, record_audit=False)

    with pytest.raises(ValueError, match="escapes isolated vault"):
        mp_mod.delete_quarantined_file("QUAR-EVIL-1", user_approved=True, record_audit=False)

    assert outside.exists()


def test_findings_db_like_wildcard_escaped(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(fdb, "_CUSTOM_DB_DIR", tmp_path)

    fdb.store_scan_findings(
        "SCAN-LIKE-1",
        target="app.apk",
        project_identity="apk:com.test",
        scan_mode="Quick Scan",
        findings=[
            {"id": "F-1", "title": "100% Real Issue", "severity": "High", "affected_file": "a.py"},
            {"id": "F-2", "title": "Normal Issue", "severity": "High", "affected_file": "b.py"},
        ],
    )

    rows_pct, total_pct = fdb.query_findings_page("SCAN-LIKE-1", search="100%")
    assert total_pct == 1
    assert rows_pct[0]["id"] == "F-1"


def test_malware_html_report_redacts_secrets(tmp_path: Path):
    det = ms_mod.MalwareDetection(
        engine="Static-Heuristic",
        indicator_id="HEUR-TEST",
        title="Test",
        severity="High",
        target_item="config.py",
        classification="Suspicious",
        evidence="API_KEY=AIzaSyDummySecretToken1234567890abcdefg",
    )
    res = ms_mod.MalwareScanResult(
        target_path="config.py",
        file_name="config.py",
        file_size=100,
        sha256="a" * 64,
        verdict="Suspicious",
        confidence="Medium",
        detections=[det],
    )
    out = ms_mod.export_malware_report_html(res, tmp_path / "malware_report.html")
    html_text = out.read_text(encoding="utf-8")
    assert "AIzaSyDummySecretToken1234567890abcdefg" not in html_text
