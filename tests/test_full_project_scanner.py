"""Comprehensive tests for the Full Project Security Scanner upgrade."""

from __future__ import annotations

import csv
import json
import zipfile
from pathlib import Path

from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QApplication

from app.analyzers.backend_analyzer import analyze_backend_file
from app.core.dependency_intelligence import scan_project_dependencies
from app.core.findings_db import count_findings, query_findings_page
from app.core.project_loader import detect_language, detect_project_profile, discover_project_files
from app.core.reporting import ReportConfig, export_report
from app.gui.main_window import MainWindow
from app.gui.project_worker import ProjectScanWorker


def _qt_app() -> QApplication:
    return QApplication.instance() or QApplication([])


def test_language_and_project_profile_detection(tmp_path: Path):
    proj = tmp_path / "polyglot_app"
    (proj / ".github" / "workflows").mkdir(parents=True)
    (proj / "backend").mkdir()
    (proj / "infra").mkdir()

    (proj / "backend" / "app.py").write_text("DEBUG = True\n", encoding="utf-8")
    (proj / "backend" / "requirements.txt").write_text("requests==2.28.0\n", encoding="utf-8")
    (proj / "backend" / "server.ts").write_text("const x = 1;\n", encoding="utf-8")
    (proj / "backend" / "package.json").write_text('{"dependencies":{"lodash":"4.17.19"}}', encoding="utf-8")
    (proj / "backend" / "go.mod").write_text("module ex\nrequire github.com/pkg/errors v0.9.1\n", encoding="utf-8")
    (proj / "Dockerfile").write_text("FROM python:3.12\nUSER root\n", encoding="utf-8")
    (proj / "infra" / "main.tf").write_text('resource "aws_s3_bucket" "b" { acl = "public-read" }\n', encoding="utf-8")
    (proj / ".github" / "workflows" / "ci.yml").write_text("on: pull_request_target:\n", encoding="utf-8")

    assert detect_language("backend/server.ts") == "typescript"
    assert detect_language("infra/main.tf") == "terraform"
    assert detect_language("Dockerfile") == "dockerfile"

    files = discover_project_files(proj)
    profile = detect_project_profile(files)

    assert "python" in profile["languages"]
    assert "typescript" in profile["languages"]
    assert "terraform" in profile["languages"]
    assert "Python Backend / Application" in profile["project_types"]
    assert "Node.js / TypeScript Application" in profile["project_types"]
    assert "Docker / Containerized Project" in profile["project_types"]
    assert "Infrastructure as Code (IaC)" in profile["project_types"]
    assert "CI/CD Pipeline Configuration" in profile["project_types"]


def test_security_categories_api_auth_injection_crypto_jwt_infra_logic(tmp_path: Path):
    samples = {
        "api.py": (
            '@app.get("/admin/users")\n'
            'def list_users():\n'
            '    r = requests.get(request.args["url"])\n'
            '    cursor.execute(f"SELECT * FROM users WHERE id={uid}")\n'
            '    subprocess.run(cmd, shell=True)\n'
            '    data = jwt.decode(tok, verify=False)\n'
            '    return traceback.format_exc()\n'
        ),
        "logic.js": (
            'const order = User.create(req.body);\n'
            'const price = req.body.price;\n'
            'balance -= amount;\n'
            'const item = findOne({ user_id: req.params.id });\n'
            'db.col.find({ $where: function() { return req.query.x; } });\n'
            'res.setHeader("X-Test", req.query.val);\n'
        ),
        "Dockerfile": (
            "FROM python:3.12-slim\n"
            "ARG api_key=supersecret123\n"
            "USER root\n"
        ),
        "compose.yml": "services:\n  app:\n    privileged: true\n",
        "main.tf": 'cidr_blocks = ["0.0.0.0/0"]\n',
        "ci.yml": 'on:\n  pull_request_target:\nsteps:\n  - run: echo "${{ github.event.issue.title }}"\n',
    }

    rule_ids: set[str] = set()
    all_findings: list[dict] = []
    for fname, content in samples.items():
        fp = tmp_path / fname
        fp.write_text(content, encoding="utf-8")
        res = analyze_backend_file({"path": str(fp), "name": fname})
        all_findings.extend(res)
        rule_ids.update(f["rule_id"] for f in res)

    # Check coverage across requested categories
    assert "BAPI001" in rule_ids   # SSRF
    assert "BAPI002" in rule_ids   # Mass assignment
    assert "BAPI003" in rule_ids   # Stack trace exposure
    assert "BACCESS003" in rule_ids  # Broken function level auth on admin route
    assert "BSQL001" in rule_ids   # SQL injection
    assert "BCMD001" in rule_ids   # Command injection
    assert "BJWT002" in rule_ids   # JWT signature disabled
    assert "BLOGIC004" in rule_ids  # Price manipulation
    assert "BLOGIC006" in rule_ids  # Race condition
    assert "BINJECTION003" in rule_ids  # NoSQL $where
    assert "BINFRA001" in rule_ids  # Docker root
    assert "BINFRA002" in rule_ids  # Docker ARG secret
    assert "BINFRA003" in rule_ids  # 0.0.0.0/0 CIDR
    assert "BINFRA004" in rule_ids  # Privileged container
    assert "BCICD001" in rule_ids   # CI/CD expression injection
    assert "BCICD002" in rule_ids   # pull_request_target

    # Every finding has CWE/OWASP standards, confidence, evidence, remediation, and Potential status
    for f in all_findings:
        assert f.get("security_standards"), f"Missing standards on {f['rule_id']}"
        assert f.get("confidence") in ("High", "Medium", "Low")
        assert f.get("evidence")
        assert f.get("recommended_remediation")
        assert f.get("status") == "Potential"


def test_multi_ecosystem_sbom_cve_confirmed_vs_uncertain(tmp_path: Path):
    (tmp_path / "requirements.txt").write_text("requests==2.28.0\njinja2>=3.0.0\n", encoding="utf-8")
    (tmp_path / "package.json").write_text('{"dependencies":{"lodash":"4.17.19","crypto-js":"4.1.1"}}', encoding="utf-8")
    (tmp_path / "go.mod").write_text("module demo\nrequire go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp v0.42.0\n", encoding="utf-8")
    (tmp_path / "Cargo.toml").write_text('[dependencies]\nserde = "1.0.200"\n', encoding="utf-8")
    (tmp_path / "composer.json").write_text('{"require":{"monolog/monolog":"3.5.0"}}', encoding="utf-8")

    files = discover_project_files(tmp_path)
    sbom_findings, sbom_summary = scan_project_dependencies(files)

    assert sbom_summary["component_count"] >= 7
    assert sbom_summary["confirmed_vulnerable_count"] >= 4  # requests, lodash, crypto-js, otelhttp
    assert sbom_summary["uncertain_match_count"] >= 1       # jinja2>=3.0.0 (unpinned range)

    confirmed = [f for f in sbom_findings if f["status"] == "Confirmed"]
    uncertain = [f for f in sbom_findings if f["status"] == "Potential"]
    assert confirmed and uncertain


def test_full_project_worker_gui_db_remediation_regression_and_reports(tmp_path: Path):
    app = _qt_app()
    proj = tmp_path / "ecommerce_api"
    proj.mkdir()
    (proj / "app.py").write_text(
        'API_KEY = "sk_live_demo_9876543210abcd"\n'
        'jwt_secret = "hardcoded_jwt_secret_123"\n'
        'DEBUG = True\n',
        encoding="utf-8",
    )
    (proj / "requirements.txt").write_text("requests==2.28.0\n", encoding="utf-8")

    zip_path = tmp_path / "ecommerce_api.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.write(proj / "app.py", "app.py")
        zf.write(proj / "requirements.txt", "requirements.txt")

    # 1. Scan directory via ProjectScanWorker -> SQLite DB + metadata
    w = ProjectScanWorker(str(proj), mode="Standard Scan", resume_checkpoint=False)
    done: list[dict] = []
    w.scan_completed.connect(done.append)
    w.run()
    assert len(done) == 1
    res = done[0]
    assert res["partial"] is False
    assert res["metadata"]["project_profile"]["languages"]["python"] >= 1
    assert res["metadata"]["sbom_summary"]["confirmed_vulnerable_count"] >= 1
    assert count_findings(res["db_scan_id"]) == res["summary"]["total_findings"]
    assert any(f.get("rule_id") == "SBOM-CVE" for f in res["findings"])
    # Secret must be redacted in evidence
    for f in res["findings"]:
        assert "sk_live_demo_9876543210abcd" not in str(f.get("evidence") or "")

    # 2. Load into MainWindow -> verify Source/Backend UI, Remediation, Regression, Dashboard, Reports
    win = MainWindow(settings=QSettings(str(tmp_path / "fp_mw.ini"), QSettings.Format.IniFormat))
    try:
        win._sb_project_path = str(proj)
        win._on_sb_scan_completed(res)
        app.processEvents()

        assert win._sb_findings_model.rowCount() == len(res["findings"])
        win._on_page_selected(4)  # Remediation Center
        win._on_page_selected(10)  # Security Regression
        win._on_page_selected(0)   # Dashboard
        app.processEvents()

        # 3. Export all 5 report formats cleanly
        for fmt in ("html", "json", "sarif", "csv", "pdf"):
            out = export_report(res, tmp_path / f"full_proj.{fmt}", ReportConfig(format=fmt))
            assert out.exists() and out.stat().st_size > 200
        with open(tmp_path / "full_proj.csv", "r", encoding="utf-8-sig") as fh:
            assert len(list(csv.reader(fh))) >= len(res["findings"])
        jobj = json.loads((tmp_path / "full_proj.json").read_text(encoding="utf-8"))
        assert jobj["summary"]["total_findings"] == len(res["findings"])
    finally:
        win.close()

    # 4. Scan ZIP archive via ProjectScanWorker -> succeeds cleanly
    wz = ProjectScanWorker(str(zip_path), mode="Standard Scan", resume_checkpoint=False)
    done_z: list[dict] = []
    wz.scan_completed.connect(done_z.append)
    wz.run()
    assert len(done_z) == 1 and done_z[0]["summary"]["total_findings"] >= 4
    rows, total = query_findings_page(done_z[0]["db_scan_id"])
    assert total == len(done_z[0]["findings"]) and rows
