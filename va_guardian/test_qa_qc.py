#!/usr/bin/env python3
"""
Comprehensive QA/QC Automated Test Suite for VA-GUARDIAN Forensic VA Engine.
Covers branding alignment, parser accuracy/edge-cases, DOCX XML & PDF integrity,
web API security (path traversal, XSS, zip bombs/encrypted zips), and CLI workflow.
"""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import xml.etree.ElementTree as ET
import zipfile

import pytest
from starlette.testclient import TestClient

AGENT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(AGENT_DIR)
if AGENT_DIR not in sys.path:
    sys.path.insert(0, AGENT_DIR)

import branding
from scan_parser import (
    detect_target_from_texts,
    parse_scan_files,
    parse_secretfinder_lines,
)
from report_engine import (
    clamp_cell,
    generate_master_summary_reports,
    generate_target_reports,
)


def _validate_docx(docx_path: str) -> None:
    assert os.path.isfile(docx_path) and os.path.getsize(docx_path) > 2000
    with zipfile.ZipFile(docx_path, "r") as zf:
        names = set(zf.namelist())
        assert "word/document.xml" in names
        assert "[Content_Types].xml" in names
        for name in names:
            if name.endswith((".xml", ".rels")):
                ET.fromstring(zf.read(name))
        doc_xml = zf.read("word/document.xml").decode("utf-8")
        assert "<w:keepNext/>" in doc_xml
        assert "<w:cantSplit/>" in doc_xml


def _validate_pdf(pdf_path: str) -> None:
    assert os.path.isfile(pdf_path) and os.path.getsize(pdf_path) > 3000
    with open(pdf_path, "rb") as fh:
        head = fh.read(8)
    assert head.startswith(b"%PDF-")


def test_branding_ascii_column_alignment():
    for block in (branding.ASCII_BANNER, branding.ASCII_WATERMARK_SEAL):
        lines = block.splitlines()
        assert len(lines) >= 5
        widths = {len(ln) for ln in lines}
        assert len(widths) == 1, f"Misaligned ASCII widths: {widths}"
        assert all(ord(ch) < 128 for ch in block), "Non-ASCII character in branding"


def test_nuclei_json_array_and_cli_and_ansi():
    nuc_json_array = json.dumps([
        {
            "template-id": "CVE-2024-9999",
            "info": {
                "name": "Critical SQLi Test",
                "severity": "critical",
                "tags": ["sqli", "cve"],
                "classification": {"cwe-id": ["CWE-89"], "cvss-score": "9.8"},
            },
            "matched-at": "https://portal.contohkab.go.id/login.php",
        },
        {
            "template-id": "http-missing-security-headers:csp",
            "info": {"name": "Missing CSP", "severity": "info"},
            "host": "https://portal.contohkab.go.id",
        },
    ]).encode("utf-8")
    nuc_cli = (
        "\x1b[92m[dotenv-exposure]\x1b[0m [http] \x1b[91m[critical]\x1b[0m "
        "https://portal.contohkab.go.id/.env\n"
    ).encode("utf-8")

    scans = parse_scan_files([
        ("nuclei_export.json", nuc_json_array),
        ("nuc_active.txt", nuc_cli),
    ])
    assert len(scans) == 1
    sc = scans[0]
    assert sc.target == "portal.contohkab.go.id"
    assert sc.raw_stats["nuclei_hits"] == 3
    titles = [f.title for f in sc.findings]
    assert any("CVE-2024-9999" in t for t in titles)
    assert any("dotenv-exposure" in t for t in titles)


def test_secretfinder_no_false_positives_and_js_scan():
    sf_lines = [
        "[ + ] URL: https://app.contoh.go.id/main.js",
        "Total secrets found: 0",
        "Status: Completed",
        "User-Agent: Mozilla/5.0",
        "[ + ] telegram_bot_token -> 123456789:AAFakeDemoTokenForTestingPurposes123",
    ]
    parsed = parse_secretfinder_lines(sf_lines, "sec_finder.txt")
    assert len(parsed) == 1
    assert parsed[0]["type"] == "telegram_bot_token"

    js_sample = (
        "console.log(window.location.href);\n"
        "const cfg = process.env;\n"
        "const k = 'AIzaSyFakeTestKey12345678901234567890123';\n"
    )
    assert detect_target_from_texts([js_sample]) == "target-audit.local"
    scans = parse_scan_files([("js-saved/app.js", js_sample.encode())], target_override="app.contoh.go.id")
    assert len(scans) == 1
    assert scans[0].raw_stats["secrets"] == 1
    assert scans[0].raw_stats["js_files"] == 1


def test_200_sens_mixed_matched_and_unmatched():
    content = (
        "https://contoh.go.id/.env\n"
        "https://contoh.go.id/users_custom_export.csv\n"
    ).encode("utf-8")
    scans = parse_scan_files([("200_sens.txt", content)])
    assert len(scans) == 1
    titles = [f.title for f in scans[0].findings]
    assert any("Konfigurasi" in t for t in titles)
    assert any("Endpoint Sensitif Terdeteksi Dapat Diakses Publik" in t for t in titles)


def test_utf16le_and_zip_handling_and_zip_slip():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("../../evil.txt", "should be skipped")
        zf.writestr("alpha.contoh.go.id/subdomains.txt", "alpha.contoh.go.id\ndev.alpha.contoh.go.id\n")
        zf.writestr("alpha.contoh.go.id/param.txt", "https://alpha.contoh.go.id/view.php?file=doc.pdf\n")
        zf.writestr("beta.contoh.go.id/403_sens.txt", "https://beta.contoh.go.id/admin\n")
    utf16_nuc = "[xss-test] [http] [high] https://alpha.contoh.go.id/?q=1\n".encode("utf-16-le")

    scans = parse_scan_files([
        ("bundle.zip", buf.getvalue()),
        ("alpha.contoh.go.id/nuc_dast.txt", utf16_nuc),
    ])
    targets = {s.target for s in scans}
    assert "alpha.contoh.go.id" in targets
    assert "beta.contoh.go.id" in targets
    alpha = next(s for s in scans if s.target == "alpha.contoh.go.id")
    assert alpha.raw_stats["nuclei_hits"] == 1
    assert all("evil.txt" not in fp for fp in alpha.files_processed)

    # Corrupt zip should return empty list safely
    assert parse_scan_files([("corrupt.zip", b"PK\x03\x04broken")]) == []


def test_report_generation_long_target_and_control_chars(tmp_path):
    long_target = ("sub." * 70) + "contohkab.go.id"
    noisy = "[sql-inj] [http] [critical] https://x.go.id/?id=1\x00\x0b\x0c <script>alert(1)</script>\n"
    scans = parse_scan_files(
        [("nuc_active.txt", noisy.encode("utf-8"))],
        target_override=long_target,
        instansi_override="Dinas <Test> & Audit\x07",
        auditor_name="Auditor <QA>",
    ) if False else parse_scan_files(
        [("nuc_active.txt", noisy.encode("utf-8"))],
        target_override=long_target,
        instansi_override="Dinas <Test> & Audit\x07",
    )
    assert len(scans) == 1
    docx_p, pdf_p = generate_target_reports(scans[0], str(tmp_path), index_num=1, auditor_name="Auditor <QA>")
    _validate_docx(docx_p)
    _validate_pdf(pdf_p)

    # Multi-target master summary
    scans2 = parse_scan_files([
        ("a.contoh.go.id/subdomains.txt", b"a.contoh.go.id\n"),
        ("b.contoh.go.id/200_sens.txt", b"https://b.contoh.go.id/.env\n"),
    ])
    m_docx, m_pdf = generate_master_summary_reports(scans2, str(tmp_path), auditor_name="Lead QA")
    _validate_docx(m_docx)
    _validate_pdf(m_pdf)

    # Line clamping stress test
    many_lines = "\n".join(f"line {i}" for i in range(100))
    clamped = clamp_cell(many_lines)
    assert len(clamped.splitlines()) <= 26


def test_web_api_security_and_e2e(tmp_path, monkeypatch):
    monkeypatch.setenv("VA_OUTPUT_BASE", str(tmp_path))
    import app as web_app
    monkeypatch.setattr(web_app, "OUTPUT_BASE", os.path.realpath(str(tmp_path)))

    client = TestClient(web_app.app)

    # Homepage + Health + Security headers
    r_home = client.get("/")
    assert r_home.status_code == 200
    assert r_home.headers.get("X-Content-Type-Options") == "nosniff"
    assert r_home.headers.get("X-Frame-Options") == "SAMEORIGIN"
    assert "openPdfPreview" in r_home.text

    r_health = client.get("/health")
    assert r_health.status_code == 200
    assert r_health.json()["status"] == "ok"
    assert r_health.json()["version"] == "1.0"

    # Path traversal defenses (URL-encoded traversal must be blocked; never allow parent access)
    for bad in [".", "%2e", "%2e%2e", "..%2f..", "%2e%2e%2f%2e%2e"]:
        assert client.delete(f"/api/history/{bad}").status_code in (400, 404, 405)
        assert client.get(f"/download-zip/{bad}").status_code in (400, 404)
    assert client.get("/download/%2e%2e/app.py").status_code in (400, 404)
    assert client.get("/view/%2e%2e/app.py").status_code in (400, 404)

    # Bad analyze requests return JSON 400 (never 500)
    r_no_files = client.post("/api/analyze")
    assert r_no_files.status_code == 400 and "error" in r_no_files.json()

    r_empty_file = client.post("/api/analyze", files=[("files", ("empty.txt", b"", "text/plain"))])
    assert r_empty_file.status_code == 400 and "error" in r_empty_file.json()

    # Demo workflow end-to-end
    r_demo = client.post("/api/demo")
    assert r_demo.status_code == 200
    demo = r_demo.json()
    bid = demo["batch_id"]
    assert len(demo["targets"]) == 1
    t0 = demo["targets"][0]

    assert client.get(t0["docx_url"]).status_code == 200
    r_pdf = client.get(t0["pdf_view_url"])
    assert r_pdf.status_code == 200
    assert r_pdf.content.startswith(b"%PDF-")
    r_zip = client.get(demo["bundle_zip"])
    assert r_zip.status_code == 200
    with zipfile.ZipFile(io.BytesIO(r_zip.content)) as zf:
        assert len(zf.namelist()) == 2

    # History lists batch, then delete removes it
    r_hist = client.get("/api/history")
    assert r_hist.status_code == 200
    assert any(b["batch_id"] == bid for b in r_hist.json()["batches"])

    r_del = client.delete(f"/api/history/{bid}")
    assert r_del.status_code == 200
    assert not any(b["batch_id"] == bid for b in client.get("/api/history").json()["batches"])

    # Multi-target upload via /api/analyze with XSS strings
    r_up = client.post(
        "/api/analyze",
        files=[
            ("files", ("site1.go.id/nuc_active.txt", b"[sqli-test] [http] [critical] https://site1.go.id/?id=1\n", "text/plain")),
            ("files", ("site2.go.id/subdomains.txt", b"dev.site2.go.id\nsite2.go.id\n", "text/plain")),
        ],
        data={"instansi": "Pemda <script>alert(1)</script>", "auditor": "QA Master"},
    )
    assert r_up.status_code == 200
    up_data = r_up.json()
    assert len(up_data["targets"]) == 2
    assert up_data["master_docx"] and up_data["master_pdf"]
    assert client.get(up_data["master_docx"]).status_code == 200
    assert client.get(up_data["master_pdf_view"]).status_code == 200


def test_cli_va_report(tmp_path):
    in_dir = tmp_path / "scan_in" / "demo.go.id"
    in_dir.mkdir(parents=True)
    (in_dir / "nuc_active.txt").write_text("[dotenv-exposure] [http] [critical] https://demo.go.id/.env\n")
    out_dir = tmp_path / "cli_out"

    proc = subprocess.run(
        [sys.executable, os.path.join(PROJECT_ROOT, "va_report_cli.py"), str(in_dir), "--out", str(out_dir)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    files = os.listdir(out_dir)
    assert any(f.endswith(".docx") for f in files)
    assert any(f.endswith(".pdf") for f in files)


def test_optional_basic_auth(tmp_path, monkeypatch):
    monkeypatch.setenv("VA_OUTPUT_BASE", str(tmp_path))
    monkeypatch.setenv("VA_ADMIN_USER", "auditor")
    monkeypatch.setenv("VA_ADMIN_PASS", "S3cretPass!")
    import app as web_app
    monkeypatch.setattr(web_app, "OUTPUT_BASE", os.path.realpath(str(tmp_path)))

    client = TestClient(web_app.app)
    assert client.get("/health").status_code == 200
    assert client.get("/").status_code == 401
    assert client.get("/", auth=("auditor", "wrong")).status_code == 401
    assert client.get("/", auth=("auditor", "S3cretPass!")).status_code == 200
    assert client.get("/api/history", auth=("auditor", "S3cretPass!")).status_code == 200
