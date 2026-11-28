#!/usr/bin/env python3
"""
Comprehensive QA/QC Automated Test Suite for VA-GUARDIAN Forensic VA Engine v1.0.
Covers branding alignment, multi-scanner parsing (Nuclei, SecretFinder, Nmap XML, FFUF, SARIF,
Burp XML, OWASP ZAP, TestSSL, SQLMap/Dalfox, .vaignore), OWASP Top 10:2021 mapping,
PoC & Custom Logo embedding into DOCX & PDF, Interactive HTML export,
SQLite remediation/trends/regression/Scan Diff/Re-Test reports,
optional AI LLM advisor & Webhook notifier, async background jobs,
web API security (path traversal, XSS, zip bombs/encrypted zips, Basic Auth, RBAC + CSRF + Rate Limit),
and CLI workflow.
"""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
import zipfile

import pytest
from PIL import Image
from starlette.testclient import TestClient

AGENT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(AGENT_DIR)
if AGENT_DIR not in sys.path:
    sys.path.insert(0, AGENT_DIR)

import branding
from llm_advisor import enrich_scan_with_llm, redact_secrets
from notifier import format_batch_alert, send_webhook_message
from report_engine import (
    clamp_cell,
    generate_interactive_html_report,
    generate_master_summary_reports,
    generate_target_reports,
)
from scan_parser import (
    detect_target_from_texts,
    make_poc_image,
    parse_scan_files,
    parse_secretfinder_lines,
)


def _make_sample_image_bytes(fmt: str = "PNG", size: tuple[int, int] = (320, 180)) -> bytes:
    img = Image.new("RGB", size, (15, 23, 42))
    buf = io.BytesIO()
    img.save(buf, format=fmt)
    return buf.getvalue()


def _validate_docx(docx_path: str, expect_media: bool = False) -> None:
    assert os.path.isfile(docx_path) and os.path.getsize(docx_path) > 2000
    with zipfile.ZipFile(docx_path, "r") as zf:
        names = set(zf.namelist())
        assert "word/document.xml" in names
        assert "[Content_Types].xml" in names
        for name in names:
            if name.endswith((".xml", ".rels")):
                ET.fromstring(zf.read(name))
        doc_xml = zf.read("word/document.xml").decode("utf-8")
        ftr_xml = zf.read("word/footer1.xml").decode("utf-8")
        assert "<w:keepNext/>" in doc_xml
        assert "<w:cantSplit/>" in doc_xml
        assert 'w:instr="PAGE"' in ftr_xml and 'w:instr="NUMPAGES"' in ftr_xml
        if expect_media:
            assert any(n.startswith("word/media/") for n in names), "Expected embedded media in DOCX"
            assert "<w:drawing>" in doc_xml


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
    assert all(f.owasp.startswith("A") for f in sc.findings)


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
        "const mid = 'SB-Mid-server-FakeMidtransKey12345678';\n"
    )
    assert detect_target_from_texts([js_sample]) == "target-audit.local"
    scans = parse_scan_files([("js-saved/app.js", js_sample.encode())], target_override="app.contoh.go.id")
    assert len(scans) == 1
    assert scans[0].raw_stats["secrets"] == 2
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

    assert parse_scan_files([("corrupt.zip", b"PK\x03\x04broken")]) == []


def test_nmap_xml_ffuf_json_and_sarif_parsing():
    nmap_xml = """<?xml version="1.0"?>
<nmaprun scanner="nmap">
  <host>
    <status state="up"/>
    <address addr="10.10.10.5" addrtype="ipv4"/>
    <hostnames><hostname name="db.contoh.go.id" type="user"/></hostnames>
    <ports>
      <port protocol="tcp" portid="3306"><state state="open"/><service name="mysql" product="MySQL" version="8.0"/></port>
      <port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx" version="1.24"/></port>
    </ports>
  </host>
</nmaprun>"""
    ffuf_json = json.dumps({
        "commandline": "ffuf -u https://db.contoh.go.id/FUZZ",
        "results": [
            {"url": "https://db.contoh.go.id/.env", "status": 200},
            {"url": "https://db.contoh.go.id/admin", "status": 403},
        ],
    })
    sarif_json = json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Semgrep", "rules": [{"id": "php-sqli", "shortDescription": {"text": "PHP SQL Injection"}}]}},
            "results": [{"ruleId": "php-sqli", "level": "error", "message": {"text": "Unsanitized SQL"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "login.php"}, "region": {"startLine": 42}}}]}],
        }],
    })
    scans = parse_scan_files([
        ("nmap.xml", nmap_xml.encode()),
        ("ffuf.json", ffuf_json.encode()),
        ("semgrep.sarif", sarif_json.encode()),
    ], target_override="db.contoh.go.id")
    assert len(scans) == 1
    sc = scans[0]
    assert sc.raw_stats["open_ports"] == 2
    assert sc.raw_stats["sens_200"] == 1
    assert sc.raw_stats["sens_403"] == 1
    titles = " ".join(f.title for f in sc.findings)
    assert "MySQL" in titles
    assert "PHP SQL Injection" in titles
    score, grade = sc.posture_score()
    assert 0 <= score < 100
    assert grade in {"A", "B", "C", "D", "F"}


def test_burp_zap_testssl_sqlmap_dalfox_vaignore_and_owasp():
    burp_xml = """<?xml version="1.0"?>
<issues>
  <issue>
    <name>OS Command Injection</name>
    <host>https://dast.contoh.go.id</host>
    <path>/ping.php</path>
    <severity>High</severity>
    <issueBackground>Command injection detected.</issueBackground>
    <remediationBackground>Validate command arguments.</remediationBackground>
    <vulnerabilityClassifications>CWE-78</vulnerabilityClassifications>
  </issue>
</issues>"""
    zap_json = json.dumps({
        "site": [{
            "@name": "https://dast.contoh.go.id",
            "alerts": [
                {"name": "Cookie Without HttpOnly Flag", "riskcode": "1", "cweid": "1004", "desc": "Missing HttpOnly", "solution": "Add HttpOnly", "instances": [{"uri": "https://dast.contoh.go.id/"}]},
            ],
        }]
    })
    testssl_json = json.dumps([
        {"id": "TLS1", "severity": "HIGH", "finding": "TLS 1.0 offered", "ip": "dast.contoh.go.id", "port": "443", "cwe": "CWE-326"}
    ])
    dalfox_log = "[V] Triggered XSS Payload https://dast.contoh.go.id/search?q=1\n"
    sqlmap_log = "Parameter: id (GET)\nType: boolean-based blind\nTitle: AND boolean-based blind\nURL: https://dast.contoh.go.id/item.php?id=1\n"
    vaignore_txt = "# Suppress low cookie alert\nCookie Without HttpOnly Flag\n"

    scans = parse_scan_files([
        ("burp.xml", burp_xml.encode()),
        ("zap.json", zap_json.encode()),
        ("testssl.json", testssl_json.encode()),
        ("dalfox.txt", dalfox_log.encode()),
        ("sqlmap.log", sqlmap_log.encode()),
        (".vaignore", vaignore_txt.encode()),
    ], target_override="dast.contoh.go.id")
    assert len(scans) == 1
    sc = scans[0]
    assert sc.suppressed_count == 1
    titles = " ".join(f.title for f in sc.findings)
    assert "OS Command Injection" in titles
    assert "TLS 1.0 offered" in titles
    assert "Dalfox" in titles
    assert "SQLMap" in titles
    assert "Cookie Without HttpOnly Flag" not in titles
    assert any("A03:2021" in f.owasp for f in sc.findings)
    assert any("A02:2021" in f.owasp for f in sc.findings)


def test_poc_and_logo_embedding_and_interactive_html(tmp_path):
    png_bytes = _make_sample_image_bytes("PNG", (300, 160))
    jpg_bytes = _make_sample_image_bytes("JPEG", (260, 140))
    logo_bytes = _make_sample_image_bytes("PNG", (180, 90))

    poc1 = make_poc_image(png_bytes, "poc_1.png", finding_index=1)
    poc2 = make_poc_image(jpg_bytes, "poc_2.jpg", finding_index=2)
    logo = make_poc_image(logo_bytes, "logo.png")
    assert poc1 and poc2 and logo
    assert make_poc_image(b"not-an-image", "fake.png") is None

    scans = parse_scan_files(
        [("nuc_active.txt", b"[dotenv-exposure] [http] [critical] https://poc.contoh.go.id/.env\n[xss] [http] [high] https://poc.contoh.go.id/?q=1\n")],
        extra_poc_images=[poc1, poc2],
    )
    assert len(scans) == 1
    docx_p, pdf_p = generate_target_reports(scans[0], str(tmp_path), index_num=1, logo_image=logo)
    _validate_docx(docx_p, expect_media=True)
    _validate_pdf(pdf_p)
    with zipfile.ZipFile(docx_p, "r") as zf:
        media_files = [n for n in zf.namelist() if n.startswith("word/media/")]
        assert len(media_files) == 3  # 1 logo + 2 PoC images

    html_doc = generate_interactive_html_report(scans, "batch_test")
    assert "data:image/png;base64," in html_doc
    assert "A05:2021" in html_doc or "A03:2021" in html_doc


def test_report_generation_long_target_and_control_chars(tmp_path):
    long_target = ("sub." * 70) + "contohkab.go.id"
    noisy = "[sql-inj] [http] [critical] https://x.go.id/?id=1\x00\x0b\x0c <script>alert(1)</script>\n"
    scans = parse_scan_files(
        [("nuc_active.txt", noisy.encode("utf-8"))],
        target_override=long_target,
        instansi_override="Dinas <Test> & Audit\x07",
    )
    assert len(scans) == 1
    docx_p, pdf_p = generate_target_reports(scans[0], str(tmp_path), index_num=1, auditor_name="Auditor <QA>")
    _validate_docx(docx_p)
    _validate_pdf(pdf_p)

    scans2 = parse_scan_files([
        ("a.contoh.go.id/subdomains.txt", b"a.contoh.go.id\n"),
        ("b.contoh.go.id/200_sens.txt", b"https://b.contoh.go.id/.env\n"),
    ])
    m_docx, m_pdf = generate_master_summary_reports(scans2, str(tmp_path), auditor_name="Lead QA")
    _validate_docx(m_docx)
    _validate_pdf(m_pdf)

    many_lines = "\n".join(f"line {i}" for i in range(100))
    clamped = clamp_cell(many_lines)
    assert len(clamped.splitlines()) <= 26


def test_llm_advisor_and_webhook_notifier(monkeypatch):
    sample = "Key AIzaSyFakeTestKey12345678901234567890123 and tok 123456789:AAFakeDemoTokenForTestingPurposes123"
    masked = redact_secrets(sample)
    assert "AIzaSy" not in masked and "[REDACTED_SECRET]" in masked

    scans = parse_scan_files([("nuc_active.txt", b"[dotenv-exposure] [http] [critical] https://llm.contoh.go.id/.env\n")])
    res_off = enrich_scan_with_llm(scans[0], {"provider": "none"})
    assert res_off["enhanced"] is False

    class DummyResp:
        def raise_for_status(self): pass
        def json(self):
            return {"choices": [{"message": {"content": json.dumps({"executive_narrative": "Narasi AI OK.", "stack_recommendations": ["Blokir .env"]})}}]}

    class DummyClient:
        def __init__(self, *a, **kw): pass
        def __enter__(self): return self
        def __exit__(self, *a): pass
        def post(self, *a, **kw): return DummyResp()

    import llm_advisor
    import notifier
    monkeypatch.setattr(llm_advisor.httpx, "Client", DummyClient)
    monkeypatch.setattr(notifier.httpx, "Client", DummyClient)

    res_on = enrich_scan_with_llm(scans[0], {"provider": "openai", "api_key": "sk-test", "model": "gpt-4o-mini"})
    assert res_on["enhanced"] is True
    assert "Narasi AI OK" in scans[0].ai_summary

    alert_txt = format_batch_alert({"batch_id": "b1", "targets": [{"target": "t.go.id", "posture_score": 76, "posture_grade": "B", "findings": [{"severity": "CRITICAL"}]}]})
    wh_res = send_webhook_message(alert_txt, {"type": "slack", "url": "https://hooks.slack.com/services/T0/B0/X"})
    assert wh_res["sent"] is True


def test_web_api_security_and_e2e(tmp_path, monkeypatch):
    monkeypatch.setenv("VA_OUTPUT_BASE", str(tmp_path))
    monkeypatch.delenv("VA_DB_PATH", raising=False)
    monkeypatch.delenv("VA_AUTH_MODE", raising=False)
    monkeypatch.delenv("VA_USERS_JSON", raising=False)
    monkeypatch.delenv("VA_ADMIN_USER", raising=False)
    monkeypatch.delenv("VA_ADMIN_PASS", raising=False)
    import app as web_app
    monkeypatch.setattr(web_app, "OUTPUT_BASE", os.path.realpath(str(tmp_path)))

    client = TestClient(web_app.app)

    r_home = client.get("/")
    assert r_home.status_code == 200
    assert r_home.headers.get("X-Content-Type-Options") == "nosniff"
    assert r_home.headers.get("X-Frame-Options") == "SAMEORIGIN"
    assert "openPdfPreview" in r_home.text

    r_health = client.get("/health")
    assert r_health.status_code == 200
    assert r_health.json()["status"] == "ok"
    assert r_health.json()["version"] == "1.0"

    for bad in [".", "%2e", "%2e%2e", "..%2f..", "%2e%2e%2f%2e%2e"]:
        assert client.delete(f"/api/history/{bad}").status_code in (400, 404, 405)
        assert client.get(f"/download-zip/{bad}").status_code in (400, 404)
    assert client.get("/download/%2e%2e/app.py").status_code in (400, 404)
    assert client.get("/view/%2e%2e/app.py").status_code in (400, 404)

    assert client.post("/api/analyze").status_code == 400
    assert client.post("/api/analyze", files=[("files", ("empty.txt", b"", "text/plain"))]).status_code == 400

    # Demo workflow + Finding Edit (FALSE_POSITIVE) + Re-render + Scan Diff + Re-Test Report
    r_demo1 = client.post("/api/demo")
    assert r_demo1.status_code == 200
    bid1 = r_demo1.json()["batch_id"]
    t0 = r_demo1.json()["targets"][0]
    first_fid = t0["findings"][0]["id"]

    # Mark first finding FIXED -> second demo flags regression
    assert client.patch(f"/api/findings/{first_fid}", json={"status": "FIXED", "notes": "Patched"}).status_code == 200
    r_demo2 = client.post("/api/demo")
    assert r_demo2.status_code == 200
    bid2 = r_demo2.json()["batch_id"]
    assert any(f.get("is_regression") for f in r_demo2.json()["targets"][0]["findings"])

    # Mark a finding FALSE_POSITIVE on bid1 and re-render -> SQLite batch posture score & count must update
    pre_batch = next(b for b in client.get("/api/history").json()["batches"] if b["batch_id"] == bid1)
    assert client.patch(f"/api/findings/{first_fid}", json={"status": "FALSE_POSITIVE"}).status_code == 200
    assert client.post(f"/api/batches/{bid1}/rerender").status_code == 200
    post_batch = next(b for b in client.get("/api/history").json()["batches"] if b["batch_id"] == bid1)
    assert post_batch["finding_count"] == pre_batch["finding_count"] - 1
    assert post_batch["posture_score"] >= pre_batch["posture_score"]

    # Scan Diff & Re-Test Report (.PDF & .DOCX)
    r_cmp = client.get(f"/api/compare?base={bid1}&head={bid2}")
    assert r_cmp.status_code == 200 and r_cmp.json()["summary"]["new_count"] >= 1
    r_retest_pdf = client.get(f"/api/compare/report?base={bid1}&head={bid2}&format=pdf")
    assert r_retest_pdf.status_code == 200 and r_retest_pdf.content.startswith(b"%PDF-")
    r_retest_docx = client.get(f"/api/compare/report?base={bid1}&head={bid2}&format=docx")
    assert r_retest_docx.status_code == 200

    # Attach PoC post-analysis + Export HTML/CSV/JSON
    png_bytes = _make_sample_image_bytes("PNG", (240, 140))
    assert client.post(
        f"/api/batches/{bid1}/poc",
        files={"image": ("proof.png", png_bytes, "image/png")},
        data={"target": t0["target"], "finding_index": "1"},
    ).status_code == 200
    r_html = client.get(f"/api/batches/{bid1}/export?format=html")
    assert r_html.status_code == 200 and "VA-GUARDIAN Interactive VA Report" in r_html.text
    r_csv = client.get(f"/api/batches/{bid1}/export?format=csv")
    assert r_csv.status_code == 200 and "OWASP" in r_csv.text

    # Async background job queue test
    r_async = client.post(
        "/api/analyze-async",
        files=[("files", ("async.go.id/nuc_active.txt", b"[sqli-test] [http] [critical] https://async.go.id/?id=1\n", "text/plain"))],
    )
    assert r_async.status_code == 202
    jid = r_async.json()["job_id"]
    job_res = None
    for _ in range(30):
        jr = client.get(f"/api/jobs/{jid}").json()
        if jr["status"] == "completed":
            job_res = jr["result"]
            break
        time.sleep(0.1)
    assert job_res and len(job_res["targets"]) == 1

    # Delete batch
    assert client.delete(f"/api/history/{bid1}").status_code == 200


def test_cli_va_report(tmp_path):
    in_dir = tmp_path / "scan_in" / "demo.go.id"
    in_dir.mkdir(parents=True)
    (in_dir / "nuc_active.txt").write_text("[dotenv-exposure] [http] [critical] https://demo.go.id/.env\n")
    poc_file = tmp_path / "poc_1.png"
    poc_file.write_bytes(_make_sample_image_bytes("PNG", (220, 120)))
    logo_file = tmp_path / "logo.png"
    logo_file.write_bytes(_make_sample_image_bytes("PNG", (120, 60)))
    out_dir = tmp_path / "cli_out"

    proc = subprocess.run(
        [
            sys.executable,
            os.path.join(PROJECT_ROOT, "va_report_cli.py"),
            str(in_dir),
            "--poc", str(poc_file),
            "--logo", str(logo_file),
            "--export-html", "--export-json", "--export-csv",
            "--out", str(out_dir),
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    files = os.listdir(out_dir)
    assert any(f.endswith(".docx") for f in files)
    assert any(f.endswith(".pdf") for f in files)
    assert "report_interactive.html" in files
    assert "findings.json" in files
    assert "findings.csv" in files


def test_optional_basic_auth(tmp_path, monkeypatch):
    monkeypatch.setenv("VA_OUTPUT_BASE", str(tmp_path))
    monkeypatch.delenv("VA_DB_PATH", raising=False)
    monkeypatch.delenv("VA_AUTH_MODE", raising=False)
    monkeypatch.delenv("VA_USERS_JSON", raising=False)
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


def test_rbac_multi_user_csrf_and_rate_limit(tmp_path, monkeypatch):
    monkeypatch.setenv("VA_OUTPUT_BASE", str(tmp_path))
    monkeypatch.delenv("VA_DB_PATH", raising=False)
    monkeypatch.setenv("VA_AUTH_MODE", "rbac")
    monkeypatch.setenv("VA_ADMIN_USER", "superadmin")
    monkeypatch.setenv("VA_ADMIN_PASS", "AdminPass123!")
    monkeypatch.setenv(
        "VA_USERS_JSON",
        json.dumps([
            {"username": "auditor1", "password": "AuditorPass123!", "role": "auditor"},
            {"username": "viewer1", "password": "ViewerPass123!", "role": "viewer"},
        ]),
    )
    import app as web_app
    monkeypatch.setattr(web_app, "OUTPUT_BASE", os.path.realpath(str(tmp_path)))

    anon = TestClient(web_app.app)
    assert anon.get("/health").status_code == 200
    assert anon.get("/api/history").status_code == 401
    assert anon.get("/login").status_code == 200

    # Brute-force rate limiter: 5 failed attempts -> 6th returns 429
    bf_client = TestClient(web_app.app)
    for _ in range(5):
        assert bf_client.post("/api/auth/login", json={"username": "brute", "password": "bad"}).status_code == 401
    assert bf_client.post("/api/auth/login", json={"username": "brute", "password": "bad"}).status_code == 429

    # Login as auditor via session cookie -> CSRF enforced
    aud_client = TestClient(web_app.app)
    r_login = aud_client.post("/api/auth/login", json={"username": "auditor1", "password": "AuditorPass123!"})
    assert r_login.status_code == 200
    csrf_aud = r_login.json()["csrf_token"]
    assert aud_client.post("/api/demo").status_code == 403
    r_demo = aud_client.post("/api/demo", headers={"X-CSRF-Token": csrf_aud})
    assert r_demo.status_code == 200
    bid = r_demo.json()["batch_id"]
    assert aud_client.delete(f"/api/history/{bid}", headers={"X-CSRF-Token": csrf_aud}).status_code == 403
    assert aud_client.get("/api/users").status_code == 403

    # Viewer is read-only
    view_client = TestClient(web_app.app)
    csrf_v = view_client.post("/api/auth/login", json={"username": "viewer1", "password": "ViewerPass123!"}).json()["csrf_token"]
    assert view_client.get("/api/history").status_code == 200
    assert view_client.post("/api/demo", headers={"X-CSRF-Token": csrf_v}).status_code == 403

    # Admin full control over HTTPS (auto Secure cookie) + retention prune
    adm_client = TestClient(web_app.app, base_url="https://testserver")
    r_adm_login = adm_client.post(
        "/api/auth/login",
        json={"username": "superadmin", "password": "AdminPass123!"},
    )
    assert "Secure" in r_adm_login.headers.get("set-cookie", "")
    csrf_adm = r_adm_login.json()["csrf_token"]
    assert adm_client.get("/api/users").status_code == 200
    assert adm_client.post("/api/users", headers={"X-CSRF-Token": csrf_adm}, json={"username": "aud2", "password": "StrongPass99!", "role": "auditor"}).status_code == 200
    assert adm_client.delete("/api/users/aud2", headers={"X-CSRF-Token": csrf_adm}).status_code == 200
    assert adm_client.get("/api/audit-logs").status_code == 200
    assert aud_client.post("/api/admin/prune", headers={"X-CSRF-Token": csrf_aud}, json={"days": 30}).status_code == 403
    assert adm_client.post("/api/admin/prune", headers={"X-CSRF-Token": csrf_adm}, json={"days": 30}).status_code == 200
    assert adm_client.delete(f"/api/history/{bid}", headers={"X-CSRF-Token": csrf_adm}).status_code == 200
