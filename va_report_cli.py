#!/usr/bin/env python3
"""
CLI Generator: Security Scan Output -> Formal VA Report (.DOCX, .PDF, HTML, JSON, CSV)
VA-GUARDIAN Forensic VA Engine v1.0.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
AGENT_DIR = os.path.join(SCRIPT_DIR, "va_guardian")
if AGENT_DIR not in sys.path:
    sys.path.insert(0, AGENT_DIR)

from branding import ASCII_BANNER
from llm_advisor import enrich_scan_with_llm
from notifier import format_batch_alert, send_webhook_message
from report_engine import (
    generate_interactive_html_report,
    generate_master_summary_reports,
    generate_target_reports,
)
from scan_parser import IMAGE_EXTS, PocImage, make_poc_image, parse_scan_files

SUPPORTED_SCAN_EXTS = (".txt", ".json", ".jsonl", ".log", ".csv", ".zip", ".js", ".xml", ".sarif", ".vaignore") + IMAGE_EXTS


def collect_inputs(paths: list[str]) -> list[tuple[str, bytes]]:
    collected: list[tuple[str, bytes]] = []
    for p in paths:
        if os.path.isdir(p):
            for root, _, files in os.walk(p):
                for fn in sorted(files):
                    if fn.lower().endswith(SUPPORTED_SCAN_EXTS):
                        full = os.path.join(root, fn)
                        rel = os.path.relpath(full, os.path.dirname(os.path.abspath(p)))
                        with open(full, "rb") as fh:
                            collected.append((rel, fh.read()))
        elif os.path.isfile(p):
            with open(p, "rb") as fh:
                collected.append((p, fh.read()))
        else:
            print(f"[!] Peringatan: Path tidak ditemukan: {p}", file=sys.stderr)
    return collected


def collect_pocs(paths: list[str]) -> list[PocImage]:
    pocs: list[PocImage] = []
    for p in paths:
        if os.path.isdir(p):
            for root, _, files in os.walk(p):
                for fn in sorted(files):
                    if fn.lower().endswith(IMAGE_EXTS):
                        full = os.path.join(root, fn)
                        with open(full, "rb") as fh:
                            img = make_poc_image(fh.read(), fn)
                        if img:
                            pocs.append(img)
        elif os.path.isfile(p):
            with open(p, "rb") as fh:
                img = make_poc_image(fh.read(), os.path.basename(p))
            if img:
                pocs.append(img)
    return pocs


def main() -> int:
    print(ASCII_BANNER)
    parser = argparse.ArgumentParser(
        description="Konversi hasil pemindaian keamanan menjadi laporan VA formal (.DOCX, .PDF, HTML, JSON, CSV)."
    )
    parser.add_argument("inputs", nargs="+", help="Path file scan atau folder hasil pemindaian")
    parser.add_argument("--target", default="", help="Override nama domain/target utama")
    parser.add_argument("--instansi", default="", help="Nama instansi pemilik sistem")
    parser.add_argument("--app-name", default="", help="Nama aplikasi/sistem")
    parser.add_argument("--auditor", default="Senior Security Auditor & AI Forensic Analyst", help="Nama auditor")
    parser.add_argument("--poc", nargs="*", default=[], help="Path gambar PoC (.png/.jpg/.webp) atau folder PoC")
    parser.add_argument("--logo", default="", help="Path file logo instansi (.png/.jpg) untuk cover laporan")
    parser.add_argument("--ignore", nargs="*", default=[], help="Pola false-positive untuk disaring")
    parser.add_argument("--llm", action="store_true", help="Aktifkan pengayaan narasi AI LLM (via VA_LLM_PROVIDER)")
    parser.add_argument("--notify", action="store_true", help="Kirim ringkasan hasil via Webhook (Telegram/Slack/Discord)")
    parser.add_argument("--export-html", action="store_true", help="Ekspor laporan interaktif offline (report_interactive.html)")
    parser.add_argument("--export-json", action="store_true", help="Ekspor ringkasan temuan ke findings.json")
    parser.add_argument("--export-csv", action="store_true", help="Ekspor ringkasan temuan ke findings.csv")
    parser.add_argument(
        "--out",
        default=os.path.join(SCRIPT_DIR, "VA_Reports_Output", "cli_output"),
        help="Direktori output untuk file laporan",
    )
    args = parser.parse_args()

    file_items = collect_inputs(args.inputs)
    if not file_items:
        print("❌ Tidak ada berkas scan valid yang dapat diproses.", file=sys.stderr)
        return 1

    extra_pocs = collect_pocs(args.poc) if args.poc else []
    logo_img = None
    if args.logo and os.path.isfile(args.logo):
        with open(args.logo, "rb") as lfh:
            logo_img = make_poc_image(lfh.read(), os.path.basename(args.logo))

    scans = parse_scan_files(
        file_items,
        target_override=args.target,
        instansi_override=args.instansi,
        app_name_override=args.app_name,
        extra_poc_images=extra_pocs,
        ignore_patterns=args.ignore,
    )
    if not scans:
        print("❌ Berkas scan kosong atau tidak valid (tidak ada target yang dapat diekstrak).", file=sys.stderr)
        return 1

    if args.llm:
        for sc in scans:
            res = enrich_scan_with_llm(sc)
            print(f"[AI] {sc.target}: {res['mode']}")

    os.makedirs(args.out, exist_ok=True)
    if len(scans) > 1:
        m_docx, m_pdf = generate_master_summary_reports(scans, args.out, auditor_name=args.auditor, logo_image=logo_img)
        print(f"📘 Master Summary: {m_docx}")
        print(f"📕 Master Summary: {m_pdf}")

    for idx, sc in enumerate(scans, 1):
        docx_p, pdf_p = generate_target_reports(sc, args.out, index_num=idx, auditor_name=args.auditor, logo_image=logo_img)
        score, grade = sc.posture_score()
        print(f"✅ [{idx:02d}] {sc.target} ({len(sc.findings)} temuan | Skor {score}/100 Grade {grade})")
        print(f"   DOCX: {docx_p}")
        print(f"   PDF : {pdf_p}")

    if args.export_html:
        hpath = os.path.join(args.out, "report_interactive.html")
        with open(hpath, "w", encoding="utf-8") as fh:
            fh.write(generate_interactive_html_report(scans, os.path.basename(args.out), auditor_name=args.auditor))
        print(f"🌐 HTML: {hpath}")

    if args.export_json:
        jpath = os.path.join(args.out, "findings.json")
        payload = [
            {
                "target": sc.target,
                "instansi": sc.instansi,
                "posture_score": sc.posture_score()[0],
                "tech_stack": sc.tech_stack,
                "findings": [
                    {
                        "title": f.title,
                        "severity": f.severity,
                        "owasp": getattr(f, "owasp", ""),
                        "cwe": f.cwe,
                        "cvss": f.cvss,
                        "loc": f.loc,
                        "mitigation": f.mitigation,
                    }
                    for f in sc.findings
                ],
            }
            for sc in scans
        ]
        with open(jpath, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
        print(f"🧾 JSON: {jpath}")

    if args.export_csv:
        def _csv_safe(val: str) -> str:
            return ("'" + val) if (val and val[0] in ("=", "+", "-", "@", "\t", "\r")) else val

        cpath = os.path.join(args.out, "findings.csv")
        with open(cpath, "w", newline="", encoding="utf-8-sig") as fh:
            w = csv.writer(fh)
            w.writerow(["Target", "Severity", "OWASP", "Title", "CWE", "CVSS", "Location", "Mitigation"])
            for sc in scans:
                for f in sc.findings:
                    w.writerow([
                        _csv_safe(sc.target),
                        _csv_safe(f.severity),
                        _csv_safe(getattr(f, "owasp", "")),
                        _csv_safe(f.title),
                        _csv_safe(f.cwe),
                        _csv_safe(f.cvss),
                        _csv_safe(f.loc),
                        _csv_safe(f.mitigation),
                    ])
        print(f"📊 CSV : {cpath}")

    if args.notify:
        wh_res = send_webhook_message(format_batch_alert({
            "batch_id": os.path.basename(args.out),
            "targets": [
                {
                    "target": sc.target,
                    "posture_score": sc.posture_score()[0],
                    "posture_grade": sc.posture_score()[1],
                    "findings": [{"severity": f.severity} for f in sc.findings],
                }
                for sc in scans
            ],
        }))
        print(f"📣 Webhook: {wh_res['message']}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
