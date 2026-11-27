#!/usr/bin/env python3
"""
CLI Generator: Security Scan Output -> Formal VA Report (.DOCX & .PDF)
Sesuai format standar VA_Reports_DOCX/ dengan Watermark ASCII VA-GUARDIAN v1.0.
"""

from __future__ import annotations

import argparse
import os
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
AGENT_DIR = os.path.join(SCRIPT_DIR, "va_guardian")
if AGENT_DIR not in sys.path:
    sys.path.insert(0, AGENT_DIR)

from branding import ASCII_BANNER
from report_engine import generate_master_summary_reports, generate_target_reports
from scan_parser import parse_scan_files


def collect_inputs(paths: list[str]) -> list[tuple[str, bytes]]:
    collected: list[tuple[str, bytes]] = []
    for p in paths:
        if os.path.isdir(p):
            for root, _, files in os.walk(p):
                for fn in sorted(files):
                    if fn.lower().endswith((".txt", ".json", ".jsonl", ".log", ".csv", ".zip", ".js", ".xml")):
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


def main() -> int:
    print(ASCII_BANNER)
    parser = argparse.ArgumentParser(
        description="Konversi hasil pemindaian keamanan menjadi laporan VA formal (.DOCX & .PDF)."
    )
    parser.add_argument("inputs", nargs="+", help="Path file (.txt/.json/.zip/.js) atau folder hasil pemindaian")
    parser.add_argument("--target", default="", help="Override nama domain/target utama")
    parser.add_argument("--instansi", default="", help="Nama instansi pemilik sistem")
    parser.add_argument("--app-name", default="", help="Nama aplikasi/sistem")
    parser.add_argument("--auditor", default="Senior Security Auditor & AI Forensic Analyst", help="Nama auditor")
    parser.add_argument(
        "--out",
        default=os.path.join(SCRIPT_DIR, "VA_Reports_Output", "cli_output"),
        help="Direktori output untuk file .docx dan .pdf",
    )
    args = parser.parse_args()

    file_items = collect_inputs(args.inputs)
    if not file_items:
        print("❌ Tidak ada berkas scan valid yang dapat diproses.", file=sys.stderr)
        return 1

    scans = parse_scan_files(
        file_items,
        target_override=args.target,
        instansi_override=args.instansi,
        app_name_override=args.app_name,
    )
    if not scans:
        print("❌ Berkas scan kosong atau tidak valid (tidak ada target yang dapat diekstrak).", file=sys.stderr)
        return 1

    os.makedirs(args.out, exist_ok=True)
    if len(scans) > 1:
        m_docx, m_pdf = generate_master_summary_reports(scans, args.out, auditor_name=args.auditor)
        print(f"📘 Master Summary: {m_docx}")
        print(f"📕 Master Summary: {m_pdf}")

    for idx, sc in enumerate(scans, 1):
        docx_p, pdf_p = generate_target_reports(sc, args.out, index_num=idx, auditor_name=args.auditor)
        print(f"✅ [{idx:02d}] {sc.target} ({len(sc.findings)} temuan)")
        print(f"   DOCX: {docx_p}")
        print(f"   PDF : {pdf_p}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
