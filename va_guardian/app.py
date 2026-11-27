#!/usr/bin/env python3
"""
Web Dashboard Drop-File VA Report Generator
Serves a dark-themed browser UI with drag-and-drop security scan upload,
automated finding analysis, ASCII forensic watermark, inline modal PDF preview,
and instant .DOCX + .PDF generation.
"""

from __future__ import annotations

import base64
import datetime
import hmac
import html
import io
import os
import re
import shutil
import sys
import uuid
import zipfile

import uvicorn
from starlette.applications import Starlette
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import FileResponse, HTMLResponse, JSONResponse, Response
from starlette.routing import Route

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
if CURRENT_DIR not in sys.path:
    sys.path.insert(0, CURRENT_DIR)

from branding import ASCII_BANNER
from scan_parser import parse_scan_files
from report_engine import generate_master_summary_reports, generate_target_reports, safe_filename_slug

WORKSPACE_ROOT = os.path.dirname(CURRENT_DIR)
OUTPUT_BASE = os.path.realpath(
    os.environ.get("VA_OUTPUT_BASE") or os.path.join(WORKSPACE_ROOT, "VA_Reports_Output")
)
os.makedirs(OUTPUT_BASE, exist_ok=True)

APP_VERSION = "1.0"
MAX_FILE_BYTES = 50 * 1024 * 1024
MAX_BATCH_BYTES = 200 * 1024 * 1024
SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,180}$")


def _resolve_batch_dir(raw_batch_id: str) -> str | None:
    if not raw_batch_id or raw_batch_id in {".", ".."} or ".." in raw_batch_id:
        return None
    if "/" in raw_batch_id or "\\" in raw_batch_id:
        return None
    if not SAFE_NAME_RE.fullmatch(raw_batch_id):
        return None
    candidate = os.path.realpath(os.path.join(OUTPUT_BASE, raw_batch_id))
    if not candidate.startswith(OUTPUT_BASE + os.sep):
        return None
    return candidate


def _resolve_batch_file(raw_batch_id: str, raw_filename: str) -> str | None:
    bdir = _resolve_batch_dir(raw_batch_id)
    if not bdir:
        return None
    if not raw_filename or raw_filename in {".", ".."} or ".." in raw_filename:
        return None
    if "/" in raw_filename or "\\" in raw_filename:
        return None
    if not SAFE_NAME_RE.fullmatch(raw_filename):
        return None
    fpath = os.path.realpath(os.path.join(bdir, raw_filename))
    if not fpath.startswith(bdir + os.sep):
        return None
    return fpath


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        return response


class OptionalBasicAuthMiddleware(BaseHTTPMiddleware):
    """Enforce HTTP Basic Auth on all endpoints except /health when VA_ADMIN_USER & VA_ADMIN_PASS are set."""

    async def dispatch(self, request, call_next):
        expected_user = os.environ.get("VA_ADMIN_USER", "").strip()
        expected_pass = os.environ.get("VA_ADMIN_PASS", "")
        if not expected_user or not expected_pass or request.url.path == "/health":
            return await call_next(request)

        auth_hdr = request.headers.get("authorization", "")
        if auth_hdr.lower().startswith("basic "):
            token = auth_hdr[6:].strip()
            try:
                decoded = base64.b64decode(token).decode("utf-8", errors="strict")
                if ":" in decoded:
                    user, pwd = decoded.split(":", 1)
                    if hmac.compare_digest(user, expected_user) and hmac.compare_digest(pwd, expected_pass):
                        return await call_next(request)
            except Exception:
                pass

        return Response(
            "Authentication required",
            status_code=401,
            headers={"WWW-Authenticate": 'Basic realm="VA-GUARDIAN v1.0"'},
        )


DASHBOARD_HTML = f"""<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>VA-GUARDIAN // Forensic VA Report Engine v1.0 (DOCX &amp; PDF)</title>
  <style>
    :root {{
      --bg: #070d19;
      --card: #111827;
      --card-2: #1e293b;
      --border: #334155;
      --text: #f8fafc;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --accent-2: #2563eb;
      --danger: #ef4444;
      --high: #f97316;
      --warn: #f59e0b;
      --success: #10b981;
    }}
    * {{ box-sizing: border-box; margin: 0; padding: 0; font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; scrollbar-width: thin; scrollbar-color: #334155 #0b1220; }}
    *::-webkit-scrollbar {{ height: 6px; width: 6px; }}
    *::-webkit-scrollbar-track {{ background: #0b1220; }}
    *::-webkit-scrollbar-thumb {{ background: #334155; border-radius: 999px; }}
    body {{ background: var(--bg); color: var(--text); min-height: 100vh; padding: 24px; line-height: 1.5; }}
    @media (max-width: 640px) {{ body {{ padding: 14px; }} }}
    .container {{ max-width: 1260px; margin: 0 auto; }}

    .ascii-header {{
      background: linear-gradient(135deg, #0b1220 0%, #0f172a 100%);
      border: 1px solid #1e3a8a;
      border-radius: 12px;
      padding: 14px 18px;
      margin-bottom: 18px;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
    }}
    .ascii-wrap {{ overflow-x: auto; max-width: 100%; }}
    .ascii-header pre {{
      font-family: "JetBrains Mono", "Fira Code", "Courier New", monospace;
      font-size: clamp(0.41rem, 1.45vw, 0.76rem);
      line-height: 1.25;
      color: #38bdf8;
      margin: 0;
      white-space: pre;
    }}
    .engine-meta {{
      display: flex;
      flex-direction: column;
      gap: 6px;
      padding-left: 16px;
      border-left: 1px solid #1e3a8a;
      min-width: 240px;
      font-size: 0.78rem;
      color: var(--muted);
    }}
    .engine-meta .em-row {{ display: flex; justify-content: space-between; gap: 12px; }}
    .engine-meta .em-val {{ color: #e2e8f0; font-weight: 600; }}
    .dot-live {{ display: inline-block; width: 8px; height: 8px; border-radius: 50%; background: var(--success); margin-right: 6px; box-shadow: 0 0 8px var(--success); }}
    @media (max-width: 1060px) {{
      .engine-meta {{ border-left: none; border-top: 1px solid #1e3a8a; padding-left: 0; padding-top: 10px; width: 100%; flex-direction: row; flex-wrap: wrap; gap: 10px 20px; }}
    }}

    header {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 16px; padding-bottom: 18px; border-bottom: 1px solid var(--border); margin-bottom: 24px; }}
    h1 {{ font-size: 1.48rem; font-weight: 700; display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }}
    .pill {{ background: #1e3a8a; color: #93c5fd; font-size: 0.72rem; padding: 4px 10px; border-radius: 999px; font-weight: 600; letter-spacing: 0.04em; text-transform: uppercase; white-space: nowrap; }}
    .sub {{ color: var(--muted); font-size: 0.87rem; margin-top: 6px; max-width: 780px; }}
    code {{ background: #0f172a; border: 1px solid #1e293b; padding: 1px 6px; border-radius: 4px; color: #7dd3fc; font-size: 0.82em; }}

    .grid-2 {{ display: grid; grid-template-columns: 1.1fr 0.9fr; gap: 20px; margin-bottom: 24px; }}
    @media (max-width: 920px) {{ .grid-2 {{ grid-template-columns: 1fr; }} }}

    .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 20px; }}
    .card-title {{ font-size: 1rem; font-weight: 600; margin-bottom: 14px; color: #e2e8f0; display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }}

    .dropzone {{
      border: 2px dashed #475569;
      border-radius: 12px;
      background: #0f172a;
      padding: 30px 18px;
      text-align: center;
      cursor: pointer;
      transition: all 0.2s ease;
    }}
    .dropzone:hover {{ border-color: #64748b; background: #111c33; }}
    .dropzone.dragover {{ border-color: var(--accent); background: #0c2340; transform: scale(1.008); }}
    .dropzone h3 {{ font-size: 1.02rem; margin-bottom: 6px; color: #f8fafc; }}
    .dropzone p {{ font-size: 0.83rem; color: var(--muted); }}
    .btn-row {{ display: flex; flex-wrap: wrap; justify-content: center; gap: 10px; margin-top: 14px; }}
    .btn {{ border: none; border-radius: 8px; padding: 9px 14px; font-size: 0.84rem; font-weight: 600; cursor: pointer; display: inline-flex; align-items: center; justify-content: center; gap: 6px; text-decoration: none; transition: 0.15s; white-space: nowrap; }}
    .btn-primary {{ background: var(--accent-2); color: #fff; }}
    .btn-primary:hover {{ background: #1d4ed8; }}
    .btn-outline {{ background: var(--card-2); color: #e2e8f0; border: 1px solid var(--border); }}
    .btn-outline:hover {{ border-color: var(--accent); color: var(--accent); }}
    .btn-success {{ background: #059669; color: #fff; }}
    .btn-success:hover {{ background: #047857; }}
    .btn-danger {{ background: #dc2626; color: #fff; }}
    .btn-danger:hover {{ background: #b91c1c; }}
    .btn-sm {{ padding: 5px 10px; font-size: 0.76rem; border-radius: 6px; }}
    .btn-lg {{ width: 100%; padding: 12px 16px; font-size: 0.92rem; margin-top: 14px; }}
    .btn:disabled {{ opacity: 0.5; cursor: not-allowed; }}

    .format-hints {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 8px; margin-top: 14px; }}
    .hint-chip {{ background: #0b1220; border: 1px solid #1e293b; border-radius: 8px; padding: 8px 10px; font-size: 0.76rem; color: var(--muted); }}
    .hint-chip strong {{ display: block; color: #cbd5e1; margin-bottom: 2px; }}

    .file-summary {{ display: none; justify-content: space-between; align-items: center; margin-top: 12px; font-size: 0.8rem; color: #93c5fd; }}
    .file-list {{ margin-top: 8px; max-height: 195px; overflow-y: auto; border: 1px solid var(--border); border-radius: 8px; background: #0f172a; padding: 6px; font-size: 0.81rem; display: none; }}
    .file-item {{ display: flex; justify-content: space-between; align-items: center; gap: 8px; padding: 5px 8px; border-bottom: 1px solid #1e293b; color: #cbd5e1; }}
    .file-item:last-child {{ border-bottom: none; }}
    .file-item .fname {{ overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}
    .file-item .fmeta {{ display: flex; align-items: center; gap: 8px; flex-shrink: 0; color: #64748b; }}
    .rm-file {{ background: transparent; border: 1px solid #334155; color: #94a3b8; border-radius: 4px; width: 20px; height: 20px; cursor: pointer; font-size: 0.75rem; line-height: 1; }}
    .rm-file:hover {{ border-color: var(--danger); color: #fca5a5; }}

    .form-group {{ margin-bottom: 12px; }}
    label {{ display: block; font-size: 0.8rem; color: var(--muted); margin-bottom: 5px; font-weight: 500; }}
    input[type="text"], input[type="search"] {{ width: 100%; background: #0f172a; border: 1px solid var(--border); color: #fff; border-radius: 8px; padding: 9px 12px; font-size: 0.87rem; outline: none; transition: border-color 0.15s; }}
    input[type="text"]:focus, input[type="search"]:focus {{ border-color: var(--accent); }}

    .status-bar {{ display: none; margin-top: 14px; padding: 11px 14px; border-radius: 8px; font-size: 0.85rem; align-items: center; gap: 10px; }}
    .status-info {{ display: flex; background: #1e3a8a40; border: 1px solid #3b82f6; color: #bfdbfe; }}
    .status-error {{ display: flex; background: #7f1d1d40; border: 1px solid #ef4444; color: #fecaca; }}
    .status-ok {{ display: flex; background: #064e3b40; border: 1px solid #10b981; color: #a7f3d0; }}
    .spinner {{ width: 16px; height: 16px; border: 2px solid rgba(191,219,254,0.3); border-top-color: #60a5fa; border-radius: 50%; animation: spin 0.75s linear infinite; flex-shrink: 0; }}
    @keyframes spin {{ to {{ transform: rotate(360deg); }} }}

    .results-area {{ display: none; margin-top: 24px; }}
    .target-card {{ background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 20px; margin-bottom: 20px; }}
    .target-header {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start; gap: 12px; margin-bottom: 16px; border-bottom: 1px solid var(--border); padding-bottom: 14px; }}
    .stats-row {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(110px, 1fr)); gap: 10px; margin-bottom: 16px; }}
    .stat-box {{ background: #0f172a; border: 1px solid #1e293b; border-radius: 8px; padding: 10px 12px; }}
    .stat-box .val {{ font-size: 1.2rem; font-weight: 700; color: var(--accent); }}
    .stat-box .lbl {{ font-size: 0.73rem; color: var(--muted); }}

    .filter-toolbar {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; margin-bottom: 12px; }}
    .sev-tabs {{ display: flex; flex-wrap: wrap; gap: 6px; }}
    .sev-tab {{ background: #0f172a; border: 1px solid var(--border); color: var(--muted); padding: 4px 10px; border-radius: 6px; font-size: 0.75rem; font-weight: 600; cursor: pointer; }}
    .sev-tab.active {{ background: var(--accent-2); border-color: var(--accent-2); color: #fff; }}
    .search-box {{ max-width: 260px; flex: 1; min-width: 180px; }}

    table {{ width: 100%; border-collapse: collapse; font-size: 0.84rem; }}
    th {{ text-align: left; background: #0f172a; color: var(--muted); padding: 10px 12px; border-bottom: 1px solid var(--border); white-space: nowrap; }}
    td {{ padding: 10px 12px; border-bottom: 1px solid #1e293b; vertical-align: top; }}
    .sev {{ display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 0.72rem; font-weight: 700; }}
    .sev-CRITICAL {{ background: #dc262630; color: #fca5a5; border: 1px solid #ef4444; }}
    .sev-HIGH {{ background: #ea580c30; color: #fdba74; border: 1px solid #f97316; }}
    .sev-MEDIUM {{ background: #d9770630; color: #fcd34d; border: 1px solid #f59e0b; }}
    .sev-LOW {{ background: #2563eb30; color: #93c5fd; border: 1px solid #3b82f6; }}
    .sev-INFO {{ background: #47556930; color: #cbd5e1; border: 1px solid #64748b; }}

    .history-list {{ display: grid; gap: 10px; }}
    .history-item {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; background: #0f172a; border: 1px solid #1e293b; border-radius: 8px; padding: 12px 14px; font-size: 0.85rem; }}
    .history-meta {{ display: flex; flex-direction: column; gap: 2px; }}
    .history-sub {{ font-size: 0.76rem; color: var(--muted); }}
    footer.wm-footer {{ margin-top: 28px; text-align: center; font-family: "Courier New", monospace; font-size: 0.76rem; color: #64748b; border-top: 1px solid #1e293b; padding-top: 14px; }}

    /* Inline PDF Preview Modal */
    .modal-backdrop {{
      display: none;
      position: fixed;
      inset: 0;
      background: rgba(2, 6, 23, 0.84);
      backdrop-filter: blur(4px);
      z-index: 999;
      padding: 20px;
      align-items: center;
      justify-content: center;
    }}
    .modal-backdrop.open {{ display: flex; }}
    .modal-box {{
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 12px;
      width: min(1080px, 100%);
      height: min(88vh, 880px);
      display: flex;
      flex-direction: column;
      overflow: hidden;
      box-shadow: 0 24px 60px rgba(0,0,0,0.65);
    }}
    .modal-head {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 10px;
      padding: 12px 16px;
      background: #0b1220;
      border-bottom: 1px solid var(--border);
    }}
    .modal-body {{ flex: 1; background: #0f172a; }}
    .modal-body iframe {{ width: 100%; height: 100%; border: none; }}
  </style>
</head>
<body>
  <div class="container">
    <div class="ascii-header">
      <div class="ascii-wrap">
        <pre>{html.escape(ASCII_BANNER)}</pre>
      </div>
      <div class="engine-meta">
        <div class="em-row"><span>Versi Engine</span><span class="em-val">v{APP_VERSION} (Production)</span></div>
        <div class="em-row"><span>Status Mesin</span><span class="em-val"><span class="dot-live"></span>Siap Operasional</span></div>
        <div class="em-row"><span>Format Output</span><span class="em-val">.DOCX + .PDF (A4)</span></div>
        <div class="em-row"><span>Watermark</span><span class="em-val">ASCII + Diagonal Seal</span></div>
        <div class="em-row"><span>Standar Audit</span><span class="em-val">OWASP / NIST / PTES</span></div>
      </div>
    </div>

    <header>
      <div>
        <h1>VA-GUARDIAN Report Engine <span class="pill">Scan &rarr; DOCX &amp; PDF</span></h1>
        <p class="sub">Drop file hasil pemindaian keamanan (<code>nuc_*.txt</code>, <code>nuclei.json</code>, <code>sec_finder.txt</code>, <code>200_sens.txt</code>, <code>param.txt</code>, <code>subdomains.txt</code>, <code>js-saved/*.js</code>, atau <code>.zip</code>) &mdash; laporan formal ber-watermark siap cetak.</p>
      </div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
        <button type="button" class="btn btn-outline" id="demoBtn">Uji Coba Data Simulasi Audit</button>
        <span class="pill" style="background:#064e3b;color:#6ee7b7;">Format VA_Reports_DOCX + Watermark ASCII</span>
      </div>
    </header>

    <div class="grid-2">
      <div class="card">
        <div class="card-title">
          <span>1. Drop Berkas Hasil Pemindaian (Maks. 50 MB/file)</span>
          <button type="button" class="btn btn-outline btn-sm" id="clearFilesBtn" style="display:none;">Reset File</button>
        </div>
        <div class="dropzone" id="dropzone" role="button" tabindex="0" aria-label="Area unggah berkas hasil pemindaian keamanan">
          <h3>Tarik &amp; Lepaskan File / Folder Hasil Scan di Sini</h3>
          <p>Klik area ini atau pilih tombol di bawah &mdash; mendukung multi-file, arsip <code>.zip</code>, atau folder <code>target_output/</code></p>
          <div class="btn-row">
            <button type="button" class="btn btn-primary" id="pickFilesBtn">Pilih File / ZIP</button>
            <button type="button" class="btn btn-outline" id="pickFolderBtn">Pilih Folder Scan</button>
          </div>
          <input type="file" id="fileInput" multiple style="display:none">
          <input type="file" id="folderInput" webkitdirectory directory multiple style="display:none">
        </div>
        <div class="format-hints" id="formatHints">
          <div class="hint-chip"><strong>Nuclei (CLI / JSON)</strong><code>nuc_*.txt</code>, <code>nuclei.json</code></div>
          <div class="hint-chip"><strong>Secrets &amp; JS</strong><code>sec_finder.txt</code>, <code>js-saved/*.js</code></div>
          <div class="hint-chip"><strong>Path &amp; Param</strong><code>200_sens.txt</code>, <code>param.txt</code></div>
          <div class="hint-chip"><strong>Recon &amp; Arsip</strong><code>subdomains.txt</code>, <code>*.zip</code></div>
        </div>
        <div class="file-summary" id="fileSummary"></div>
        <div class="file-list" id="fileList"></div>
      </div>

      <div class="card">
        <div class="card-title">2. Identitas Instansi &amp; Konfigurasi Laporan</div>
        <div class="form-group">
          <label for="targetInput">Nama Target / Domain (Opsional &mdash; otomatis dideteksi dari isi scan)</label>
          <input type="text" id="targetInput" placeholder="Contoh: diskominfo.contohkab.go.id">
        </div>
        <div class="form-group">
          <label for="instansiInput">Nama Instansi Pemilik (Opsional &mdash; otomatis diinferensi jika kosong)</label>
          <input type="text" id="instansiInput" placeholder="Contoh: Dinas Komunikasi dan Informatika Kab. Contoh">
        </div>
        <div class="form-group">
          <label for="appNameInput">Nama Sistem / Aplikasi (Opsional)</label>
          <input type="text" id="appNameInput" placeholder="Contoh: Portal Layanan Publik &amp; Sistem Informasi Terpadu">
        </div>
        <div class="form-group">
          <label for="auditorInput">Nama Auditor / Penyusun</label>
          <input type="text" id="auditorInput" value="Senior Security Auditor &amp; AI Forensic Analyst">
        </div>
        <button type="button" class="btn btn-success btn-lg" id="generateBtn" disabled>Analisis &amp; Susun Laporan (.DOCX + .PDF)</button>
        <div class="status-bar" id="statusBar" role="status" aria-live="polite"></div>
      </div>
    </div>

    <div class="results-area" id="resultsArea"></div>

    <div class="card" style="margin-top: 24px;">
      <div class="card-title">
        <span>Riwayat Laporan Tersimpan (<code>VA_Reports_Output/</code>)</span>
        <button type="button" class="btn btn-outline btn-sm" id="refreshHistoryBtn">Refresh</button>
      </div>
      <div class="history-list" id="historyList"><p style="color:var(--muted);font-size:0.85rem;">Memuat riwayat...</p></div>
    </div>

    <footer class="wm-footer">
      [VA-GUARDIAN // FORENSIC VA ENGINE] &bull; KLASIFIKASI: SANGAT RAHASIA / RESTRICTED &bull; STANDAR: OWASP TOP 10 / NIST SP 800-115 / PTES
    </footer>
  </div>

  <!-- Inline PDF Preview Modal -->
  <div class="modal-backdrop" id="pdfModal" aria-hidden="true">
    <div class="modal-box" role="dialog" aria-modal="true" aria-labelledby="pdfModalTitle">
      <div class="modal-head">
        <strong id="pdfModalTitle" style="color:#f8fafc;font-size:0.92rem;">Preview Laporan PDF</strong>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <a class="btn btn-outline btn-sm" id="pdfModalNewTab" href="#" target="_blank" rel="noopener">Buka Tab Baru</a>
          <a class="btn btn-danger btn-sm" id="pdfModalDownload" href="#">Download .PDF</a>
          <button type="button" class="btn btn-outline btn-sm" id="pdfModalClose">Tutup (Esc)</button>
        </div>
      </div>
      <div class="modal-body">
        <iframe id="pdfModalFrame" title="Inline PDF Report Preview"></iframe>
      </div>
    </div>
  </div>

  <script>
    let selectedFiles = [];
    let lastTargets = [];
    const ALLOWED_EXTS = ['.txt', '.json', '.jsonl', '.log', '.csv', '.js', '.zip', '.xml'];
    const MAX_FILE_SIZE = 50 * 1024 * 1024;

    const dropzone = document.getElementById('dropzone');
    const fileInput = document.getElementById('fileInput');
    const folderInput = document.getElementById('folderInput');
    const pickFilesBtn = document.getElementById('pickFilesBtn');
    const pickFolderBtn = document.getElementById('pickFolderBtn');
    const fileSummaryEl = document.getElementById('fileSummary');
    const fileListEl = document.getElementById('fileList');
    const formatHintsEl = document.getElementById('formatHints');
    const clearBtn = document.getElementById('clearFilesBtn');
    const generateBtn = document.getElementById('generateBtn');
    const demoBtn = document.getElementById('demoBtn');
    const refreshHistoryBtn = document.getElementById('refreshHistoryBtn');
    const statusBar = document.getElementById('statusBar');
    const resultsArea = document.getElementById('resultsArea');

    const pdfModal = document.getElementById('pdfModal');
    const pdfModalFrame = document.getElementById('pdfModalFrame');
    const pdfModalTitle = document.getElementById('pdfModalTitle');
    const pdfModalNewTab = document.getElementById('pdfModalNewTab');
    const pdfModalDownload = document.getElementById('pdfModalDownload');
    const pdfModalClose = document.getElementById('pdfModalClose');

    function escapeHtml(s) {{
      return String(s).replace(/[&<>"']/g, m => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[m]));
    }}

    function formatBytes(bytes) {{
      if (bytes < 1024) return bytes + ' B';
      if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
      return (bytes / (1024 * 1024)).toFixed(2) + ' MB';
    }}

    function showStatus(msg, cls, loading = false) {{
      statusBar.className = 'status-bar ' + cls;
      statusBar.style.display = 'flex';
      statusBar.innerHTML = (loading ? '<span class="spinner" aria-hidden="true"></span>' : '') + '<span>' + escapeHtml(msg) + '</span>';
    }}

    function hideStatus() {{
      statusBar.style.display = 'none';
      statusBar.className = 'status-bar';
      statusBar.innerHTML = '';
    }}

    function isSupportedScanFile(f) {{
      const name = (f.name || '').toLowerCase();
      return ALLOWED_EXTS.some(ext => name.endsWith(ext));
    }}

    function addFiles(files, filterUnsupported = false) {{
      let skippedExt = 0;
      let skippedHuge = 0;
      const existingKeys = new Set(selectedFiles.map(f => (f.webkitRelativePath || f.relativePath || f.name) + ':' + f.size));
      for (const f of files) {{
        if (filterUnsupported && !isSupportedScanFile(f)) {{
          skippedExt++;
          continue;
        }}
        if (f.size > MAX_FILE_SIZE) {{
          skippedHuge++;
          continue;
        }}
        const rel = f.webkitRelativePath || f.relativePath || f.name;
        const key = rel + ':' + f.size;
        if (!existingKeys.has(key)) {{
          existingKeys.add(key);
          selectedFiles.push(f);
        }}
      }}
      updateFileUI();
      if (skippedHuge > 0) {{
        showStatus(`${{skippedHuge}} berkas dilewati karena melebihi batas 50 MB per file.`, 'status-error');
      }} else if (skippedExt > 0 && selectedFiles.length > 0) {{
        showStatus(`${{selectedFiles.length}} berkas scan siap dianalisis (${{skippedExt}} berkas non-scan seperti gambar/aset dilewati otomatis).`, 'status-info');
      }}
    }}

    function removeFileAt(idx) {{
      selectedFiles.splice(idx, 1);
      updateFileUI();
    }}

    function updateFileUI() {{
      if (selectedFiles.length === 0) {{
        fileListEl.style.display = 'none';
        fileSummaryEl.style.display = 'none';
        clearBtn.style.display = 'none';
        formatHintsEl.style.display = 'grid';
        generateBtn.disabled = true;
        return;
      }}
      const totalBytes = selectedFiles.reduce((acc, f) => acc + f.size, 0);
      fileSummaryEl.style.display = 'flex';
      fileSummaryEl.innerHTML = `<span><strong>${{selectedFiles.length}}</strong> berkas dipilih</span><span>Total: ${{formatBytes(totalBytes)}}</span>`;
      fileListEl.style.display = 'block';
      clearBtn.style.display = 'inline-flex';
      formatHintsEl.style.display = 'none';
      generateBtn.disabled = false;
      fileListEl.innerHTML = selectedFiles.map((f, idx) => {{
        const rel = f.webkitRelativePath || f.relativePath || f.name;
        return `<div class="file-item">
          <span class="fname" title="${{escapeHtml(rel)}}">${{escapeHtml(rel)}}</span>
          <span class="fmeta">
            <span>${{formatBytes(f.size)}}</span>
            <button type="button" class="rm-file" title="Hapus berkas" onclick="removeFileAt(${{idx}})">&times;</button>
          </span>
        </div>`;
      }}).join('');
    }}

    pickFilesBtn.onclick = e => {{ e.stopPropagation(); fileInput.click(); }};
    pickFolderBtn.onclick = e => {{ e.stopPropagation(); folderInput.click(); }};
    dropzone.onclick = e => {{
      if (e.target.closest('button')) return;
      fileInput.click();
    }};
    dropzone.onkeydown = e => {{
      if (e.key === 'Enter' || e.key === ' ') {{
        e.preventDefault();
        fileInput.click();
      }}
    }};

    clearBtn.onclick = () => {{
      selectedFiles = [];
      fileInput.value = '';
      folderInput.value = '';
      updateFileUI();
      hideStatus();
    }};

    fileInput.onchange = e => {{ addFiles(e.target.files, false); fileInput.value = ''; }};
    folderInput.onchange = e => {{ addFiles(e.target.files, true); folderInput.value = ''; }};

    dropzone.ondragover = e => {{ e.preventDefault(); dropzone.classList.add('dragover'); }};
    dropzone.ondragleave = () => dropzone.classList.remove('dragover');
    dropzone.ondrop = async e => {{
      e.preventDefault();
      dropzone.classList.remove('dragover');
      if (e.dataTransfer.items) {{
        const entries = [...e.dataTransfer.items].map(i => i.webkitGetAsEntry ? i.webkitGetAsEntry() : null).filter(Boolean);
        if (entries.length > 0) {{
          const collected = [];
          for (const entry of entries) await traverseEntry(entry, '', collected);
          addFiles(collected, entries.some(en => en.isDirectory));
          return;
        }}
      }}
      addFiles(e.dataTransfer.files, false);
    }};

    async function traverseEntry(entry, prefix, outArr) {{
      if (entry.isFile) {{
        const file = await new Promise(res => entry.file(res));
        file.relativePath = prefix + file.name;
        outArr.push(file);
      }} else if (entry.isDirectory) {{
        const reader = entry.createReader();
        const readAll = async () => {{
          const batch = await new Promise(res => reader.readEntries(res));
          if (!batch.length) return [];
          return batch.concat(await readAll());
        }};
        const children = await readAll();
        for (const c of children) await traverseEntry(c, prefix + entry.name + '/', outArr);
      }}
    }}

    ['targetInput', 'instansiInput', 'appNameInput', 'auditorInput'].forEach(id => {{
      document.getElementById(id).addEventListener('keydown', e => {{
        if (e.key === 'Enter' && !generateBtn.disabled) {{
          e.preventDefault();
          generateBtn.click();
        }}
      }});
    }});

    function openPdfPreview(viewUrl, dlUrl, titleText) {{
      pdfModalTitle.textContent = titleText || 'Preview Laporan PDF';
      pdfModalFrame.src = viewUrl;
      pdfModalNewTab.href = viewUrl;
      pdfModalDownload.href = dlUrl || viewUrl;
      pdfModal.classList.add('open');
      pdfModal.setAttribute('aria-hidden', 'false');
    }}

    function closePdfPreview() {{
      pdfModal.classList.remove('open');
      pdfModal.setAttribute('aria-hidden', 'true');
      pdfModalFrame.src = 'about:blank';
    }}

    pdfModalClose.onclick = closePdfPreview;
    pdfModal.onclick = e => {{ if (e.target === pdfModal) closePdfPreview(); }};
    document.addEventListener('keydown', e => {{
      if (e.key === 'Escape' && pdfModal.classList.contains('open')) closePdfPreview();
    }});

    demoBtn.onclick = async () => {{
      demoBtn.disabled = true;
      showStatus('Menjalankan simulasi audit keamanan dan menyusun laporan contoh (.DOCX + .PDF)...', 'status-info', true);
      try {{
        const resp = await fetch('/api/demo', {{ method: 'POST' }});
        const data = await resp.json();
        if (!resp.ok) throw new Error(data.error || 'Demo gagal');
        showStatus(`Simulasi selesai! ${{data.targets.length}} laporan contoh lengkap dengan watermark ASCII telah disusun.`, 'status-ok');
        renderResults(data, true);
        loadHistory();
      }} catch (err) {{
        showStatus('Error: ' + err.message, 'status-error');
      }} finally {{
        demoBtn.disabled = false;
      }}
    }};

    generateBtn.onclick = async () => {{
      if (!selectedFiles.length) return;
      generateBtn.disabled = true;
      showStatus('Engine sedang membaca artefak pemindaian, mengklasifikasikan CWE/CVSS, dan menyusun DOCX + PDF...', 'status-info', true);

      const fd = new FormData();
      for (const f of selectedFiles) {{
        const rel = f.webkitRelativePath || f.relativePath || f.name;
        fd.append('files', f, rel);
      }}
      fd.append('target', document.getElementById('targetInput').value);
      fd.append('instansi', document.getElementById('instansiInput').value);
      fd.append('app_name', document.getElementById('appNameInput').value);
      fd.append('auditor', document.getElementById('auditorInput').value);

      try {{
        const resp = await fetch('/api/analyze', {{ method: 'POST', body: fd }});
        let data;
        try {{
          data = await resp.json();
        }} catch (_) {{
          throw new Error(`Server mengembalikan HTTP ${{resp.status}}`);
        }}
        if (!resp.ok) throw new Error(data.error || 'Gagal memproses file');

        showStatus(`Selesai! ${{data.targets.length}} laporan target berhasil disusun dalam format .DOCX dan .PDF.`, 'status-ok');
        renderResults(data, false);
        loadHistory();
      }} catch (err) {{
        showStatus('Error: ' + err.message, 'status-error');
      }} finally {{
        generateBtn.disabled = selectedFiles.length === 0;
      }}
    }};

    function filterFindingsTable(targetIdx, sevFilter, query) {{
      const tbody = document.getElementById(`tbody-${{targetIdx}}`);
      const countEl = document.getElementById(`fcount-${{targetIdx}}`);
      if (!tbody) return;
      const q = (query || '').toLowerCase().trim();
      let visible = 0;
      for (const tr of tbody.querySelectorAll('tr')) {{
        const rowSev = tr.dataset.sev || '';
        const rowText = tr.dataset.search || '';
        const okSev = sevFilter === 'ALL' || rowSev === sevFilter;
        const okQ = !q || rowText.includes(q);
        tr.style.display = (okSev && okQ) ? '' : 'none';
        if (okSev && okQ) visible++;
      }}
      if (countEl) countEl.textContent = `${{visible}} ditampilkan`;
    }}

    function renderResults(data, isDemo = false) {{
      lastTargets = data.targets || [];
      resultsArea.style.display = 'block';
      const modePill = isDemo
        ? '<span class="pill" style="background:#7c2d12;color:#fdba74;margin-left:8px;">MODE SIMULASI</span>'
        : '<span class="pill" style="background:#064e3b;color:#6ee7b7;margin-left:8px;">HASIL ANALISIS</span>';

      let htmlOut = `<div class="card" style="margin-bottom:18px;display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;">
        <div>
          <strong>Batch ID:</strong> <code>${{escapeHtml(data.batch_id)}}</code>${{modePill}}<br>
          <span style="color:var(--muted);font-size:0.8rem;">Tersimpan di <code>${{escapeHtml(data.output_dir)}}</code></span>
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          ${{data.master_docx ? `<a class="btn btn-outline" href="${{data.master_docx}}">Master Summary DOCX</a>` : ''}}
          ${{data.master_pdf ? `<button type="button" class="btn btn-outline" onclick="openPdfPreview('${{escapeHtml(data.master_pdf_view || data.master_pdf)}}', '${{escapeHtml(data.master_pdf)}}', 'Master Executive Summary PDF')">Preview Master PDF</button>` : ''}}
          <a class="btn btn-primary" href="${{data.bundle_zip}}">Download Semua (.ZIP)</a>
        </div>
      </div>`;

      data.targets.forEach((t, tIdx) => {{
        const sevCounts = {{ CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 }};
        for (const f of t.findings) sevCounts[f.severity] = (sevCounts[f.severity] || 0) + 1;

        const rows = t.findings.map((f, i) => {{
          const searchBlob = `${{f.severity}} ${{f.title}} ${{f.cwe}} ${{f.loc}} ${{f.mitigation}}`.toLowerCase();
          return `
          <tr data-sev="${{escapeHtml(f.severity)}}" data-search="${{escapeHtml(searchBlob)}}">
            <td>${{i+1}}</td>
            <td><span class="sev sev-${{escapeHtml(f.severity)}}">${{escapeHtml(f.severity)}}</span></td>
            <td><strong>${{escapeHtml(f.title)}}</strong><br><span style="color:#94a3b8;font-size:0.78rem">${{escapeHtml(f.cwe)}} &bull; CVSS: ${{escapeHtml(f.cvss)}}</span></td>
            <td style="word-break:break-all;font-size:0.78rem">${{escapeHtml(f.loc)}}</td>
            <td style="font-size:0.78rem">${{escapeHtml(f.mitigation)}}</td>
          </tr>`;
        }}).join('');

        htmlOut += `
          <div class="target-card" id="target-card-${{tIdx}}">
            <div class="target-header">
              <div>
                <h2 style="font-size:1.2rem;color:#fff;">${{escapeHtml(t.target)}}</h2>
                <p style="color:#94a3b8;font-size:0.86rem;">${{escapeHtml(t.instansi)}} &bull; <strong>Risk:</strong> ${{escapeHtml(t.overall_risk)}}</p>
              </div>
              <div style="display:flex;gap:8px;flex-wrap:wrap;">
                <button type="button" class="btn btn-outline" onclick="openPdfPreview('${{escapeHtml(t.pdf_view_url)}}', '${{escapeHtml(t.pdf_url)}}', 'Preview VA Report — ${{escapeHtml(t.target)}}')">Preview PDF</button>
                <a class="btn btn-primary" href="${{t.docx_url}}">Download .DOCX</a>
                <a class="btn btn-danger" href="${{t.pdf_url}}">Download .PDF</a>
              </div>
            </div>
            <div class="stats-row">
              <div class="stat-box"><div class="val">${{t.findings.length}}</div><div class="lbl">Total Temuan</div></div>
              <div class="stat-box"><div class="val">${{t.stats.nuclei_hits || 0}}</div><div class="lbl">Nuclei Hits</div></div>
              <div class="stat-box"><div class="val">${{t.stats.secrets || 0}}</div><div class="lbl">Secrets</div></div>
              <div class="stat-box"><div class="val">${{t.stats.sens_200 || 0}}</div><div class="lbl">HTTP 200 Sens</div></div>
              <div class="stat-box"><div class="val">${{t.stats.sens_403 || 0}}</div><div class="lbl">HTTP 403</div></div>
              <div class="stat-box"><div class="val">${{t.stats.params || 0}}</div><div class="lbl">Params</div></div>
              <div class="stat-box"><div class="val">${{t.stats.js_files || 0}}</div><div class="lbl">Berkas JS</div></div>
              <div class="stat-box"><div class="val">${{t.stats.subdomains || 0}}</div><div class="lbl">Subdomains</div></div>
              <div class="stat-box"><div class="val">${{t.stats.active_hosts || 0}}</div><div class="lbl">Live Hosts</div></div>
            </div>
            ${{t.findings.length ? `
              <div class="filter-toolbar">
                <div class="sev-tabs" id="sev-tabs-${{tIdx}}">
                  <button type="button" class="sev-tab active" data-sev="ALL">Semua (${{t.findings.length}})</button>
                  ${{['CRITICAL','HIGH','MEDIUM','LOW','INFO'].filter(s => sevCounts[s] > 0).map(s => `<button type="button" class="sev-tab" data-sev="${{s}}">${{s}} (${{sevCounts[s]}})</button>`).join('')}}
                </div>
                <div style="display:flex;align-items:center;gap:10px;flex:1;justify-content:flex-end;">
                  <span id="fcount-${{tIdx}}" style="font-size:0.76rem;color:var(--muted);">${{t.findings.length}} ditampilkan</span>
                  <input type="search" class="search-box" id="fsearch-${{tIdx}}" placeholder="Cari temuan, CWE, URL...">
                </div>
              </div>
              <div style="overflow-x:auto;">
                <table>
                  <thead><tr><th>#</th><th>Severity</th><th>Temuan &amp; CWE</th><th>Lokasi</th><th>Rekomendasi Mitigasi</th></tr></thead>
                  <tbody id="tbody-${{tIdx}}">${{rows}}</tbody>
                </table>
              </div>
            ` : '<p style="color:#94a3b8;font-size:0.88rem;">Tidak ada temuan kerentanan eksplisit; laporan berisi pemetaan aset dan rekomendasi hardening.</p>'}}
          </div>
        `;
      }});
      resultsArea.innerHTML = htmlOut;

      data.targets.forEach((t, tIdx) => {{
        const tabs = document.getElementById(`sev-tabs-${{tIdx}}`);
        const search = document.getElementById(`fsearch-${{tIdx}}`);
        if (!tabs || !search) return;
        let currentSev = 'ALL';
        tabs.querySelectorAll('.sev-tab').forEach(btn => {{
          btn.onclick = () => {{
            tabs.querySelectorAll('.sev-tab').forEach(b => b.classList.remove('active'));
            btn.classList.add('active');
            currentSev = btn.dataset.sev;
            filterFindingsTable(tIdx, currentSev, search.value);
          }};
        }});
        search.oninput = () => filterFindingsTable(tIdx, currentSev, search.value);
      }});

      resultsArea.scrollIntoView({{ behavior: 'smooth' }});
    }}

    async function deleteBatch(batchId) {{
      if (!confirm('Hapus arsip laporan batch ' + batchId + '?')) return;
      try {{
        const res = await fetch('/api/history/' + encodeURIComponent(batchId), {{ method: 'DELETE' }});
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Gagal menghapus batch');
        showStatus(`Arsip laporan ${{batchId}} telah dihapus.`, 'status-ok');
        loadHistory();
      }} catch (err) {{
        showStatus('Error: ' + err.message, 'status-error');
      }}
    }}

    refreshHistoryBtn.onclick = loadHistory;

    async function loadHistory() {{
      const listEl = document.getElementById('historyList');
      try {{
        const res = await fetch('/api/history');
        const data = await res.json();
        if (!data.batches.length) {{
          listEl.innerHTML = '<p style="color:var(--muted);font-size:0.85rem;">Belum ada laporan yang dibuat dari dashboard ini.</p>';
          return;
        }}
        listEl.innerHTML = data.batches.map(b => `
          <div class="history-item">
            <div class="history-meta">
              <strong>${{escapeHtml(b.batch_id)}}</strong>
              <span class="history-sub">${{b.files.length}} berkas &bull; ${{escapeHtml(b.updated_at || '-')}} &bull; ${{formatBytes(b.total_bytes || 0)}}</span>
            </div>
            <div style="display:flex;gap:6px;flex-wrap:wrap;">
              ${{b.files.map(fn => fn.endsWith('.pdf')
                ? `<button type="button" class="btn btn-outline btn-sm" onclick="openPdfPreview('/view/${{encodeURIComponent(b.batch_id)}}/${{encodeURIComponent(fn)}}', '/download/${{encodeURIComponent(b.batch_id)}}/${{encodeURIComponent(fn)}}', '${{escapeHtml(fn)}}')">${{escapeHtml(fn)}} (Preview)</button>`
                : `<a class="btn btn-outline btn-sm" href="/download/${{encodeURIComponent(b.batch_id)}}/${{encodeURIComponent(fn)}}">${{escapeHtml(fn)}}</a>`
              ).join('')}}
              <a class="btn btn-primary btn-sm" href="/download-zip/${{encodeURIComponent(b.batch_id)}}">ZIP</a>
              <button type="button" class="btn btn-danger btn-sm" onclick="deleteBatch('${{escapeHtml(b.batch_id)}}')">Hapus</button>
            </div>
          </div>
        `).join('');
      }} catch (e) {{
        listEl.innerHTML = '<p style="color:#ef4444;">Gagal memuat riwayat.</p>';
      }}
    }}

    loadHistory();
  </script>
</body>
</html>
"""


def _process_and_store(
    file_items: list[tuple[str, bytes]],
    target_ov: str = "",
    instansi_ov: str = "",
    app_ov: str = "",
    auditor: str = "Senior Security Auditor & AI Forensic Analyst",
) -> dict:
    scans = parse_scan_files(
        file_items,
        target_override=target_ov,
        instansi_override=instansi_ov,
        app_name_override=app_ov,
    )
    if not scans:
        return {}

    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    short_id = uuid.uuid4().hex[:6]
    lead_name = safe_filename_slug(scans[0].target, max_len=55)
    batch_id = f"{ts}_{lead_name}_{short_id}"
    batch_dir = os.path.join(OUTPUT_BASE, batch_id)
    os.makedirs(batch_dir, exist_ok=True)

    master_docx_url = None
    master_pdf_url = None
    master_pdf_view_url = None
    if len(scans) > 1:
        m_docx, m_pdf = generate_master_summary_reports(scans, batch_dir, auditor_name=auditor)
        master_docx_url = f"/download/{batch_id}/{os.path.basename(m_docx)}"
        master_pdf_url = f"/download/{batch_id}/{os.path.basename(m_pdf)}"
        master_pdf_view_url = f"/view/{batch_id}/{os.path.basename(m_pdf)}"

    targets_payload = []
    for idx, sc in enumerate(scans, 1):
        docx_path, pdf_path = generate_target_reports(sc, batch_dir, index_num=idx, auditor_name=auditor)
        risk_lvl, _, _ = sc.overall_risk()
        pdf_name = os.path.basename(pdf_path)
        targets_payload.append({
            "target": sc.target,
            "instansi": sc.instansi,
            "app_name": sc.app_name,
            "overall_risk": risk_lvl,
            "stats": sc.raw_stats,
            "docx_url": f"/download/{batch_id}/{os.path.basename(docx_path)}",
            "pdf_url": f"/download/{batch_id}/{pdf_name}",
            "pdf_view_url": f"/view/{batch_id}/{pdf_name}",
            "findings": [
                {
                    "title": f.title,
                    "severity": f.severity,
                    "cwe": f.cwe,
                    "cvss": f.cvss,
                    "loc": f.loc,
                    "mitigation": f.mitigation,
                }
                for f in sc.findings
            ],
        })

    return {
        "batch_id": batch_id,
        "output_dir": batch_dir,
        "master_docx": master_docx_url,
        "master_pdf": master_pdf_url,
        "master_pdf_view": master_pdf_view_url,
        "bundle_zip": f"/download-zip/{batch_id}",
        "targets": targets_payload,
    }


async def homepage(request):
    return HTMLResponse(DASHBOARD_HTML)


async def healthcheck(request):
    return JSONResponse({"status": "ok", "version": APP_VERSION, "engine": f"VA-GUARDIAN Forensic VA Engine v{APP_VERSION}"})


async def api_analyze(request):
    try:
        form = await request.form(max_files=5000, max_part_size=MAX_FILE_BYTES)
    except Exception as exc:
        return JSONResponse({"error": f"Form unggahan tidak valid atau melebihi batas ukuran (50 MB/file): {exc}"}, status_code=400)

    uploads = form.getlist("files")
    if not uploads:
        return JSONResponse({"error": "Tidak ada file scan yang dikirim."}, status_code=400)

    file_items: list[tuple[str, bytes]] = []
    total_bytes = 0
    for up in uploads:
        raw = await up.read()
        if len(raw) > MAX_FILE_BYTES:
            return JSONResponse({"error": f"Berkas '{getattr(up, 'filename', 'file')}' melebihi batas 50 MB."}, status_code=413)
        total_bytes += len(raw)
        if total_bytes > MAX_BATCH_BYTES:
            return JSONResponse({"error": "Total ukuran batch unggahan melebihi batas 200 MB."}, status_code=413)
        fname = getattr(up, "filename", "scan.txt") or "scan.txt"
        file_items.append((fname, raw))

    try:
        payload = _process_and_store(
            file_items,
            target_ov=str(form.get("target") or "").strip(),
            instansi_ov=str(form.get("instansi") or "").strip(),
            app_ov=str(form.get("app_name") or "").strip(),
            auditor=str(form.get("auditor") or "Senior Security Auditor & AI Forensic Analyst").strip() or "Senior Security Auditor & AI Forensic Analyst",
        )
    except Exception as exc:
        return JSONResponse({"error": f"Gagal menyusun laporan: {exc}"}, status_code=500)

    if not payload:
        return JSONResponse({"error": "Berkas yang diunggah kosong, terenkripsi, atau tidak memiliki konten scan yang valid."}, status_code=400)
    return JSONResponse(payload)


async def api_demo(request):
    demo_files = [
        ("target_output/diskominfo.contohkab.go.id/subdomains.txt", b"diskominfo.contohkab.go.id\nstaging.diskominfo.contohkab.go.id\napi.diskominfo.contohkab.go.id\n"),
        ("target_output/diskominfo.contohkab.go.id/active.txt", b"https://diskominfo.contohkab.go.id\nhttps://staging.diskominfo.contohkab.go.id\n"),
        ("target_output/diskominfo.contohkab.go.id/nuc_active.txt", (
            "\x1b[92m[dotenv-exposure]\x1b[0m [http] \x1b[91m[critical]\x1b[0m https://diskominfo.contohkab.go.id/.env\n"
            "[CVE-2023-23752] [http] [high] https://diskominfo.contohkab.go.id/api/index.php/v1/config/application?public=true\n"
            "[http-missing-security-headers:x-frame-options] [http] [info] https://diskominfo.contohkab.go.id\n"
        ).encode()),
        ("target_output/diskominfo.contohkab.go.id/sec_finder.txt", b"[ + ] URL: https://diskominfo.contohkab.go.id/assets/app.js\n[ + ] telegram_bot_token -> 123456789:AAFakeDemoTokenForTestingPurposes\n"),
        ("target_output/diskominfo.contohkab.go.id/200_sens.txt", b"https://diskominfo.contohkab.go.id/phpinfo.php\nhttps://diskominfo.contohkab.go.id/backup.sql\n"),
        ("target_output/diskominfo.contohkab.go.id/param.txt", b"https://diskominfo.contohkab.go.id/berita.php?id=12\nhttps://diskominfo.contohkab.go.id/redirect.php?url=https://contoh.go.id\n"),
    ]
    try:
        payload = _process_and_store(demo_files)
        return JSONResponse(payload)
    except Exception as exc:
        return JSONResponse({"error": f"Simulasi gagal: {exc}"}, status_code=500)


async def api_history(request):
    batches = []
    if os.path.isdir(OUTPUT_BASE):
        entries = []
        for name in os.listdir(OUTPUT_BASE):
            bdir = _resolve_batch_dir(name)
            if not bdir or not os.path.isdir(bdir):
                continue
            files = sorted(f for f in os.listdir(bdir) if f.endswith((".docx", ".pdf")))
            if not files:
                continue
            mtime = os.path.getmtime(bdir)
            total_bytes = sum(
                os.path.getsize(os.path.join(bdir, f))
                for f in files
                if os.path.isfile(os.path.join(bdir, f))
            )
            entries.append((mtime, name, files, total_bytes))

        entries.sort(key=lambda x: x[0], reverse=True)
        for mtime, name, files, total_bytes in entries[:25]:
            dt_str = datetime.datetime.fromtimestamp(mtime).strftime("%Y-%m-%d %H:%M:%S")
            batches.append({
                "batch_id": name,
                "files": files,
                "updated_at": dt_str,
                "total_bytes": total_bytes,
            })
    return JSONResponse({"batches": batches})


async def delete_history(request):
    raw_id = request.path_params["batch_id"]
    bdir = _resolve_batch_dir(raw_id)
    if not bdir:
        return JSONResponse({"error": "ID batch tidak valid."}, status_code=400)
    if os.path.isdir(bdir):
        shutil.rmtree(bdir, ignore_errors=True)
        return JSONResponse({"deleted": raw_id})
    return JSONResponse({"error": "Batch tidak ditemukan"}, status_code=404)


async def download_file(request):
    fpath = _resolve_batch_file(request.path_params["batch_id"], request.path_params["filename"])
    if not fpath:
        return JSONResponse({"error": "Parameter path tidak valid"}, status_code=400)
    if not os.path.isfile(fpath):
        return JSONResponse({"error": "File tidak ditemukan"}, status_code=404)
    return FileResponse(fpath, filename=os.path.basename(fpath))


async def view_file(request):
    fpath = _resolve_batch_file(request.path_params["batch_id"], request.path_params["filename"])
    if not fpath:
        return JSONResponse({"error": "Parameter path tidak valid"}, status_code=400)
    if not os.path.isfile(fpath):
        return JSONResponse({"error": "File tidak ditemukan"}, status_code=404)
    media = "application/pdf" if fpath.lower().endswith(".pdf") else "application/octet-stream"
    return FileResponse(fpath, media_type=media, content_disposition_type="inline")


async def download_zip(request):
    raw_id = request.path_params["batch_id"]
    bdir = _resolve_batch_dir(raw_id)
    if not bdir:
        return JSONResponse({"error": "ID batch tidak valid"}, status_code=400)
    if not os.path.isdir(bdir):
        return JSONResponse({"error": "Batch tidak ditemukan"}, status_code=404)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for fn in sorted(os.listdir(bdir)):
            if fn.endswith((".docx", ".pdf")):
                zf.write(os.path.join(bdir, fn), arcname=fn)
    buf.seek(0)
    return Response(
        buf.read(),
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{raw_id}_VA_Reports.zip"'},
    )


routes = [
    Route("/", homepage, methods=["GET"]),
    Route("/health", healthcheck, methods=["GET"]),
    Route("/api/analyze", api_analyze, methods=["POST"]),
    Route("/api/demo", api_demo, methods=["POST"]),
    Route("/api/history", api_history, methods=["GET"]),
    Route("/api/history/{batch_id}", delete_history, methods=["DELETE"]),
    Route("/download/{batch_id}/{filename}", download_file, methods=["GET"]),
    Route("/view/{batch_id}/{filename}", view_file, methods=["GET"]),
    Route("/download-zip/{batch_id}", download_zip, methods=["GET"]),
]

app = Starlette(routes=routes)
app.add_middleware(OptionalBasicAuthMiddleware)
app.add_middleware(SecurityHeadersMiddleware)


if __name__ == "__main__":
    host = os.environ.get("VA_HOST", "0.0.0.0")
    port = int(os.environ.get("VA_PORT", "8899"))
    auth_mode = "AKTIF (Basic Auth)" if (os.environ.get("VA_ADMIN_USER") and os.environ.get("VA_ADMIN_PASS")) else "TERBUKA (Lokal/LAN)"
    print(ASCII_BANNER)
    print(f"🚀 Dashboard Web v{APP_VERSION} aktif di http://127.0.0.1:{port} (bind {host}) | Auth: {auth_mode}\n")
    uvicorn.run(app, host=host, port=port, log_level="info")
