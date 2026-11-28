#!/usr/bin/env python3
"""
VA-GUARDIAN v1.0 — Enterprise Forensic VA Report Engine Web Dashboard & API
Features:
- Multi-format scan parser (Nuclei, SecretFinder, Nmap XML, FFUF, SARIF, Burp XML, OWASP ZAP, TestSSL, SQLMap/Dalfox)
- OWASP Top 10:2021 mapping, Tech-Stack fingerprinting, Posture Score (0-100), .vaignore suppression
- Automatic PoC screenshot & Custom Institution Logo embedding (.DOCX & Vector PangoCairo .PDF)
- Standalone Interactive HTML, CSV (anti-CWE-1236), JSON, and ZIP exports
- SQLite WAL persistence: Remediation tracking, Regression detection, Trends, Scan Diff & Re-Test Reports
- Optional AI LLM Narrative Advisor (OpenAI/Gemini/Ollama) with secret redaction & offline fallback
- Optional Webhook Alerts (Telegram/Slack/Discord)
- Async Background Job Queue for large batches
- Dual-mode Security: HTTP Basic Auth OR Multi-User RBAC + Session Cookie + CSRF + Login Rate Limiter
"""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
import csv
import datetime
import hmac
import html
import io
import json
import os
import re
import shutil
import sys
import threading
import uuid
import zipfile
from typing import Any

import uvicorn
from starlette.applications import Starlette
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
if CURRENT_DIR not in sys.path:
    sys.path.insert(0, CURRENT_DIR)

from branding import ASCII_BANNER
from database import DatabaseManager, VALID_FINDING_STATUSES, VALID_SEVERITIES
from llm_advisor import enrich_scan_with_llm, get_public_llm_status, test_llm_connection
from notifier import format_batch_alert, get_public_webhook_status, send_webhook_message
from report_engine import (
    generate_interactive_html_report,
    generate_master_summary_reports,
    generate_retest_comparison_reports,
    generate_target_reports,
    safe_filename_slug,
)
from scan_parser import Finding, PocImage, TargetScanResult, make_poc_image, parse_scan_files

WORKSPACE_ROOT = os.path.dirname(CURRENT_DIR)
OUTPUT_BASE = os.path.realpath(
    os.environ.get("VA_OUTPUT_BASE") or os.path.join(WORKSPACE_ROOT, "VA_Reports_Output")
)
os.makedirs(OUTPUT_BASE, exist_ok=True)

APP_VERSION = "1.0"
MAX_FILE_BYTES = 50 * 1024 * 1024
MAX_BATCH_BYTES = 200 * 1024 * 1024
MAX_POC_IMAGE_BYTES = 10 * 1024 * 1024
SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,180}$")
SESSION_COOKIE_NAME = "va_session"

_DB_CACHE: dict[str, DatabaseManager] = {}
_JOB_EXECUTOR = ThreadPoolExecutor(max_workers=2)


def _is_secure_request(request) -> bool:
    forced = os.environ.get("VA_COOKIE_SECURE", "").strip().lower()
    if forced in {"1", "true", "yes"}:
        return True
    if forced in {"0", "false", "no"}:
        return False
    xf_proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    return xf_proto == "https" or request.url.scheme == "https"


def _get_db() -> DatabaseManager:
    db_path = os.path.realpath(
        os.environ.get("VA_DB_PATH") or os.path.join(OUTPUT_BASE, "va_guardian.db")
    )
    mgr = _DB_CACHE.get(db_path)
    if mgr is None:
        mgr = DatabaseManager(db_path)
        _DB_CACHE[db_path] = mgr
    _bootstrap_rbac_users(mgr)
    return mgr


def _is_rbac_enabled() -> bool:
    mode = os.environ.get("VA_AUTH_MODE", "").strip().lower()
    return mode == "rbac" or bool(os.environ.get("VA_USERS_JSON", "").strip())


def _bootstrap_rbac_users(mgr: DatabaseManager) -> None:
    if not _is_rbac_enabled():
        return
    raw_json = os.environ.get("VA_USERS_JSON", "").strip()
    if raw_json:
        try:
            users = json.loads(raw_json)
            if isinstance(users, list):
                for u in users:
                    if isinstance(u, dict) and u.get("username") and u.get("password"):
                        mgr.ensure_user(
                            str(u["username"]),
                            str(u["password"]),
                            role=str(u.get("role") or "auditor"),
                            display_name=str(u.get("display_name") or u["username"]),
                        )
        except Exception:
            pass
    adm_user = os.environ.get("VA_ADMIN_USER", "").strip()
    adm_pass = os.environ.get("VA_ADMIN_PASS", "")
    if adm_user and adm_pass:
        mgr.ensure_user(adm_user, adm_pass, role="admin", display_name="Administrator")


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
    if not raw_filename.lower().endswith((".docx", ".pdf")):
        return None
    fpath = os.path.realpath(os.path.join(bdir, raw_filename))
    if not fpath.startswith(bdir + os.sep):
        return None
    return fpath


def _client_ip(request) -> str:
    return getattr(request.client, "host", "") if request.client else ""


def _parse_basic_header(auth_hdr: str) -> tuple[str, str] | None:
    if not auth_hdr.lower().startswith("basic "):
        return None
    token = auth_hdr[6:].strip()
    try:
        decoded = base64.b64decode(token).decode("utf-8", errors="strict")
        if ":" in decoded:
            user, pwd = decoded.split(":", 1)
            return user, pwd
    except Exception:
        return None
    return None


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Content-Security-Policy", "frame-ancestors 'self'")
        return response


class AuthAndCsrfMiddleware(BaseHTTPMiddleware):
    """Unified Basic Auth + Multi-User RBAC + Session Cookie + CSRF middleware."""

    async def dispatch(self, request, call_next):
        path = request.url.path
        method = request.method.upper()
        rbac = _is_rbac_enabled()
        expected_user = os.environ.get("VA_ADMIN_USER", "").strip()
        expected_pass = os.environ.get("VA_ADMIN_PASS", "")
        basic_configured = bool(expected_user and expected_pass)

        if path == "/health":
            request.state.user = {"username": "healthcheck", "role": "viewer", "auth_type": "none", "csrf_token": ""}
            return await call_next(request)

        if rbac and path in {"/login", "/api/auth/login"}:
            request.state.user = {"username": "anonymous", "role": "none", "auth_type": "none", "csrf_token": ""}
            return await call_next(request)

        db = _get_db()
        session_cookie = request.cookies.get(SESSION_COOKIE_NAME, "")
        session_data = db.get_session(session_cookie) if session_cookie else None

        user_ctx: dict[str, str] | None = None
        if session_data:
            user_ctx = {
                "username": session_data["username"],
                "role": session_data["role"],
                "auth_type": "session",
                "csrf_token": session_data["csrf_token"],
            }
        else:
            creds = _parse_basic_header(request.headers.get("authorization", ""))
            if creds:
                u, p = creds
                if rbac:
                    auth_u = db.authenticate_user(u, p)
                    if auth_u:
                        user_ctx = {
                            "username": auth_u["username"],
                            "role": auth_u["role"],
                            "auth_type": "basic",
                            "csrf_token": "",
                        }
                elif basic_configured:
                    if hmac.compare_digest(u, expected_user) and hmac.compare_digest(p, expected_pass):
                        user_ctx = {
                            "username": u,
                            "role": "admin",
                            "auth_type": "basic",
                            "csrf_token": "",
                        }

        if rbac:
            if not user_ctx:
                if path == "/" and "text/html" in request.headers.get("accept", ""):
                    return RedirectResponse(url="/login", status_code=302)
                return JSONResponse({"error": "Autentikasi diperlukan."}, status_code=401)

            if user_ctx["auth_type"] == "session" and method in {"POST", "PUT", "PATCH", "DELETE"}:
                sent_csrf = request.headers.get("x-csrf-token", "")
                if not sent_csrf or not hmac.compare_digest(sent_csrf, user_ctx["csrf_token"]):
                    return JSONResponse({"error": "CSRF token tidak valid atau tidak ditemukan."}, status_code=403)

            role = user_ctx["role"]
            if role == "viewer" and method not in {"GET", "HEAD", "OPTIONS"} and path != "/api/auth/logout":
                return JSONResponse({"error": "Akses ditolak: role viewer bersifat read-only."}, status_code=403)
            if path.startswith("/api/users") or path.startswith("/api/audit-logs") or path.startswith("/api/admin/"):
                if role != "admin":
                    return JSONResponse({"error": "Akses ditolak: khusus Administrator."}, status_code=403)
            if method == "DELETE" and path.startswith("/api/history/"):
                if role != "admin":
                    return JSONResponse({"error": "Akses ditolak: penghapusan batch khusus Administrator."}, status_code=403)

            request.state.user = user_ctx
            return await call_next(request)

        if basic_configured:
            if not user_ctx:
                return Response(
                    "Authentication required",
                    status_code=401,
                    headers={"WWW-Authenticate": f'Basic realm="VA-GUARDIAN v{APP_VERSION}"'},
                )
            request.state.user = user_ctx
            return await call_next(request)

        request.state.user = {"username": "local-auditor", "role": "admin", "auth_type": "open", "csrf_token": ""}
        return await call_next(request)


LOGIN_HTML = """<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Login — VA-GUARDIAN v__APP_VERSION__</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
    body { background: #070d19; color: #f8fafc; min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 20px; }
    .login-card { background: #111827; border: 1px solid #334155; border-radius: 14px; padding: 28px; width: min(430px, 100%); box-shadow: 0 24px 60px rgba(0,0,0,0.55); }
    .badge { display: inline-block; background: #1e3a8a; color: #93c5fd; font-size: 0.72rem; padding: 4px 10px; border-radius: 999px; font-weight: 600; margin-bottom: 12px; }
    h1 { font-size: 1.35rem; margin-bottom: 6px; }
    p.sub { color: #94a3b8; font-size: 0.85rem; margin-bottom: 20px; }
    label { display: block; font-size: 0.8rem; color: #94a3b8; margin-bottom: 5px; }
    input { width: 100%; background: #0f172a; border: 1px solid #334155; color: #fff; border-radius: 8px; padding: 10px 12px; font-size: 0.9rem; margin-bottom: 14px; outline: none; }
    input:focus { border-color: #38bdf8; }
    button { width: 100%; background: #2563eb; color: #fff; border: none; border-radius: 8px; padding: 11px; font-size: 0.92rem; font-weight: 600; cursor: pointer; }
    button:hover { background: #1d4ed8; }
    .err { display: none; margin-top: 12px; padding: 10px; border-radius: 8px; background: #7f1d1d40; border: 1px solid #ef4444; color: #fecaca; font-size: 0.83rem; }
  </style>
</head>
<body>
  <form class="login-card" id="loginForm">
    <span class="badge">VA-GUARDIAN v__APP_VERSION__ // RBAC PORTAL</span>
    <h1>Masuk Dashboard Auditor</h1>
    <p class="sub">Gunakan akun tim audit (Admin / Auditor / Viewer). Dilindungi rate-limiter &amp; CSRF token.</p>
    <label for="uname">Username</label>
    <input type="text" id="uname" autocomplete="username" required>
    <label for="upass">Password</label>
    <input type="password" id="upass" autocomplete="current-password" required>
    <button type="submit">Masuk ke Engine</button>
    <div class="err" id="errBox"></div>
  </form>
  <script>
    document.getElementById('loginForm').onsubmit = async (e) => {
      e.preventDefault();
      const errBox = document.getElementById('errBox');
      errBox.style.display = 'none';
      try {
        const res = await fetch('/api/auth/login', {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({
            username: document.getElementById('uname').value,
            password: document.getElementById('upass').value
          })
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Login gagal');
        window.location.href = '/';
      } catch (err) {
        errBox.textContent = err.message;
        errBox.style.display = 'block';
      }
    };
  </script>
</body>
</html>
""".replace("__APP_VERSION__", APP_VERSION)


DASHBOARD_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>VA-GUARDIAN // Forensic VA Report Engine v__APP_VERSION__ (All-In Enterprise)</title>
  <style>
    :root {
      --bg: #070d19; --card: #111827; --card-2: #1e293b; --border: #334155;
      --text: #f8fafc; --muted: #94a3b8; --accent: #38bdf8; --accent-2: #2563eb;
      --danger: #ef4444; --high: #f97316; --warn: #f59e0b; --success: #10b981;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; scrollbar-width: thin; scrollbar-color: #334155 #0b1220; }
    body { background: var(--bg); color: var(--text); min-height: 100vh; padding: 22px; line-height: 1.5; }
    @media (max-width: 640px) { body { padding: 12px; } }
    .container { max-width: 1320px; margin: 0 auto; }

    .ascii-header {
      background: linear-gradient(135deg, #0b1220 0%, #0f172a 100%);
      border: 1px solid #1e3a8a; border-radius: 12px; padding: 14px 18px; margin-bottom: 16px;
      display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 16px;
    }
    .ascii-wrap { overflow-x: auto; max-width: 100%; }
    .ascii-header pre { font-family: "JetBrains Mono", "Fira Code", "Courier New", monospace; font-size: clamp(0.41rem, 1.45vw, 0.76rem); line-height: 1.25; color: #38bdf8; margin: 0; white-space: pre; }
    .engine-meta { display: flex; flex-direction: column; gap: 5px; padding-left: 16px; border-left: 1px solid #1e3a8a; min-width: 265px; font-size: 0.77rem; color: var(--muted); }
    .engine-meta .em-row { display: flex; justify-content: space-between; gap: 12px; }
    .engine-meta .em-val { color: #e2e8f0; font-weight: 600; }
    .dot-live { display: inline-block; width: 8px; height: 8px; border-radius: 50%; background: var(--success); margin-right: 6px; box-shadow: 0 0 8px var(--success); }
    @media (max-width: 1060px) {
      .engine-meta { border-left: none; border-top: 1px solid #1e3a8a; padding-left: 0; padding-top: 10px; width: 100%; flex-direction: row; flex-wrap: wrap; gap: 10px 20px; }
    }

    header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 16px; padding-bottom: 14px; border-bottom: 1px solid var(--border); margin-bottom: 16px; }
    h1 { font-size: 1.42rem; font-weight: 700; display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
    .pill { background: #1e3a8a; color: #93c5fd; font-size: 0.72rem; padding: 4px 10px; border-radius: 999px; font-weight: 600; letter-spacing: 0.04em; text-transform: uppercase; white-space: nowrap; }
    .sub { color: var(--muted); font-size: 0.85rem; margin-top: 5px; max-width: 820px; }
    code { background: #0f172a; border: 1px solid #1e293b; padding: 1px 6px; border-radius: 4px; color: #7dd3fc; font-size: 0.82em; }

    .nav-tabs { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 18px; }
    .nav-tab { background: #0f172a; border: 1px solid var(--border); color: var(--muted); padding: 8px 14px; border-radius: 8px; font-size: 0.84rem; font-weight: 600; cursor: pointer; }
    .nav-tab.active { background: var(--accent-2); border-color: var(--accent-2); color: #fff; }

    .grid-2 { display: grid; grid-template-columns: 1.12fr 0.88fr; gap: 20px; margin-bottom: 22px; }
    @media (max-width: 940px) { .grid-2 { grid-template-columns: 1fr; } }

    .card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 20px; }
    .card-title { font-size: 1rem; font-weight: 600; margin-bottom: 14px; color: #e2e8f0; display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }

    .dropzone { border: 2px dashed #475569; border-radius: 12px; background: #0f172a; padding: 24px 16px; text-align: center; cursor: pointer; transition: all 0.2s ease; }
    .dropzone:hover { border-color: #64748b; background: #111c33; }
    .dropzone.dragover { border-color: var(--accent); background: #0c2340; transform: scale(1.008); }
    .dropzone h3 { font-size: 1rem; margin-bottom: 6px; color: #f8fafc; }
    .dropzone p { font-size: 0.81rem; color: var(--muted); }
    .btn-row { display: flex; flex-wrap: wrap; justify-content: center; gap: 10px; margin-top: 12px; }
    .btn { border: none; border-radius: 8px; padding: 8px 13px; font-size: 0.83rem; font-weight: 600; cursor: pointer; display: inline-flex; align-items: center; justify-content: center; gap: 6px; text-decoration: none; transition: 0.15s; white-space: nowrap; }
    .btn-primary { background: var(--accent-2); color: #fff; } .btn-primary:hover { background: #1d4ed8; }
    .btn-outline { background: var(--card-2); color: #e2e8f0; border: 1px solid var(--border); } .btn-outline:hover { border-color: var(--accent); color: var(--accent); }
    .btn-success { background: #059669; color: #fff; } .btn-success:hover { background: #047857; }
    .btn-danger { background: #dc2626; color: #fff; } .btn-danger:hover { background: #b91c1c; }
    .btn-sm { padding: 5px 10px; font-size: 0.75rem; border-radius: 6px; }
    .btn-lg { width: 100%; padding: 12px 16px; font-size: 0.92rem; margin-top: 12px; }
    .btn:disabled { opacity: 0.5; cursor: not-allowed; }

    .format-hints { display: grid; grid-template-columns: repeat(auto-fit, minmax(135px, 1fr)); gap: 8px; margin-top: 12px; }
    .hint-chip { background: #0b1220; border: 1px solid #1e293b; border-radius: 8px; padding: 7px 9px; font-size: 0.73rem; color: var(--muted); }
    .hint-chip strong { display: block; color: #cbd5e1; margin-bottom: 2px; }

    .file-summary { display: none; justify-content: space-between; align-items: center; margin-top: 12px; font-size: 0.8rem; color: #93c5fd; }
    .file-list { margin-top: 8px; max-height: 155px; overflow-y: auto; border: 1px solid var(--border); border-radius: 8px; background: #0f172a; padding: 6px; font-size: 0.8rem; display: none; }
    .file-item { display: flex; justify-content: space-between; align-items: center; gap: 8px; padding: 5px 8px; border-bottom: 1px solid #1e293b; color: #cbd5e1; }
    .file-item:last-child { border-bottom: none; }
    .file-item .fname { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .file-item .fmeta { display: flex; align-items: center; gap: 8px; flex-shrink: 0; color: #64748b; }
    .rm-file { background: transparent; border: 1px solid #334155; color: #94a3b8; border-radius: 4px; width: 20px; height: 20px; cursor: pointer; font-size: 0.75rem; line-height: 1; }
    .rm-file:hover { border-color: var(--danger); color: #fca5a5; }

    .poc-box { margin-top: 12px; padding: 11px; border: 1px dashed #3b82f6; border-radius: 10px; background: #0b1426; }
    .poc-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(150px, 1fr)); gap: 10px; margin-top: 10px; }
    .poc-thumb { background: #0f172a; border: 1px solid #334155; border-radius: 8px; padding: 8px; font-size: 0.74rem; display: flex; flex-direction: column; gap: 6px; }
    .poc-thumb img { width: 100%; height: 74px; object-fit: cover; border-radius: 5px; border: 1px solid #1e293b; }
    .poc-thumb select { background: #1e293b; color: #e2e8f0; border: 1px solid #334155; border-radius: 5px; padding: 3px 6px; font-size: 0.72rem; width: 100%; }

    .form-group { margin-bottom: 10px; }
    label { display: block; font-size: 0.78rem; color: var(--muted); margin-bottom: 4px; font-weight: 500; }
    input[type="text"], input[type="search"], input[type="password"], select, textarea {
      width: 100%; background: #0f172a; border: 1px solid var(--border); color: #fff;
      border-radius: 8px; padding: 8px 11px; font-size: 0.84rem; outline: none; transition: border-color 0.15s;
    }
    input:focus, select:focus, textarea:focus { border-color: var(--accent); }

    .opt-panel { margin-top: 9px; padding: 10px 12px; border-radius: 10px; background: #0b1220; border: 1px solid #1e293b; }
    .opt-toggle { display: flex; align-items: center; justify-content: space-between; gap: 10px; font-size: 0.82rem; cursor: pointer; }
    .llm-fields { display: none; margin-top: 10px; padding-top: 10px; border-top: 1px solid #1e293b; gap: 8px; }
    .llm-fields.open { display: grid; grid-template-columns: 1fr 1fr; }
    @media (max-width: 640px) { .llm-fields.open { grid-template-columns: 1fr; } }

    .status-bar { display: none; margin-top: 12px; padding: 11px 14px; border-radius: 8px; font-size: 0.83rem; align-items: center; gap: 10px; }
    .status-info { display: flex; background: #1e3a8a40; border: 1px solid #3b82f6; color: #bfdbfe; }
    .status-error { display: flex; background: #7f1d1d40; border: 1px solid #ef4444; color: #fecaca; }
    .status-ok { display: flex; background: #064e3b40; border: 1px solid #10b981; color: #a7f3d0; }
    .spinner { width: 16px; height: 16px; border: 2px solid rgba(191,219,254,0.3); border-top-color: #60a5fa; border-radius: 50%; animation: spin 0.75s linear infinite; flex-shrink: 0; }
    @keyframes spin { to { transform: rotate(360deg); } }

    .results-area { display: none; margin-top: 22px; }
    .target-card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 20px; margin-bottom: 20px; }
    .target-header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start; gap: 12px; margin-bottom: 16px; border-bottom: 1px solid var(--border); padding-bottom: 14px; }
    .stats-row { display: grid; grid-template-columns: repeat(auto-fit, minmax(102px, 1fr)); gap: 9px; margin-bottom: 16px; }
    .stat-box { background: #0f172a; border: 1px solid #1e293b; border-radius: 8px; padding: 9px 11px; }
    .stat-box .val { font-size: 1.12rem; font-weight: 700; color: var(--accent); }
    .stat-box .lbl { font-size: 0.71rem; color: var(--muted); }

    .filter-toolbar { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; margin-bottom: 12px; }
    .sev-tabs { display: flex; flex-wrap: wrap; gap: 6px; }
    .sev-tab { background: #0f172a; border: 1px solid var(--border); color: var(--muted); padding: 4px 10px; border-radius: 6px; font-size: 0.75rem; font-weight: 600; cursor: pointer; }
    .sev-tab.active { background: var(--accent-2); border-color: var(--accent-2); color: #fff; }
    .search-box { max-width: 260px; flex: 1; min-width: 180px; }

    table { width: 100%; border-collapse: collapse; font-size: 0.82rem; }
    th { text-align: left; background: #0f172a; color: var(--muted); padding: 9px 10px; border-bottom: 1px solid var(--border); white-space: nowrap; }
    td { padding: 9px 10px; border-bottom: 1px solid #1e293b; vertical-align: top; }
    .sev { display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 0.71rem; font-weight: 700; }
    .sev-CRITICAL { background: #dc262630; color: #fca5a5; border: 1px solid #ef4444; }
    .sev-HIGH { background: #ea580c30; color: #fdba74; border: 1px solid #f97316; }
    .sev-MEDIUM { background: #d9770630; color: #fcd34d; border: 1px solid #f59e0b; }
    .sev-LOW { background: #2563eb30; color: #93c5fd; border: 1px solid #3b82f6; }
    .sev-INFO { background: #47556930; color: #cbd5e1; border: 1px solid #64748b; }
    .badge-reg { background: #7f1d1d; color: #fecaca; font-size: 0.67rem; padding: 1px 6px; border-radius: 4px; font-weight: 700; margin-left: 6px; }
    .badge-owasp { display: inline-block; background: #0f172a; border: 1px solid #334155; color: #7dd3fc; font-size: 0.69rem; padding: 1px 6px; border-radius: 4px; margin-top: 3px; }
    .status-select { width: auto; min-width: 126px; padding: 4px 8px; font-size: 0.74rem; border-radius: 6px; }

    .history-list { display: grid; gap: 10px; }
    .history-item { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; background: #0f172a; border: 1px solid #1e293b; border-radius: 8px; padding: 12px 14px; font-size: 0.84rem; }
    .history-meta { display: flex; flex-direction: column; gap: 3px; }
    .history-sub { font-size: 0.75rem; color: var(--muted); }
    footer.wm-footer { margin-top: 28px; text-align: center; font-family: "Courier New", monospace; font-size: 0.75rem; color: #64748b; border-top: 1px solid #1e293b; padding-top: 14px; }

    .modal-backdrop { display: none; position: fixed; inset: 0; background: rgba(2, 6, 23, 0.84); backdrop-filter: blur(4px); z-index: 999; padding: 20px; align-items: center; justify-content: center; }
    .modal-backdrop.open { display: flex; }
    .modal-box { background: var(--card); border: 1px solid var(--border); border-radius: 12px; width: min(1080px, 100%); height: min(88vh, 880px); display: flex; flex-direction: column; overflow: hidden; box-shadow: 0 24px 60px rgba(0,0,0,0.65); }
    .modal-box-sm { width: min(700px, 100%); height: auto; max-height: 88vh; }
    .modal-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; padding: 12px 16px; background: #0b1220; border-bottom: 1px solid var(--border); }
    .modal-body { flex: 1; background: #0f172a; overflow-y: auto; }
    .modal-body iframe { width: 100%; height: 100%; border: none; }
    .trend-wrap { background: #0b1220; border: 1px solid #1e293b; border-radius: 10px; padding: 14px; overflow-x: auto; margin-top: 12px; }
  </style>
</head>
<body>
  <div class="container">
    <div class="ascii-header">
      <div class="ascii-wrap">
        <pre>__ASCII_BANNER__</pre>
      </div>
      <div class="engine-meta">
        <div class="em-row"><span>Versi Engine</span><span class="em-val">v__APP_VERSION__ (All-In Master)</span></div>
        <div class="em-row"><span>Status Mesin</span><span class="em-val"><span class="dot-live"></span>Siap Operasional</span></div>
        <div class="em-row"><span>Database &amp; Diff</span><span class="em-val">SQLite WAL + Re-Test</span></div>
        <div class="em-row"><span>AI LLM / Webhook</span><span class="em-val" id="metaLlmStatus">Rule-Based Offline</span></div>
        <div class="em-row"><span>Sesi Pengguna</span><span class="em-val" id="metaUserStatus">Local Mode</span></div>
      </div>
    </div>

    <header>
      <div>
        <h1>VA-GUARDIAN Report Engine <span class="pill">v__APP_VERSION__ Enterprise</span></h1>
        <p class="sub">Dukung <code>Nuclei</code>, <code>Burp XML</code>, <code>OWASP ZAP</code>, <code>Nmap XML</code>, <code>TestSSL</code>, <code>SQLMap/Dalfox</code>, <code>FFUF</code>, <code>SARIF</code>, <code>SecretFinder</code>, <code>.vaignore</code> + PoC &amp; Logo &rarr; <code>.DOCX</code>, <code>.PDF</code>, <code>HTML</code>, <code>CSV</code>, <code>JSON</code>.</p>
      </div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
        <button type="button" class="btn btn-outline" id="demoBtn">Uji Coba Data Simulasi</button>
        <button type="button" class="btn btn-outline" id="adminBtn" style="display:none;">Admin &amp; Audit Log</button>
        <button type="button" class="btn btn-danger btn-sm" id="logoutBtn" style="display:none;">Logout</button>
      </div>
    </header>

    <div class="nav-tabs">
      <button type="button" class="nav-tab active" data-tab="scanner">1. Generator &amp; Analisis Scan</button>
      <button type="button" class="nav-tab" data-tab="trends">2. Tren Risiko &amp; Scan Diff (Re-Test)</button>
      <button type="button" class="nav-tab" data-tab="history">3. Riwayat Arsip Laporan</button>
    </div>

    <!-- TAB 1: SCANNER -->
    <div id="tab-scanner">
      <div class="grid-2">
        <div class="card">
          <div class="card-title">
            <span>1. Drop Berkas Scan, .vaignore &amp; Screenshot PoC</span>
            <button type="button" class="btn btn-outline btn-sm" id="clearFilesBtn" style="display:none;">Reset File</button>
          </div>
          <div class="dropzone" id="dropzone" role="button" tabindex="0" aria-label="Area unggah berkas hasil pemindaian keamanan">
            <h3>Tarik &amp; Lepaskan File / Folder / .ZIP di Sini</h3>
            <p>Mendukung <code>.txt</code>, <code>.json</code>, <code>.xml</code> (Nmap/Burp/ZAP), <code>.sarif</code>, <code>.js</code>, <code>.vaignore</code>, <code>.zip</code></p>
            <div class="btn-row">
              <button type="button" class="btn btn-primary" id="pickFilesBtn">Pilih File / ZIP</button>
              <button type="button" class="btn btn-outline" id="pickFolderBtn">Pilih Folder Scan</button>
            </div>
            <input type="file" id="fileInput" multiple style="display:none">
            <input type="file" id="folderInput" webkitdirectory directory multiple style="display:none">
          </div>
          <div class="format-hints" id="formatHints">
            <div class="hint-chip"><strong>DAST &amp; SAST</strong><code>Nuclei</code>, <code>Burp</code>, <code>ZAP</code>, <code>SARIF</code></div>
            <div class="hint-chip"><strong>Infra &amp; TLS</strong><code>Nmap XML</code>, <code>TestSSL</code>, <code>FFUF</code></div>
            <div class="hint-chip"><strong>Exploit &amp; Secret</strong><code>SQLMap</code>, <code>Dalfox</code>, <code>SecretFinder</code></div>
            <div class="hint-chip"><strong>Path &amp; Filter</strong><code>200_sens</code>, <code>param</code>, <code>.vaignore</code></div>
          </div>
          <div class="file-summary" id="fileSummary"></div>
          <div class="file-list" id="fileList"></div>

          <div class="poc-box">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
              <div>
                <strong style="font-size:0.84rem;color:#93c5fd;">Lampiran Screenshot PoC Otomatis (.PNG / .JPG)</strong>
                <div style="font-size:0.74rem;color:var(--muted);">Gambar otomatis ditanam ke kotak PoC dalam <code>.DOCX</code>, <code>.PDF</code> &amp; <code>HTML</code></div>
              </div>
              <button type="button" class="btn btn-outline btn-sm" id="pickPocBtn">+ Tambah Screenshot</button>
              <input type="file" id="pocInput" accept="image/png,image/jpeg,image/webp,.png,.jpg,.jpeg,.webp" multiple style="display:none">
            </div>
            <div class="poc-grid" id="pocGrid"></div>
          </div>
        </div>

        <div class="card">
          <div class="card-title">2. Identitas, Logo Instansi, AI &amp; Otomasi</div>
          <div class="form-group">
            <label for="targetInput">Nama Target / Domain (Opsional &mdash; auto-detect)</label>
            <input type="text" id="targetInput" placeholder="Contoh: diskominfo.contohkab.go.id">
          </div>
          <div class="form-group">
            <label for="instansiInput">Nama Instansi Pemilik (Opsional &mdash; auto-inferensi)</label>
            <input type="text" id="instansiInput" placeholder="Contoh: Dinas Komunikasi dan Informatika Kab. Contoh">
          </div>
          <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;">
            <div class="form-group">
              <label for="appNameInput">Nama Sistem / Aplikasi</label>
              <input type="text" id="appNameInput" placeholder="Portal Layanan Publik">
            </div>
            <div class="form-group">
              <label for="auditorInput">Nama Auditor / Penyusun</label>
              <input type="text" id="auditorInput" value="Senior Security Auditor &amp; AI Forensic Analyst">
            </div>
          </div>
          <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;">
            <div class="form-group">
              <label for="logoInput">Logo Instansi / CSIRT Cover (Opsional .PNG/.JPG)</label>
              <input type="file" id="logoInput" accept="image/png,image/jpeg,.png,.jpg,.jpeg" style="padding:5px;font-size:0.77rem;">
            </div>
            <div class="form-group">
              <label for="ignoreInput">Filter False-Positive (.vaignore / per baris)</label>
              <input type="text" id="ignoreInput" placeholder="Mis: missing-csp, /favicon.ico">
            </div>
          </div>

          <div class="opt-panel">
            <label class="opt-toggle">
              <span><strong>Perkaya Narasi dengan AI LLM (Opsional)</strong><br><span style="font-size:0.72rem;color:var(--muted);">OpenAI / Gemini / Ollama &bull; fallback offline otomatis</span></span>
              <input type="checkbox" id="useLlmCheck" style="width:auto;transform:scale(1.15);">
            </label>
            <div class="llm-fields" id="llmFields">
              <div><label for="llmProvider">Provider</label><select id="llmProvider"><option value="">Default Server (Env)</option><option value="openai">OpenAI / Compatible</option><option value="gemini">Google Gemini</option><option value="ollama">Ollama (Lokal)</option></select></div>
              <div><label for="llmModel">Model</label><input type="text" id="llmModel" placeholder="gpt-4o-mini / gemini-2.5-flash"></div>
              <div><label for="llmBaseUrl">Base URL</label><input type="text" id="llmBaseUrl" placeholder="http://127.0.0.1:11434"></div>
              <div><label for="llmApiKey">API Key (Tidak disimpan)</label><input type="password" id="llmApiKey" placeholder="Kosongkan jika pakai Env"></div>
              <div style="grid-column:1 / -1;display:flex;justify-content:flex-end;"><button type="button" class="btn btn-outline btn-sm" id="testLlmBtn">Tes Koneksi LLM</button></div>
            </div>
          </div>

          <div class="opt-panel" style="display:flex;flex-wrap:wrap;gap:16px;justify-content:space-between;align-items:center;">
            <label style="display:flex;align-items:center;gap:6px;margin:0;cursor:pointer;">
              <input type="checkbox" id="asyncModeCheck" style="width:auto;"> <span>Mode Background Job (Anti-Timeout Batch Besar)</span>
            </label>
            <label style="display:flex;align-items:center;gap:6px;margin:0;cursor:pointer;">
              <input type="checkbox" id="webhookCheck" style="width:auto;"> <span>Kirim Alert Webhook</span>
            </label>
          </div>

          <button type="button" class="btn btn-success btn-lg" id="generateBtn" disabled>Analisis &amp; Susun Laporan (.DOCX + .PDF + HTML)</button>
          <div class="status-bar" id="statusBar" role="status" aria-live="polite"></div>
        </div>
      </div>

      <div class="results-area" id="resultsArea"></div>
    </div>

    <!-- TAB 2: TRENDS & SCAN DIFF -->
    <div id="tab-trends" style="display:none;">
      <div class="card" style="margin-bottom:18px;">
        <div class="card-title">
          <span>Analitik Tren Risiko &amp; Status Remediasi Lintas Pemindaian (SQLite)</span>
          <button type="button" class="btn btn-outline btn-sm" id="refreshTrendsBtn">Refresh Tren</button>
        </div>
        <div class="stats-row" id="trendKpis"></div>
        <div class="trend-wrap" id="trendChartWrap"><p style="color:var(--muted);font-size:0.84rem;">Memuat grafik tren...</p></div>
        <div style="margin-top:16px;overflow-x:auto;" id="trendTargetsWrap"></div>
      </div>

      <div class="card">
        <div class="card-title"><span>Perbandingan Scan Diff &amp; Laporan Verifikasi Re-Test</span></div>
        <div style="display:grid;grid-template-columns:1fr 1fr auto;gap:10px;align-items:end;margin-bottom:14px;">
          <div><label for="diffBaseSelect">Baseline Batch (Sebelum)</label><select id="diffBaseSelect"></select></div>
          <div><label for="diffHeadSelect">Re-Test Batch (Sesudah)</label><select id="diffHeadSelect"></select></div>
          <div style="display:flex;gap:8px;flex-wrap:wrap;">
            <button type="button" class="btn btn-primary" id="runDiffBtn">Bandingkan Scan</button>
            <button type="button" class="btn btn-danger" id="dlRetestPdfBtn">Laporan Re-Test .PDF</button>
            <button type="button" class="btn btn-outline" id="dlRetestDocxBtn">Laporan Re-Test .DOCX</button>
          </div>
        </div>
        <div id="diffResultWrap"><p style="color:var(--muted);font-size:0.84rem;">Pilih dua batch untuk melihat temuan yang berhasil ditutup (Resolved), temuan baru, dan delta skor postur.</p></div>
      </div>
    </div>

    <!-- TAB 3: HISTORY -->
    <div id="tab-history" style="display:none;">
      <div class="card">
        <div class="card-title">
          <span>Riwayat Laporan Tersimpan (<code>VA_Reports_Output/</code> &amp; SQLite)</span>
          <button type="button" class="btn btn-outline btn-sm" id="refreshHistoryBtn">Refresh</button>
        </div>
        <div class="history-list" id="historyList"><p style="color:var(--muted);font-size:0.85rem;">Memuat riwayat...</p></div>
      </div>
    </div>

    <footer class="wm-footer">
      [VA-GUARDIAN v__APP_VERSION__ // ENTERPRISE FORENSIC VA ENGINE] &bull; KLASIFIKASI: SANGAT RAHASIA / RESTRICTED &bull; OWASP TOP 10:2021 / NIST SP 800-115 / PTES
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
      <div class="modal-body"><iframe id="pdfModalFrame" title="Inline PDF Report Preview"></iframe></div>
    </div>
  </div>

  <!-- Post-Analysis PoC Upload Modal -->
  <div class="modal-backdrop" id="pocAttachModal" aria-hidden="true">
    <div class="modal-box modal-box-sm">
      <div class="modal-head">
        <strong id="pocModalTitle" style="font-size:0.92rem;">Lampirkan Screenshot PoC &amp; Re-Render Dokumen</strong>
        <button type="button" class="btn btn-outline btn-sm" onclick="closePocModal()">Tutup</button>
      </div>
      <div class="modal-body" style="padding:18px;">
        <div class="form-group"><label for="attachPocSlot">Slot Gambar PoC (1 = Gambar 4.1, dst.)</label><input type="text" id="attachPocSlot" value="1"></div>
        <div class="form-group"><label for="attachPocCaption">Keterangan / Caption Gambar (Opsional)</label><input type="text" id="attachPocCaption" placeholder="Contoh: Verifikasi akses .env pada server target"></div>
        <div class="form-group"><label for="attachPocFile">Pilih Berkas Gambar (.PNG / .JPG / .WEBP)</label><input type="file" id="attachPocFile" accept="image/png,image/jpeg,image/webp,.png,.jpg,.jpeg,.webp"></div>
        <button type="button" class="btn btn-primary" id="submitAttachPocBtn" style="width:100%;">Tanamkan ke DOCX &amp; PDF Sekarang</button>
      </div>
    </div>
  </div>

  <!-- Interactive Finding Editor Modal -->
  <div class="modal-backdrop" id="findingEditModal" aria-hidden="true">
    <div class="modal-box modal-box-sm">
      <div class="modal-head">
        <strong style="font-size:0.92rem;">Inspeksi &amp; Edit Temuan (SQLite + Re-Render)</strong>
        <button type="button" class="btn btn-outline btn-sm" onclick="closeFindingModal()">Tutup</button>
      </div>
      <div class="modal-body" style="padding:18px;">
        <p id="editFindingTitle" style="font-weight:600;margin-bottom:10px;color:#38bdf8;"></p>
        <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-bottom:10px;">
          <div>
            <label for="editFindingStatus">Status Remediasi</label>
            <select id="editFindingStatus">
              <option value="OPEN">OPEN</option>
              <option value="IN_PROGRESS">IN_PROGRESS</option>
              <option value="FIXED">FIXED</option>
              <option value="ACCEPTED_RISK">ACCEPTED_RISK</option>
              <option value="FALSE_POSITIVE">FALSE_POSITIVE (Kecualikan dari Laporan)</option>
            </select>
          </div>
          <div>
            <label for="editFindingSev">Override Severity</label>
            <select id="editFindingSev">
              <option value="CRITICAL">CRITICAL</option>
              <option value="HIGH">HIGH</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="LOW">LOW</option>
              <option value="INFO">INFO</option>
            </select>
          </div>
        </div>
        <div class="form-group">
          <label for="editFindingNotes">Catatan Auditor / Bukti Verifikasi</label>
          <textarea id="editFindingNotes" rows="3" placeholder="Tambahkan catatan teknis, tiket Jira, atau alasan false positive..."></textarea>
        </div>
        <div style="display:flex;gap:8px;">
          <button type="button" class="btn btn-primary" id="saveFindingOnlyBtn" style="flex:1;">Simpan ke SQLite</button>
          <button type="button" class="btn btn-success" id="saveAndRerenderBtn" style="flex:1;">Simpan &amp; Re-Render DOCX/PDF</button>
        </div>
      </div>
    </div>
  </div>

  <!-- Admin RBAC & Audit Log Modal -->
  <div class="modal-backdrop" id="adminModal" aria-hidden="true">
    <div class="modal-box modal-box-sm">
      <div class="modal-head">
        <strong style="font-size:0.92rem;">Manajemen Pengguna RBAC &amp; Audit Log</strong>
        <button type="button" class="btn btn-outline btn-sm" onclick="closeAdminModal()">Tutup</button>
      </div>
      <div class="modal-body" style="padding:18px;">
        <h3 style="font-size:0.92rem;margin-bottom:10px;">Tambah / Perbarui Pengguna</h3>
        <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-bottom:10px;">
          <input type="text" id="newUserName" placeholder="Username">
          <input type="password" id="newUserPass" placeholder="Password (min 6 char)">
          <select id="newUserRole"><option value="auditor">auditor</option><option value="viewer">viewer</option><option value="admin">admin</option></select>
          <button type="button" class="btn btn-primary btn-sm" id="createUserBtn">Simpan Akun</button>
        </div>
        <div id="usersListWrap" style="margin-bottom:16px;font-size:0.8rem;"></div>
        <h3 style="font-size:0.92rem;margin-bottom:8px;">Audit Trail Terbaru</h3>
        <div id="auditLogWrap" style="max-height:220px;overflow-y:auto;font-size:0.76rem;color:var(--muted);"></div>
      </div>
    </div>
  </div>

  <script>
    let selectedFiles = [];
    let selectedPocs = [];
    let csrfToken = '';
    let currentUserRole = 'admin';
    let currentAttachCtx = { batchId: '', target: '' };
    let currentEditCtx = { batchId: '', findingId: 0 };
    const findingsRegistry = new Map();

    const ALLOWED_EXTS = ['.txt', '.json', '.jsonl', '.log', '.csv', '.js', '.zip', '.xml', '.sarif', '.vaignore'];
    const ALLOWED_IMG_EXTS = ['.png', '.jpg', '.jpeg', '.webp'];
    const MAX_FILE_SIZE = 50 * 1024 * 1024;
    const MAX_IMG_SIZE = 10 * 1024 * 1024;

    const dropzone = document.getElementById('dropzone');
    const fileInput = document.getElementById('fileInput');
    const folderInput = document.getElementById('folderInput');
    const pickFilesBtn = document.getElementById('pickFilesBtn');
    const pickFolderBtn = document.getElementById('pickFolderBtn');
    const pocInput = document.getElementById('pocInput');
    const pickPocBtn = document.getElementById('pickPocBtn');
    const pocGrid = document.getElementById('pocGrid');
    const fileSummaryEl = document.getElementById('fileSummary');
    const fileListEl = document.getElementById('fileList');
    const formatHintsEl = document.getElementById('formatHints');
    const clearBtn = document.getElementById('clearFilesBtn');
    const generateBtn = document.getElementById('generateBtn');
    const demoBtn = document.getElementById('demoBtn');
    const refreshHistoryBtn = document.getElementById('refreshHistoryBtn');
    const refreshTrendsBtn = document.getElementById('refreshTrendsBtn');
    const statusBar = document.getElementById('statusBar');
    const resultsArea = document.getElementById('resultsArea');
    const useLlmCheck = document.getElementById('useLlmCheck');
    const llmFields = document.getElementById('llmFields');

    const pdfModal = document.getElementById('pdfModal');
    const pdfModalFrame = document.getElementById('pdfModalFrame');
    const pdfModalTitle = document.getElementById('pdfModalTitle');
    const pdfModalNewTab = document.getElementById('pdfModalNewTab');
    const pdfModalDownload = document.getElementById('pdfModalDownload');
    const pdfModalClose = document.getElementById('pdfModalClose');

    function escapeHtml(s) {
      return String(s).replace(/[&<>"']/g, m => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m]));
    }
    function formatBytes(bytes) {
      if (bytes < 1024) return bytes + ' B';
      if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
      return (bytes / (1024 * 1024)).toFixed(2) + ' MB';
    }
    function apiHeaders(extra = {}) {
      const h = Object.assign({}, extra);
      if (csrfToken) h['X-CSRF-Token'] = csrfToken;
      return h;
    }
    function showStatus(msg, cls, loading = false) {
      statusBar.className = 'status-bar ' + cls;
      statusBar.style.display = 'flex';
      statusBar.innerHTML = (loading ? '<span class="spinner" aria-hidden="true"></span>' : '') + '<span>' + escapeHtml(msg) + '</span>';
    }
    function hideStatus() {
      statusBar.style.display = 'none';
      statusBar.className = 'status-bar';
      statusBar.innerHTML = '';
    }

    document.querySelectorAll('.nav-tab').forEach(tab => {
      tab.onclick = () => {
        document.querySelectorAll('.nav-tab').forEach(t => t.classList.remove('active'));
        tab.classList.add('active');
        const targetTab = tab.dataset.tab;
        ['scanner', 'trends', 'history'].forEach(k => {
          document.getElementById('tab-' + k).style.display = (k === targetTab) ? 'block' : 'none';
        });
        if (targetTab === 'trends') { loadTrends(); loadDiffSelectors(); }
        if (targetTab === 'history') loadHistory();
      };
    });

    useLlmCheck.onchange = () => llmFields.classList.toggle('open', useLlmCheck.checked);

    function isSupportedScanFile(f) {
      const name = (f.name || '').toLowerCase();
      return ALLOWED_EXTS.some(ext => name.endsWith(ext));
    }
    function isSupportedImageFile(f) {
      const name = (f.name || '').toLowerCase();
      return ALLOWED_IMG_EXTS.some(ext => name.endsWith(ext));
    }

    function addFiles(files, filterUnsupported = false) {
      let skippedExt = 0, skippedHuge = 0;
      const existingKeys = new Set(selectedFiles.map(f => (f.webkitRelativePath || f.relativePath || f.name) + ':' + f.size));
      const extraImages = [];
      for (const f of files) {
        if (isSupportedImageFile(f)) { extraImages.push(f); continue; }
        if (filterUnsupported && !isSupportedScanFile(f)) { skippedExt++; continue; }
        if (f.size > MAX_FILE_SIZE) { skippedHuge++; continue; }
        const rel = f.webkitRelativePath || f.relativePath || f.name;
        const key = rel + ':' + f.size;
        if (!existingKeys.has(key)) { existingKeys.add(key); selectedFiles.push(f); }
      }
      if (extraImages.length) addPocImages(extraImages);
      updateFileUI();
      if (skippedHuge > 0) showStatus(`${skippedHuge} berkas dilewati karena melebihi batas 50 MB.`, 'status-error');
      else if (skippedExt > 0 && selectedFiles.length > 0) showStatus(`${selectedFiles.length} berkas scan siap (${skippedExt} non-scan dilewati).`, 'status-info');
    }

    function addPocImages(files) {
      for (const f of files) {
        if (!isSupportedImageFile(f) || f.size > MAX_IMG_SIZE) continue;
        selectedPocs.push({ file: f, slot: 'auto', previewUrl: URL.createObjectURL(f) });
      }
      renderPocGrid();
    }
    function removePocAt(idx) {
      if (selectedPocs[idx]?.previewUrl) URL.revokeObjectURL(selectedPocs[idx].previewUrl);
      selectedPocs.splice(idx, 1);
      renderPocGrid();
    }
    function updatePocSlot(idx, val) { if (selectedPocs[idx]) selectedPocs[idx].slot = val; }
    function renderPocGrid() {
      if (!selectedPocs.length) { pocGrid.innerHTML = ''; return; }
      pocGrid.innerHTML = selectedPocs.map((p, idx) => `
        <div class="poc-thumb">
          <img src="${p.previewUrl}" alt="PoC Preview">
          <div style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:#cbd5e1;" title="${escapeHtml(p.file.name)}">${escapeHtml(p.file.name)}</div>
          <div style="display:flex;gap:4px;align-items:center;">
            <select onchange="updatePocSlot(${idx}, this.value)">
              <option value="auto" ${p.slot === 'auto' ? 'selected' : ''}>Slot: Auto</option>
              ${[1,2,3,4,5,6,7,8].map(n => `<option value="${n}" ${String(p.slot) === String(n) ? 'selected' : ''}>Gambar 4.${n}</option>`).join('')}
            </select>
            <button type="button" class="rm-file" onclick="removePocAt(${idx})">&times;</button>
          </div>
        </div>
      `).join('');
    }
    function removeFileAt(idx) { selectedFiles.splice(idx, 1); updateFileUI(); }
    function updateFileUI() {
      if (selectedFiles.length === 0) {
        fileListEl.style.display = 'none'; fileSummaryEl.style.display = 'none';
        clearBtn.style.display = selectedPocs.length ? 'inline-flex' : 'none';
        formatHintsEl.style.display = 'grid'; generateBtn.disabled = true; return;
      }
      const totalBytes = selectedFiles.reduce((acc, f) => acc + f.size, 0);
      fileSummaryEl.style.display = 'flex';
      fileSummaryEl.innerHTML = `<span><strong>${selectedFiles.length}</strong> berkas dipilih</span><span>Total: ${formatBytes(totalBytes)}</span>`;
      fileListEl.style.display = 'block'; clearBtn.style.display = 'inline-flex'; formatHintsEl.style.display = 'none';
      generateBtn.disabled = (currentUserRole === 'viewer');
      fileListEl.innerHTML = selectedFiles.map((f, idx) => {
        const rel = f.webkitRelativePath || f.relativePath || f.name;
        return `<div class="file-item"><span class="fname" title="${escapeHtml(rel)}">${escapeHtml(rel)}</span><span class="fmeta"><span>${formatBytes(f.size)}</span><button type="button" class="rm-file" onclick="removeFileAt(${idx})">&times;</button></span></div>`;
      }).join('');
    }

    pickFilesBtn.onclick = e => { e.stopPropagation(); fileInput.click(); };
    pickFolderBtn.onclick = e => { e.stopPropagation(); folderInput.click(); };
    pickPocBtn.onclick = () => pocInput.click();
    dropzone.onclick = e => { if (!e.target.closest('button')) fileInput.click(); };
    dropzone.onkeydown = e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fileInput.click(); } };
    clearBtn.onclick = () => {
      selectedFiles = [];
      selectedPocs.forEach(p => p.previewUrl && URL.revokeObjectURL(p.previewUrl));
      selectedPocs = [];
      fileInput.value = ''; folderInput.value = ''; pocInput.value = '';
      renderPocGrid(); updateFileUI(); hideStatus();
    };
    fileInput.onchange = e => { addFiles(e.target.files, false); fileInput.value = ''; };
    folderInput.onchange = e => { addFiles(e.target.files, true); folderInput.value = ''; };
    pocInput.onchange = e => { addPocImages(e.target.files); pocInput.value = ''; };
    dropzone.ondragover = e => { e.preventDefault(); dropzone.classList.add('dragover'); };
    dropzone.ondragleave = () => dropzone.classList.remove('dragover');
    dropzone.ondrop = async e => {
      e.preventDefault(); dropzone.classList.remove('dragover');
      if (e.dataTransfer.items) {
        const entries = [...e.dataTransfer.items].map(i => i.webkitGetAsEntry ? i.webkitGetAsEntry() : null).filter(Boolean);
        if (entries.length > 0) {
          const collected = [];
          for (const entry of entries) await traverseEntry(entry, '', collected);
          addFiles(collected, entries.some(en => en.isDirectory));
          return;
        }
      }
      addFiles(e.dataTransfer.files, false);
    };
    async function traverseEntry(entry, prefix, outArr) {
      if (entry.isFile) {
        const file = await new Promise(res => entry.file(res));
        file.relativePath = prefix + file.name;
        outArr.push(file);
      } else if (entry.isDirectory) {
        const reader = entry.createReader();
        const readAll = async () => {
          const batch = await new Promise(res => reader.readEntries(res));
          return batch.length ? batch.concat(await readAll()) : [];
        };
        const children = await readAll();
        for (const c of children) await traverseEntry(c, prefix + entry.name + '/', outArr);
      }
    }

    function openPdfPreview(viewUrl, dlUrl, titleText) {
      pdfModalTitle.textContent = titleText || 'Preview Laporan PDF';
      pdfModalFrame.src = viewUrl;
      pdfModalNewTab.href = viewUrl;
      pdfModalDownload.href = dlUrl || viewUrl;
      pdfModal.classList.add('open');
      pdfModal.setAttribute('aria-hidden', 'false');
    }
    function closePdfPreview() {
      pdfModal.classList.remove('open');
      pdfModal.setAttribute('aria-hidden', 'true');
      pdfModalFrame.src = 'about:blank';
    }
    pdfModalClose.onclick = closePdfPreview;
    pdfModal.onclick = e => { if (e.target === pdfModal) closePdfPreview(); };
    document.addEventListener('keydown', e => { if (e.key === 'Escape' && pdfModal.classList.contains('open')) closePdfPreview(); });

    function openPocModal(batchId, target, slotNum = 1) {
      currentAttachCtx = { batchId, target };
      document.getElementById('pocModalTitle').textContent = `Lampirkan PoC ke ${target} (Gambar 4.${slotNum})`;
      document.getElementById('attachPocSlot').value = String(slotNum);
      document.getElementById('attachPocCaption').value = '';
      document.getElementById('attachPocFile').value = '';
      document.getElementById('pocAttachModal').classList.add('open');
    }
    function closePocModal() { document.getElementById('pocAttachModal').classList.remove('open'); }

    document.getElementById('submitAttachPocBtn').onclick = async () => {
      const fileEl = document.getElementById('attachPocFile');
      if (!fileEl.files.length) { alert('Pilih berkas gambar terlebih dahulu.'); return; }
      const fd = new FormData();
      fd.append('image', fileEl.files[0]);
      fd.append('target', currentAttachCtx.target);
      fd.append('finding_index', document.getElementById('attachPocSlot').value || '1');
      fd.append('caption', document.getElementById('attachPocCaption').value || '');
      try {
        showStatus('Menanamkan gambar PoC dan me-render ulang .DOCX & .PDF...', 'status-info', true);
        const res = await fetch(`/api/batches/${encodeURIComponent(currentAttachCtx.batchId)}/poc`, { method: 'POST', headers: apiHeaders(), body: fd });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Gagal melampirkan PoC');
        closePocModal();
        showStatus(`Screenshot PoC ditanamkan ke .DOCX dan .PDF untuk ${currentAttachCtx.target}!`, 'status-ok');
        loadHistory();
      } catch (err) { showStatus('Error: ' + err.message, 'status-error'); }
    };

    function openFindingModalById(findingId) {
      const entry = findingsRegistry.get(Number(findingId));
      if (!entry) return;
      currentEditCtx = { batchId: entry.batchId, findingId: Number(findingId) };
      document.getElementById('editFindingTitle').textContent = entry.title;
      document.getElementById('editFindingStatus').value = entry.status || 'OPEN';
      document.getElementById('editFindingSev').value = entry.severity || 'MEDIUM';
      document.getElementById('editFindingNotes').value = entry.notes || '';
      document.getElementById('findingEditModal').classList.add('open');
    }
    function closeFindingModal() { document.getElementById('findingEditModal').classList.remove('open'); }

    async function saveFindingEdit(rerender) {
      const { batchId, findingId } = currentEditCtx;
      if (!findingId) return;
      const newStatus = document.getElementById('editFindingStatus').value;
      const newSev = document.getElementById('editFindingSev').value;
      const newNotes = document.getElementById('editFindingNotes').value;
      try {
        const res = await fetch(`/api/findings/${findingId}`, {
          method: 'PATCH',
          headers: apiHeaders({'Content-Type': 'application/json'}),
          body: JSON.stringify({ status: newStatus, severity: newSev, notes: newNotes })
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Gagal menyimpan temuan');
        const entry = findingsRegistry.get(Number(findingId));
        if (entry) {
          entry.status = newStatus;
          entry.severity = newSev;
          entry.notes = newNotes;
        }
        if (rerender && batchId) {
          const rr = await fetch(`/api/batches/${encodeURIComponent(batchId)}/rerender`, { method: 'POST', headers: apiHeaders() });
          if (!rr.ok) throw new Error('Gagal re-render dokumen');
        }
        closeFindingModal();
        showStatus(rerender ? 'Perubahan temuan disimpan & .DOCX/.PDF di-render ulang!' : 'Perubahan temuan disimpan ke SQLite.', 'status-ok');
        loadHistory();
      } catch (err) { showStatus('Error: ' + err.message, 'status-error'); }
    }
    document.getElementById('saveFindingOnlyBtn').onclick = () => saveFindingEdit(false);
    document.getElementById('saveAndRerenderBtn').onclick = () => saveFindingEdit(true);

    document.getElementById('testLlmBtn').onclick = async () => {
      showStatus('Menguji konektivitas AI LLM Advisor...', 'status-info', true);
      try {
        const res = await fetch('/api/llm/test', {
          method: 'POST', headers: apiHeaders({'Content-Type': 'application/json'}),
          body: JSON.stringify({
            provider: document.getElementById('llmProvider').value,
            model: document.getElementById('llmModel').value,
            base_url: document.getElementById('llmBaseUrl').value,
            api_key: document.getElementById('llmApiKey').value,
          })
        });
        const data = await res.json();
        showStatus(data.message || 'Tes selesai', data.ok ? 'status-ok' : 'status-error');
      } catch (err) { showStatus('Error: ' + err.message, 'status-error'); }
    };

    demoBtn.onclick = async () => {
      demoBtn.disabled = true;
      showStatus('Menjalankan simulasi audit keamanan (.DOCX + .PDF + HTML + SQLite)...', 'status-info', true);
      try {
        const resp = await fetch('/api/demo', { method: 'POST', headers: apiHeaders() });
        const data = await resp.json();
        if (!resp.ok) throw new Error(data.error || 'Demo gagal');
        showStatus(`Simulasi selesai! ${data.targets.length} laporan contoh berhasil disusun.`, 'status-ok');
        renderResults(data, true);
        loadHistory();
      } catch (err) { showStatus('Error: ' + err.message, 'status-error'); }
      finally { demoBtn.disabled = false; }
    };

    async function pollJob(jobId) {
      while (true) {
        await new Promise(r => setTimeout(r, 900));
        const res = await fetch(`/api/jobs/${encodeURIComponent(jobId)}`);
        const j = await res.json();
        if (j.status === 'completed') return j.result;
        if (j.status === 'failed') throw new Error(j.error || 'Job background gagal');
        showStatus(`Background Job (${j.progress || 'memproses'})...`, 'status-info', true);
      }
    }

    generateBtn.onclick = async () => {
      if (!selectedFiles.length) return;
      generateBtn.disabled = true;
      const isAsync = document.getElementById('asyncModeCheck').checked;
      showStatus('Engine memproses artefak scan, PoC, Logo, OWASP mapping, SQLite, DOCX + PDF...', 'status-info', true);

      const fd = new FormData();
      for (const f of selectedFiles) fd.append('files', f, f.webkitRelativePath || f.relativePath || f.name);
      const pocMeta = [];
      for (const p of selectedPocs) {
        fd.append('poc_files', p.file, p.file.name);
        pocMeta.push({ filename: p.file.name, slot: p.slot });
      }
      fd.append('poc_meta', JSON.stringify(pocMeta));
      const logoEl = document.getElementById('logoInput');
      if (logoEl.files.length) fd.append('logo_file', logoEl.files[0], logoEl.files[0].name);
      fd.append('ignore_rules', document.getElementById('ignoreInput').value);
      fd.append('target', document.getElementById('targetInput').value);
      fd.append('instansi', document.getElementById('instansiInput').value);
      fd.append('app_name', document.getElementById('appNameInput').value);
      fd.append('auditor', document.getElementById('auditorInput').value);
      fd.append('use_llm', useLlmCheck.checked ? 'true' : 'false');
      fd.append('send_webhook', document.getElementById('webhookCheck').checked ? 'true' : 'false');
      if (useLlmCheck.checked) {
        fd.append('llm_provider', document.getElementById('llmProvider').value);
        fd.append('llm_model', document.getElementById('llmModel').value);
        fd.append('llm_base_url', document.getElementById('llmBaseUrl').value);
        fd.append('llm_api_key', document.getElementById('llmApiKey').value);
      }

      try {
        const endpoint = isAsync ? '/api/analyze-async' : '/api/analyze';
        const resp = await fetch(endpoint, { method: 'POST', headers: apiHeaders(), body: fd });
        let data;
        try { data = await resp.json(); } catch (_) { throw new Error(`Server HTTP ${resp.status}`); }
        if (!resp.ok) throw new Error(data.error || 'Gagal memproses file');
        if (isAsync && data.job_id) {
          data = await pollJob(data.job_id);
        }
        showStatus(`Selesai! ${data.targets.length} laporan target berhasil disusun (.DOCX + .PDF) & disimpan ke SQLite.`, 'status-ok');
        renderResults(data, false);
        loadHistory();
      } catch (err) { showStatus('Error: ' + err.message, 'status-error'); }
      finally { generateBtn.disabled = selectedFiles.length === 0 || currentUserRole === 'viewer'; }
    };

    async function updateFindingStatus(findingId, statusVal) {
      if (!findingId) return;
      try {
        const res = await fetch(`/api/findings/${findingId}`, {
          method: 'PATCH', headers: apiHeaders({'Content-Type': 'application/json'}),
          body: JSON.stringify({ status: statusVal })
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Gagal update status');
        showStatus(`Status remediasi temuan #${findingId} -> ${statusVal}.`, 'status-ok');
      } catch (err) { showStatus('Error: ' + err.message, 'status-error'); }
    }

    function filterFindingsTable(targetIdx, sevFilter, query) {
      const tbody = document.getElementById(`tbody-${targetIdx}`);
      const countEl = document.getElementById(`fcount-${targetIdx}`);
      if (!tbody) return;
      const q = (query || '').toLowerCase().trim();
      let visible = 0;
      for (const tr of tbody.querySelectorAll('tr')) {
        const okSev = sevFilter === 'ALL' || (tr.dataset.sev || '') === sevFilter;
        const okQ = !q || (tr.dataset.search || '').includes(q);
        tr.style.display = (okSev && okQ) ? '' : 'none';
        if (okSev && okQ) visible++;
      }
      if (countEl) countEl.textContent = `${visible} ditampilkan`;
    }

    function renderResults(data, isDemo = false) {
      resultsArea.style.display = 'block';
      const modePill = isDemo
        ? '<span class="pill" style="background:#7c2d12;color:#fdba74;margin-left:8px;">SIMULASI</span>'
        : '<span class="pill" style="background:#064e3b;color:#6ee7b7;margin-left:8px;">HASIL ANALISIS</span>';
      const aiPill = data.ai_enhanced ? '<span class="pill" style="background:#1e3a8a;color:#93c5fd;margin-left:6px;">AI ENRICHED</span>' : '';

      let htmlOut = `<div class="card" style="margin-bottom:18px;display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;">
        <div>
          <strong>Batch ID:</strong> <code>${escapeHtml(data.batch_id)}</code>${modePill}${aiPill}<br>
          <span style="color:var(--muted);font-size:0.8rem;">Tersimpan di <code>${escapeHtml(data.output_dir)}</code></span>
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          ${data.master_docx ? `<a class="btn btn-outline" href="${escapeHtml(data.master_docx)}">Master DOCX</a>` : ''}
          ${data.master_pdf ? `<button type="button" class="btn btn-outline js-pdf-preview" data-view="${escapeHtml(data.master_pdf_view || data.master_pdf)}" data-dl="${escapeHtml(data.master_pdf)}" data-title="Master Executive Summary PDF">Preview Master PDF</button>` : ''}
          <a class="btn btn-outline" href="/api/batches/${encodeURIComponent(data.batch_id)}/export?format=html">Interactive HTML</a>
          <a class="btn btn-outline" href="/api/batches/${encodeURIComponent(data.batch_id)}/export?format=csv">CSV</a>
          <a class="btn btn-outline" href="/api/batches/${encodeURIComponent(data.batch_id)}/export?format=json">JSON</a>
          <a class="btn btn-primary" href="${escapeHtml(data.bundle_zip)}">Download Semua (.ZIP)</a>
        </div>
      </div>`;

      data.targets.forEach((t, tIdx) => {
        const sevCounts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
        for (const f of t.findings) sevCounts[f.severity] = (sevCounts[f.severity] || 0) + 1;

        const rows = t.findings.map((f, i) => {
          const searchBlob = `${f.severity} ${f.title} ${f.cwe} ${f.owasp || ''} ${f.loc} ${f.mitigation}`.toLowerCase();
          const regBadge = f.is_regression ? '<span class="badge-reg">REGRESI</span>' : '';
          const owaspBadge = f.owasp ? `<div><span class="badge-owasp">${escapeHtml(f.owasp)}</span></div>` : '';
          if (f.id) {
            findingsRegistry.set(Number(f.id), {
              batchId: data.batch_id,
              title: f.title,
              status: f.status || 'OPEN',
              severity: f.severity,
              notes: f.notes || '',
            });
          }
          const statusCell = f.id ? `
            <select class="status-select js-finding-status" data-fid="${Number(f.id)}" ${currentUserRole === 'viewer' ? 'disabled' : ''}>
              ${['OPEN', 'IN_PROGRESS', 'FIXED', 'ACCEPTED_RISK', 'FALSE_POSITIVE'].map(st => `<option value="${st}" ${(f.status || 'OPEN') === st ? 'selected' : ''}>${st}</option>`).join('')}
            </select>
            ${currentUserRole !== 'viewer' ? `<button type="button" class="btn btn-outline btn-sm js-edit-finding" style="margin-top:5px;" data-fid="${Number(f.id)}">Edit / Detail</button>` : ''}` : '-';
          const pocBtn = (i < 4 && currentUserRole !== 'viewer')
            ? `<button type="button" class="btn btn-outline btn-sm js-open-poc" style="margin-top:5px;" data-batch="${escapeHtml(data.batch_id)}" data-target="${escapeHtml(t.target)}" data-slot="${i + 1}">+ PoC 4.${i + 1}</button>` : '';

          return `
          <tr data-sev="${escapeHtml(f.severity)}" data-search="${escapeHtml(searchBlob)}">
            <td>${i + 1}</td>
            <td><span class="sev sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span></td>
            <td><strong>${escapeHtml(f.title)}</strong>${regBadge}${owaspBadge}<div style="color:#94a3b8;font-size:0.75rem;margin-top:2px;">${escapeHtml(f.cwe)} &bull; CVSS: ${escapeHtml(f.cvss)}</div></td>
            <td style="word-break:break-all;font-size:0.77rem">${escapeHtml(f.loc)}</td>
            <td style="font-size:0.77rem">${escapeHtml(f.mitigation)}</td>
            <td>${statusCell}${pocBtn}</td>
          </tr>`;
        }).join('');

        htmlOut += `
          <div class="target-card" id="target-card-${tIdx}">
            <div class="target-header">
              <div>
                <h2 style="font-size:1.18rem;color:#fff;">${escapeHtml(t.target)} <span class="pill" style="background:#0f172a;border:1px solid #38bdf8;color:#38bdf8;margin-left:6px;">Skor ${t.posture_score ?? '-'}/100 (Grade ${escapeHtml(t.posture_grade || '-')})</span></h2>
                <p style="color:#94a3b8;font-size:0.84rem;margin-top:4px;">${escapeHtml(t.instansi)} &bull; <strong>Risk:</strong> ${escapeHtml(t.overall_risk)}${t.tech_stack && t.tech_stack.length ? ' &bull; <strong>Stack:</strong> ' + escapeHtml(t.tech_stack.join(', ')) : ''}</p>
              </div>
              <div style="display:flex;gap:8px;flex-wrap:wrap;">
                ${currentUserRole !== 'viewer' ? `<button type="button" class="btn btn-outline js-open-poc" data-batch="${escapeHtml(data.batch_id)}" data-target="${escapeHtml(t.target)}" data-slot="1">+ Lampirkan PoC</button>` : ''}
                <button type="button" class="btn btn-outline js-pdf-preview" data-view="${escapeHtml(t.pdf_view_url)}" data-dl="${escapeHtml(t.pdf_url)}" data-title="Preview VA Report — ${escapeHtml(t.target)}">Preview PDF</button>
                <a class="btn btn-primary" href="${escapeHtml(t.docx_url)}">Download .DOCX</a>
                <a class="btn btn-danger" href="${escapeHtml(t.pdf_url)}">Download .PDF</a>
              </div>
            </div>
            <div class="stats-row">
              <div class="stat-box"><div class="val">${t.findings.length}</div><div class="lbl">Total Temuan</div></div>
              <div class="stat-box"><div class="val">${t.stats.nuclei_hits || 0}</div><div class="lbl">Nuclei Hits</div></div>
              <div class="stat-box"><div class="val">${t.stats.secrets || 0}</div><div class="lbl">Secrets</div></div>
              <div class="stat-box"><div class="val">${t.stats.sens_200 || 0}</div><div class="lbl">HTTP 200 Sens</div></div>
              <div class="stat-box"><div class="val">${t.stats.open_ports || 0}</div><div class="lbl">Open Ports</div></div>
              <div class="stat-box"><div class="val">${t.stats.params || 0}</div><div class="lbl">Params</div></div>
              <div class="stat-box"><div class="val">${t.stats.js_files || 0}</div><div class="lbl">Berkas JS</div></div>
              <div class="stat-box"><div class="val">${t.stats.suppressed || 0}</div><div class="lbl">Suppressed</div></div>
              <div class="stat-box"><div class="val">${t.stats.poc_images || 0}</div><div class="lbl">Gambar PoC</div></div>
            </div>
            ${t.findings.length ? `
              <div class="filter-toolbar">
                <div class="sev-tabs" id="sev-tabs-${tIdx}">
                  <button type="button" class="sev-tab active" data-sev="ALL">Semua (${t.findings.length})</button>
                  ${['CRITICAL','HIGH','MEDIUM','LOW','INFO'].filter(s => sevCounts[s] > 0).map(s => `<button type="button" class="sev-tab" data-sev="${s}">${s} (${sevCounts[s]})</button>`).join('')}
                </div>
                <div style="display:flex;align-items:center;gap:10px;flex:1;justify-content:flex-end;">
                  <span id="fcount-${tIdx}" style="font-size:0.76rem;color:var(--muted);">${t.findings.length} ditampilkan</span>
                  <input type="search" class="search-box" id="fsearch-${tIdx}" placeholder="Cari temuan, OWASP, CWE, URL...">
                </div>
              </div>
              <div style="overflow-x:auto;">
                <table>
                  <thead><tr><th>#</th><th>Severity</th><th>Temuan, OWASP &amp; CWE</th><th>Lokasi</th><th>Mitigasi</th><th>Remediasi / Edit / PoC</th></tr></thead>
                  <tbody id="tbody-${tIdx}">${rows}</tbody>
                </table>
              </div>
            ` : '<p style="color:#94a3b8;font-size:0.88rem;">Tidak ada temuan kerentanan eksplisit; laporan berisi pemetaan aset dan rekomendasi hardening.</p>'}
          </div>
        `;
      });
      resultsArea.innerHTML = htmlOut;

      data.targets.forEach((t, tIdx) => {
        const tabs = document.getElementById(`sev-tabs-${tIdx}`);
        const search = document.getElementById(`fsearch-${tIdx}`);
        if (!tabs || !search) return;
        let currentSev = 'ALL';
        tabs.querySelectorAll('.sev-tab').forEach(btn => {
          btn.onclick = () => {
            tabs.querySelectorAll('.sev-tab').forEach(b => b.classList.remove('active'));
            btn.classList.add('active');
            currentSev = btn.dataset.sev;
            filterFindingsTable(tIdx, currentSev, search.value);
          };
        });
        search.oninput = () => filterFindingsTable(tIdx, currentSev, search.value);
      });
      resultsArea.scrollIntoView({ behavior: 'smooth' });
    }

    async function deleteBatch(batchId) {
      if (!confirm('Hapus arsip laporan batch ' + batchId + '?')) return;
      try {
        const res = await fetch('/api/history/' + encodeURIComponent(batchId), { method: 'DELETE', headers: apiHeaders() });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Gagal menghapus batch');
        showStatus(`Arsip laporan ${batchId} telah dihapus.`, 'status-ok');
        loadHistory();
      } catch (err) { showStatus('Error: ' + err.message, 'status-error'); }
    }

    async function loadHistory() {
      const listEl = document.getElementById('historyList');
      try {
        const res = await fetch('/api/history');
        const data = await res.json();
        if (!data.batches.length) {
          listEl.innerHTML = '<p style="color:var(--muted);font-size:0.85rem;">Belum ada laporan yang dibuat dari dashboard ini.</p>';
          return;
        }
        listEl.innerHTML = data.batches.map(b => `
          <div class="history-item">
            <div class="history-meta">
              <div><strong>${escapeHtml(b.batch_id)}</strong> <span class="sev sev-${escapeHtml(b.overall_risk || 'INFO')}">${escapeHtml(b.overall_risk || 'INFO')}</span></div>
              <span class="history-sub">${b.files.length} berkas &bull; Skor Postur: ${b.posture_score ?? 100}/100 &bull; ${b.finding_count ?? 0} temuan &bull; ${b.poc_count ?? 0} PoC &bull; ${escapeHtml(b.updated_at || '-')} &bull; ${formatBytes(b.total_bytes || 0)}</span>
            </div>
            <div style="display:flex;gap:6px;flex-wrap:wrap;">
              ${b.files.map(fn => fn.endsWith('.pdf')
                ? `<button type="button" class="btn btn-outline btn-sm js-pdf-preview" data-view="/view/${encodeURIComponent(b.batch_id)}/${encodeURIComponent(fn)}" data-dl="/download/${encodeURIComponent(b.batch_id)}/${encodeURIComponent(fn)}" data-title="${escapeHtml(fn)}">${escapeHtml(fn)} (Preview)</button>`
                : `<a class="btn btn-outline btn-sm" href="/download/${encodeURIComponent(b.batch_id)}/${encodeURIComponent(fn)}">${escapeHtml(fn)}</a>`
              ).join('')}
              <a class="btn btn-outline btn-sm" href="/api/batches/${encodeURIComponent(b.batch_id)}/export?format=html">HTML</a>
              <a class="btn btn-outline btn-sm" href="/api/batches/${encodeURIComponent(b.batch_id)}/export?format=csv">CSV</a>
              <a class="btn btn-primary btn-sm" href="/download-zip/${encodeURIComponent(b.batch_id)}">ZIP</a>
              ${currentUserRole === 'admin' ? `<button type="button" class="btn btn-danger btn-sm js-delete-batch" data-batch="${escapeHtml(b.batch_id)}">Hapus</button>` : ''}
            </div>
          </div>
        `).join('');
      } catch (e) { listEl.innerHTML = '<p style="color:#ef4444;">Gagal memuat riwayat.</p>'; }
    }

    async function loadDiffSelectors() {
      try {
        const res = await fetch('/api/history');
        const data = await res.json();
        const opts = (data.batches || []).map(b => `<option value="${escapeHtml(b.batch_id)}">${escapeHtml(b.batch_id)} (Skor ${b.posture_score ?? 100})</option>`).join('');
        const bSel = document.getElementById('diffBaseSelect');
        const hSel = document.getElementById('diffHeadSelect');
        bSel.innerHTML = opts;
        hSel.innerHTML = opts;
        if ((data.batches || []).length >= 2) {
          hSel.selectedIndex = 0;
          bSel.selectedIndex = 1;
        }
      } catch (e) {}
    }

    document.getElementById('runDiffBtn').onclick = async () => {
      const base = document.getElementById('diffBaseSelect').value;
      const head = document.getElementById('diffHeadSelect').value;
      const wrap = document.getElementById('diffResultWrap');
      if (!base || !head) return;
      try {
        const res = await fetch(`/api/compare?base=${encodeURIComponent(base)}&head=${encodeURIComponent(head)}`);
        const d = await res.json();
        if (!res.ok) throw new Error(d.error || 'Gagal membandingkan batch');
        const delta = d.score_delta >= 0 ? `+${d.score_delta}` : `${d.score_delta}`;
        wrap.innerHTML = `
          <div class="stats-row" style="margin-bottom:12px;">
            <div class="stat-box"><div class="val" style="color:${d.score_delta >= 0 ? '#10b981' : '#ef4444'}">${delta} pts</div><div class="lbl">Delta Skor Postur</div></div>
            <div class="stat-box"><div class="val" style="color:#10b981;">${d.summary.resolved_count}</div><div class="lbl">Resolved (Ditutup)</div></div>
            <div class="stat-box"><div class="val" style="color:#ef4444;">${d.summary.new_count}</div><div class="lbl">Temuan Baru</div></div>
            <div class="stat-box"><div class="val" style="color:#f59e0b;">${d.summary.persistent_count}</div><div class="lbl">Masih Persisten</div></div>
          </div>`;
      } catch (err) { wrap.innerHTML = `<p style="color:#ef4444;">${escapeHtml(err.message)}</p>`; }
    };

    document.getElementById('dlRetestPdfBtn').onclick = () => {
      const b = document.getElementById('diffBaseSelect').value;
      const h = document.getElementById('diffHeadSelect').value;
      if (b && h) window.location.href = `/api/compare/report?base=${encodeURIComponent(b)}&head=${encodeURIComponent(h)}&format=pdf`;
    };
    document.getElementById('dlRetestDocxBtn').onclick = () => {
      const b = document.getElementById('diffBaseSelect').value;
      const h = document.getElementById('diffHeadSelect').value;
      if (b && h) window.location.href = `/api/compare/report?base=${encodeURIComponent(b)}&head=${encodeURIComponent(h)}&format=docx`;
    };

    async function loadTrends() {
      const kpiEl = document.getElementById('trendKpis');
      const chartEl = document.getElementById('trendChartWrap');
      const tgtEl = document.getElementById('trendTargetsWrap');
      try {
        const res = await fetch('/api/trends');
        const d = await res.json();
        const rem = d.remediation_summary || {};
        kpiEl.innerHTML = `
          <div class="stat-box"><div class="val">${d.total_batches || 0}</div><div class="lbl">Total Audit Batch</div></div>
          <div class="stat-box"><div class="val">${d.avg_posture_score ?? 100}/100</div><div class="lbl">Rata-rata Skor Postur</div></div>
          <div class="stat-box"><div class="val" style="color:#f59e0b;">${rem.OPEN || 0}</div><div class="lbl">Temuan OPEN</div></div>
          <div class="stat-box"><div class="val" style="color:#38bdf8;">${rem.IN_PROGRESS || 0}</div><div class="lbl">IN PROGRESS</div></div>
          <div class="stat-box"><div class="val" style="color:#10b981;">${rem.FIXED || 0}</div><div class="lbl">Temuan FIXED</div></div>
          <div class="stat-box"><div class="val" style="color:#ef4444;">${d.regression_count || 0}</div><div class="lbl">Temuan Regresi</div></div>
        `;
        const tl = d.timeline || [];
        if (!tl.length) {
          chartEl.innerHTML = '<p style="color:var(--muted);font-size:0.84rem;">Belum ada data historis pemindaian untuk digambar.</p>';
        } else {
          const w = Math.max(580, tl.length * 68), h = 190, padL = 42, padB = 34, padT = 18;
          const plotH = h - padT - padB;
          const stepX = tl.length > 1 ? (w - padL - 24) / (tl.length - 1) : 0;
          const pts = tl.map((item, i) => ({
            x: tl.length === 1 ? w / 2 : padL + i * stepX,
            y: padT + plotH - ((item.posture_score || 0) / 100) * plotH,
            item
          }));
          const poly = pts.map(p => `${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(' ');
          chartEl.innerHTML = `
            <div style="font-size:0.82rem;color:#cbd5e1;margin-bottom:8px;font-weight:600;">Tren Skor Postur Keamanan (0 - 100) Antar Batch</div>
            <svg width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" style="max-width:100%;display:block;">
              <line x1="${padL}" y1="${padT}" x2="${padL}" y2="${padT+plotH}" stroke="#334155"/>
              <line x1="${padL}" y1="${padT+plotH}" x2="${w-12}" y2="${padT+plotH}" stroke="#334155"/>
              ${pts.length > 1 ? `<polyline fill="none" stroke="#38bdf8" stroke-width="2.5" points="${poly}"/>` : ''}
              ${pts.map(p => `<circle cx="${p.x}" cy="${p.y}" r="4.5" fill="#10b981" stroke="#0f172a" stroke-width="1.5"/><text x="${p.x}" y="${p.y - 9}" fill="#e2e8f0" font-size="10" text-anchor="middle">${p.item.posture_score}</text><text x="${p.x}" y="${padT + plotH + 16}" fill="#94a3b8" font-size="9" text-anchor="middle">${escapeHtml((p.item.primary_target || '').slice(0, 12))}</text>`).join('')}
            </svg>`;
        }
        const tops = d.top_targets || [];
        tgtEl.innerHTML = tops.length ? `<table><thead><tr><th>Target Domain</th><th>Total Temuan</th><th>CRITICAL Belum Fixed</th><th>FIXED</th></tr></thead><tbody>${tops.map(t => `<tr><td><strong>${escapeHtml(t.target)}</strong></td><td>${t.total}</td><td style="color:#fca5a5;">${t.open_crit}</td><td style="color:#6ee7b7;">${t.fixed_cnt}</td></tr>`).join('')}</tbody></table>` : '';
      } catch (e) { chartEl.innerHTML = '<p style="color:#ef4444;">Gagal memuat analitik tren.</p>'; }
    }

    async function loadAdminData() {
      const uWrap = document.getElementById('usersListWrap'), aWrap = document.getElementById('auditLogWrap');
      try {
        const [uRes, aRes] = await Promise.all([fetch('/api/users'), fetch('/api/audit-logs')]);
        if (uRes.ok) {
          const ud = await uRes.json();
          uWrap.innerHTML = ud.users.map(u => `<div style="display:flex;justify-content:space-between;align-items:center;padding:5px 0;border-bottom:1px solid #1e293b;"><span><strong>${escapeHtml(u.username)}</strong> (${escapeHtml(u.role)})</span><button type="button" class="btn btn-danger btn-sm js-delete-user" data-user="${escapeHtml(u.username)}">Hapus</button></div>`).join('');
        }
        if (aRes.ok) {
          const ad = await aRes.json();
          aWrap.innerHTML = ad.logs.map(l => `<div style="padding:4px 0;border-bottom:1px solid #1e293b;">[${escapeHtml(l.created_at)}] <strong>${escapeHtml(l.username)}</strong> (${escapeHtml(l.action)}): ${escapeHtml(l.detail)}</div>`).join('');
        }
      } catch (e) {}
    }
    async function deleteRbacUser(uname) { await fetch('/api/users/' + encodeURIComponent(uname), { method: 'DELETE', headers: apiHeaders() }); loadAdminData(); }
    document.getElementById('createUserBtn').onclick = async () => {
      const res = await fetch('/api/users', {
        method: 'POST', headers: apiHeaders({'Content-Type': 'application/json'}),
        body: JSON.stringify({ username: document.getElementById('newUserName').value, password: document.getElementById('newUserPass').value, role: document.getElementById('newUserRole').value })
      });
      if (!res.ok) alert((await res.json()).error || 'Gagal simpan user');
      else { document.getElementById('newUserName').value = ''; document.getElementById('newUserPass').value = ''; loadAdminData(); }
    };
    document.getElementById('adminBtn').onclick = () => { document.getElementById('adminModal').classList.add('open'); loadAdminData(); };
    function closeAdminModal() { document.getElementById('adminModal').classList.remove('open'); }
    document.getElementById('logoutBtn').onclick = async () => { await fetch('/api/auth/logout', { method: 'POST', headers: apiHeaders() }); window.location.href = '/login'; };
    refreshHistoryBtn.onclick = loadHistory;
    refreshTrendsBtn.onclick = loadTrends;

    async function initApp() {
      try {
        const res = await fetch('/api/config');
        if (res.ok) {
          const cfg = await res.json();
          csrfToken = cfg.user?.csrf_token || '';
          currentUserRole = cfg.user?.role || 'admin';
          document.getElementById('metaUserStatus').textContent = `${cfg.user?.username || 'local'} (${currentUserRole})`;
          const llmCfg = cfg.llm || {};
          const whCfg = cfg.webhook || {};
          document.getElementById('metaLlmStatus').textContent =
            (llmCfg.configured ? `${llmCfg.provider}` : 'Offline') + ' / ' + (whCfg.configured ? whCfg.type : 'No Hook');
          if (cfg.auth_mode === 'rbac') {
            document.getElementById('logoutBtn').style.display = 'inline-flex';
            if (currentUserRole === 'admin') document.getElementById('adminBtn').style.display = 'inline-flex';
          }
          if (currentUserRole === 'viewer') { demoBtn.disabled = true; generateBtn.disabled = true; }
        }
      } catch (e) {}
      loadHistory();
    }
    document.addEventListener('click', e => {
      const pdfBtn = e.target.closest('.js-pdf-preview');
      if (pdfBtn) { openPdfPreview(pdfBtn.dataset.view, pdfBtn.dataset.dl, pdfBtn.dataset.title); return; }
      const editBtn = e.target.closest('.js-edit-finding');
      if (editBtn) { openFindingModalById(editBtn.dataset.fid); return; }
      const pocBtn = e.target.closest('.js-open-poc');
      if (pocBtn) { openPocModal(pocBtn.dataset.batch, pocBtn.dataset.target, Number(pocBtn.dataset.slot || 1)); return; }
      const delBatchBtn = e.target.closest('.js-delete-batch');
      if (delBatchBtn) { deleteBatch(delBatchBtn.dataset.batch); return; }
      const delUserBtn = e.target.closest('.js-delete-user');
      if (delUserBtn) { deleteRbacUser(delUserBtn.dataset.user); return; }
    });
    document.addEventListener('change', e => {
      const stSel = e.target.closest('.js-finding-status');
      if (stSel) {
        const fid = Number(stSel.dataset.fid);
        const entry = findingsRegistry.get(fid);
        if (entry) entry.status = stSel.value;
        updateFindingStatus(fid, stSel.value);
      }
    });

    initApp();
  </script>
</body>
</html>
"""
DASHBOARD_HTML = (
    DASHBOARD_HTML_TEMPLATE.replace("__ASCII_BANNER__", html.escape(ASCII_BANNER))
    .replace("__APP_VERSION__", APP_VERSION)
)


def _save_batch_state(
    batch_dir: str,
    scans: list[TargetScanResult],
    auditor: str,
    logo_image: PocImage | None = None,
) -> None:
    poc_dir = os.path.join(batch_dir, "_pocs")
    os.makedirs(poc_dir, exist_ok=True)
    logo_meta = None
    if logo_image is not None:
        l_name = f"logo.{logo_image.ext}"
        with open(os.path.join(poc_dir, l_name), "wb") as lfh:
            lfh.write(logo_image.data)
        logo_meta = {
            "file": l_name,
            "orig_filename": logo_image.filename,
            "ext": logo_image.ext,
            "width": logo_image.width,
            "height": logo_image.height,
        }

    state_targets = []
    for idx, sc in enumerate(scans, 1):
        saved_pocs = []
        for p_idx, p in enumerate(sc.poc_images, 1):
            p_fname = f"t{idx}_p{p_idx}_{safe_filename_slug(p.filename, 40)}.{p.ext}"
            with open(os.path.join(poc_dir, p_fname), "wb") as fh:
                fh.write(p.data)
            saved_pocs.append({
                "file": p_fname,
                "orig_filename": p.filename,
                "ext": p.ext,
                "width": p.width,
                "height": p.height,
                "caption": p.caption,
                "target": p.target,
                "finding_index": p.finding_index,
            })
        state_targets.append({
            "index": idx,
            "target": sc.target,
            "instansi": sc.instansi,
            "app_name": sc.app_name,
            "subdomains": sc.subdomains,
            "active_hosts": sc.active_hosts,
            "urls_crawled": sc.urls_crawled,
            "params": sc.params,
            "js_files": sc.js_files,
            "sens_200": sc.sens_200,
            "sens_403": sc.sens_403,
            "secrets": sc.secrets,
            "nuclei_raw": sc.nuclei_raw,
            "open_ports": sc.open_ports,
            "sarif_raw": sc.sarif_raw,
            "burp_zap_raw": sc.burp_zap_raw,
            "tls_raw": sc.tls_raw,
            "inject_raw": sc.inject_raw,
            "tech_stack": sc.tech_stack,
            "ai_summary": sc.ai_summary,
            "ai_recommendations": sc.ai_recommendations,
            "ai_provider": sc.ai_provider,
            "suppressed_count": sc.suppressed_count,
            "files_processed": sc.files_processed,
            "raw_stats": sc.raw_stats,
            "pocs": saved_pocs,
            "findings": [
                {
                    "title": f.title,
                    "severity": f.severity,
                    "cwe": f.cwe,
                    "owasp": getattr(f, "owasp", ""),
                    "cvss": f.cvss,
                    "loc": f.loc,
                    "desc": f.desc,
                    "impact": f.impact,
                    "mitigation": f.mitigation,
                    "evidence": f.evidence,
                    "source_file": f.source_file,
                    "category": f.category,
                    "poc_clue": f.poc_clue,
                }
                for f in sc.findings
            ],
        })
    with open(os.path.join(batch_dir, "_batch_state.json"), "w", encoding="utf-8") as fh:
        json.dump({"auditor": auditor, "logo": logo_meta, "targets": state_targets}, fh, ensure_ascii=False)


def _load_batch_state(batch_dir: str) -> tuple[str, list[TargetScanResult], PocImage | None] | None:
    state_path = os.path.join(batch_dir, "_batch_state.json")
    if not os.path.isfile(state_path):
        return None
    with open(state_path, "r", encoding="utf-8") as fh:
        obj = json.load(fh)
    auditor = obj.get("auditor", "Senior Security Auditor & AI Forensic Analyst")
    poc_dir = os.path.join(batch_dir, "_pocs")

    logo_image: PocImage | None = None
    lm = obj.get("logo")
    if isinstance(lm, dict) and lm.get("file"):
        lp = os.path.join(poc_dir, lm["file"])
        if os.path.isfile(lp):
            with open(lp, "rb") as lfh:
                logo_image = PocImage(
                    filename=lm.get("orig_filename", lm["file"]),
                    data=lfh.read(),
                    ext=lm.get("ext", "png"),
                    width=int(lm.get("width", 0)),
                    height=int(lm.get("height", 0)),
                )

    scans: list[TargetScanResult] = []
    for t in obj.get("targets", []):
        pocs: list[PocImage] = []
        for pm in t.get("pocs", []):
            p_path = os.path.join(poc_dir, pm["file"])
            if os.path.isfile(p_path):
                with open(p_path, "rb") as pfh:
                    pocs.append(
                        PocImage(
                            filename=pm.get("orig_filename", pm["file"]),
                            data=pfh.read(),
                            ext=pm.get("ext", "png"),
                            width=int(pm.get("width", 0)),
                            height=int(pm.get("height", 0)),
                            caption=pm.get("caption", ""),
                            target=pm.get("target", ""),
                            finding_index=pm.get("finding_index"),
                        )
                    )
        findings = [Finding(**fd) for fd in t.get("findings", [])]
        scans.append(
            TargetScanResult(
                target=t["target"],
                instansi=t.get("instansi", ""),
                app_name=t.get("app_name", ""),
                subdomains=t.get("subdomains", []),
                active_hosts=t.get("active_hosts", []),
                urls_crawled=t.get("urls_crawled", []),
                params=t.get("params", []),
                js_files=t.get("js_files", []),
                sens_200=t.get("sens_200", []),
                sens_403=t.get("sens_403", []),
                secrets=t.get("secrets", []),
                nuclei_raw=t.get("nuclei_raw", []),
                open_ports=t.get("open_ports", []),
                sarif_raw=t.get("sarif_raw", []),
                burp_zap_raw=t.get("burp_zap_raw", []),
                tls_raw=t.get("tls_raw", []),
                inject_raw=t.get("inject_raw", []),
                tech_stack=t.get("tech_stack", []),
                poc_images=pocs,
                ai_summary=t.get("ai_summary", ""),
                ai_recommendations=t.get("ai_recommendations", []),
                ai_provider=t.get("ai_provider", ""),
                suppressed_count=int(t.get("suppressed_count", 0)),
                findings=findings,
                files_processed=t.get("files_processed", []),
                raw_stats=t.get("raw_stats", {}),
            )
        )
    return auditor, scans, logo_image


def _process_and_store(
    file_items: list[tuple[str, bytes]],
    target_ov: str = "",
    instansi_ov: str = "",
    app_ov: str = "",
    auditor: str = "Senior Security Auditor & AI Forensic Analyst",
    extra_poc_images: list[PocImage] | None = None,
    logo_image: PocImage | None = None,
    ignore_patterns: list[str] | None = None,
    use_llm: bool = False,
    llm_override: dict[str, Any] | None = None,
    send_webhook: bool = False,
    is_demo: bool = False,
) -> dict:
    scans = parse_scan_files(
        file_items,
        target_override=target_ov,
        instansi_override=instansi_ov,
        app_name_override=app_ov,
        extra_poc_images=extra_poc_images,
        ignore_patterns=ignore_patterns,
    )
    if not scans:
        return {}

    ai_enhanced = False
    if use_llm:
        for sc in scans:
            res = enrich_scan_with_llm(sc, llm_override)
            if res.get("enhanced"):
                ai_enhanced = True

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
        m_docx, m_pdf = generate_master_summary_reports(scans, batch_dir, auditor_name=auditor, logo_image=logo_image)
        master_docx_url = f"/download/{batch_id}/{os.path.basename(m_docx)}"
        master_pdf_url = f"/download/{batch_id}/{os.path.basename(m_pdf)}"
        master_pdf_view_url = f"/view/{batch_id}/{os.path.basename(m_pdf)}"

    targets_payload = []
    for idx, sc in enumerate(scans, 1):
        docx_path, pdf_path = generate_target_reports(sc, batch_dir, index_num=idx, auditor_name=auditor, logo_image=logo_image)
        risk_lvl, _, _ = sc.overall_risk()
        score, grade = sc.posture_score()
        pdf_name = os.path.basename(pdf_path)
        targets_payload.append({
            "target": sc.target,
            "instansi": sc.instansi,
            "app_name": sc.app_name,
            "overall_risk": risk_lvl,
            "posture_score": score,
            "posture_grade": grade,
            "tech_stack": sc.tech_stack,
            "stats": sc.raw_stats,
            "docx_url": f"/download/{batch_id}/{os.path.basename(docx_path)}",
            "pdf_url": f"/download/{batch_id}/{pdf_name}",
            "pdf_view_url": f"/view/{batch_id}/{pdf_name}",
            "findings": [
                {
                    "title": f.title,
                    "severity": f.severity,
                    "cwe": f.cwe,
                    "owasp": getattr(f, "owasp", ""),
                    "cvss": f.cvss,
                    "loc": f.loc,
                    "mitigation": f.mitigation,
                }
                for f in sc.findings
            ],
        })

    _save_batch_state(batch_dir, scans, auditor, logo_image=logo_image)

    disk_files = sorted(f for f in os.listdir(batch_dir) if f.endswith((".docx", ".pdf")))
    total_bytes = sum(os.path.getsize(os.path.join(batch_dir, f)) for f in disk_files)
    poc_count = sum(len(sc.poc_images) for sc in scans)

    db = _get_db()
    stored_map = db.save_batch(
        batch_id=batch_id,
        output_dir=batch_dir,
        scans=scans,
        targets_payload=targets_payload,
        files=disk_files,
        total_bytes=total_bytes,
        auditor=auditor,
        is_demo=is_demo,
        ai_enhanced=ai_enhanced,
        poc_count=poc_count,
    )
    for t_obj in targets_payload:
        db_rows = stored_map.get(t_obj["target"], [])
        for f_dict, db_row in zip(t_obj["findings"], db_rows):
            f_dict["id"] = db_row["id"]
            f_dict["status"] = db_row["status"]
            f_dict["is_regression"] = db_row["is_regression"]

    payload = {
        "batch_id": batch_id,
        "output_dir": batch_dir,
        "ai_enhanced": ai_enhanced,
        "master_docx": master_docx_url,
        "master_pdf": master_pdf_url,
        "master_pdf_view": master_pdf_view_url,
        "bundle_zip": f"/download-zip/{batch_id}",
        "targets": targets_payload,
    }
    if send_webhook:
        payload["webhook"] = send_webhook_message(format_batch_alert(payload))
    return payload


async def _parse_analyze_form(request) -> tuple[dict[str, Any] | None, JSONResponse | None]:
    try:
        form = await request.form(max_files=5000, max_part_size=MAX_FILE_BYTES)
    except Exception as exc:
        return None, JSONResponse({"error": f"Form unggahan tidak valid atau melebihi batas ukuran (50 MB/file): {exc}"}, status_code=400)

    uploads = form.getlist("files")
    if not uploads:
        return None, JSONResponse({"error": "Tidak ada file scan yang dikirim."}, status_code=400)

    file_items: list[tuple[str, bytes]] = []
    total_bytes = 0
    for up in uploads:
        raw = await up.read()
        if len(raw) > MAX_FILE_BYTES:
            return None, JSONResponse({"error": f"Berkas '{getattr(up, 'filename', 'file')}' melebihi batas 50 MB."}, status_code=413)
        total_bytes += len(raw)
        if total_bytes > MAX_BATCH_BYTES:
            return None, JSONResponse({"error": "Total ukuran batch unggahan melebihi batas 200 MB."}, status_code=413)
        fname = getattr(up, "filename", "scan.txt") or "scan.txt"
        file_items.append((fname, raw))

    poc_slot_map: dict[str, int | None] = {}
    try:
        raw_meta = str(form.get("poc_meta") or "").strip()
        if raw_meta:
            for item in json.loads(raw_meta):
                if isinstance(item, dict) and item.get("filename"):
                    slot_val = str(item.get("slot") or "auto")
                    poc_slot_map[str(item["filename"])] = int(slot_val) if slot_val.isdigit() else None
    except Exception:
        pass

    extra_pocs: list[PocImage] = []
    for p_up in form.getlist("poc_files"):
        p_raw = await p_up.read()
        if len(p_raw) > MAX_POC_IMAGE_BYTES:
            return None, JSONResponse({"error": f"Screenshot PoC '{getattr(p_up, 'filename', 'img')}' melebihi batas 10 MB."}, status_code=413)
        p_name = getattr(p_up, "filename", "poc.png") or "poc.png"
        poc_obj = make_poc_image(p_raw, p_name, finding_index=poc_slot_map.get(p_name))
        if poc_obj:
            extra_pocs.append(poc_obj)

    logo_image: PocImage | None = None
    logo_up = form.get("logo_file")
    if logo_up and hasattr(logo_up, "read"):
        l_raw = await logo_up.read()
        if l_raw and len(l_raw) <= MAX_POC_IMAGE_BYTES:
            logo_image = make_poc_image(l_raw, getattr(logo_up, "filename", "logo.png") or "logo.png")

    raw_ign = str(form.get("ignore_rules") or "").strip()
    ignore_patterns = [x.strip() for x in re.split(r"[\n,]+", raw_ign) if x.strip()] if raw_ign else []

    return {
        "file_items": file_items,
        "target_ov": str(form.get("target") or "").strip(),
        "instansi_ov": str(form.get("instansi") or "").strip(),
        "app_ov": str(form.get("app_name") or "").strip(),
        "auditor": str(form.get("auditor") or "Senior Security Auditor & AI Forensic Analyst").strip() or "Senior Security Auditor & AI Forensic Analyst",
        "extra_poc_images": extra_pocs,
        "logo_image": logo_image,
        "ignore_patterns": ignore_patterns,
        "use_llm": str(form.get("use_llm") or "").strip().lower() in {"1", "true", "yes"},
        "send_webhook": str(form.get("send_webhook") or "").strip().lower() in {"1", "true", "yes"},
        "llm_override": {
            "provider": str(form.get("llm_provider") or "").strip(),
            "model": str(form.get("llm_model") or "").strip(),
            "base_url": str(form.get("llm_base_url") or "").strip(),
            "api_key": str(form.get("llm_api_key") or "").strip(),
        },
    }, None


async def homepage(request):
    return HTMLResponse(DASHBOARD_HTML)


async def login_page(request):
    return HTMLResponse(LOGIN_HTML)


async def healthcheck(request):
    return JSONResponse({
        "status": "ok",
        "version": APP_VERSION,
        "engine": f"VA-GUARDIAN Forensic VA Engine v{APP_VERSION}",
        "auth_mode": "rbac" if _is_rbac_enabled() else ("basic" if (os.environ.get("VA_ADMIN_USER") and os.environ.get("VA_ADMIN_PASS")) else "open"),
    })


async def api_config(request):
    user = getattr(request.state, "user", {"username": "local-auditor", "role": "admin", "csrf_token": ""})
    return JSONResponse({
        "version": APP_VERSION,
        "auth_mode": "rbac" if _is_rbac_enabled() else ("basic" if (os.environ.get("VA_ADMIN_USER") and os.environ.get("VA_ADMIN_PASS")) else "open"),
        "user": {
            "username": user.get("username", ""),
            "role": user.get("role", "admin"),
            "csrf_token": user.get("csrf_token", ""),
        },
        "llm": get_public_llm_status(),
        "webhook": get_public_webhook_status(),
    })


async def api_auth_login(request):
    if not _is_rbac_enabled():
        return JSONResponse({"error": "RBAC login tidak aktif pada mode saat ini."}, status_code=400)
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "Payload JSON tidak valid."}, status_code=400)
    uname = str(body.get("username") or "").strip()
    pwd = str(body.get("password") or "")
    ip = _client_ip(request)
    rate_key = f"{ip}:{uname.lower()}"
    db = _get_db()
    if db.is_login_rate_limited(rate_key):
        db.log_audit(uname or "unknown", "none", "LOGIN_RATE_LIMITED", "Too many failed attempts", ip)
        return JSONResponse({"error": "Terlalu banyak percobaan login gagal. Coba lagi dalam 60 detik."}, status_code=429)

    auth_u = db.authenticate_user(uname, pwd)
    if not auth_u:
        db.record_login_failure(rate_key)
        db.log_audit(uname or "unknown", "none", "LOGIN_FAILED", "Invalid credentials", ip)
        return JSONResponse({"error": "Username atau password salah."}, status_code=401)

    db.clear_login_failures(rate_key)
    sess = db.create_session(auth_u["username"], auth_u["role"])
    db.log_audit(auth_u["username"], auth_u["role"], "LOGIN_OK", "Session created", ip)
    resp = JSONResponse({"ok": True, "username": auth_u["username"], "role": auth_u["role"], "csrf_token": sess["csrf_token"]})
    resp.set_cookie(
        SESSION_COOKIE_NAME,
        sess["token"],
        httponly=True,
        samesite="lax",
        secure=_is_secure_request(request),
        max_age=12 * 3600,
    )
    return resp


async def api_auth_logout(request):
    token = request.cookies.get(SESSION_COOKIE_NAME, "")
    if token:
        _get_db().delete_session(token)
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(SESSION_COOKIE_NAME, httponly=True, samesite="lax", secure=_is_secure_request(request))
    return resp


async def api_auth_me(request):
    return JSONResponse({"user": getattr(request.state, "user", {})})


async def api_analyze(request):
    params, err_resp = await _parse_analyze_form(request)
    if err_resp:
        return err_resp
    assert params is not None

    try:
        payload = _process_and_store(**params, is_demo=False)
    except Exception as exc:
        return JSONResponse({"error": f"Gagal menyusun laporan: {exc}"}, status_code=500)

    if not payload:
        return JSONResponse({"error": "Berkas yang diunggah kosong, terenkripsi, atau tidak memiliki konten scan yang valid."}, status_code=400)

    user = getattr(request.state, "user", {})
    _get_db().log_audit(user.get("username", "system"), user.get("role", ""), "ANALYZE_BATCH", payload["batch_id"], _client_ip(request))
    return JSONResponse(payload)


async def api_analyze_async(request):
    params, err_resp = await _parse_analyze_form(request)
    if err_resp:
        return err_resp
    assert params is not None

    job_id = uuid.uuid4().hex[:12]
    user = getattr(request.state, "user", {})
    username = user.get("username", "system")
    role = user.get("role", "")
    ip = _client_ip(request)
    db = _get_db()
    db.create_job(job_id, progress="Memulai analisis...")

    def _worker():
        try:
            db.update_job(job_id, "running", "Mem-parsing & menyusun DOCX/PDF...")
            payload = _process_and_store(**params, is_demo=False)
            if not payload:
                db.update_job(job_id, "failed", "Gagal", error="Berkas scan kosong atau tidak valid.")
                return
            db.log_audit(username, role, "ANALYZE_ASYNC_OK", payload["batch_id"], ip)
            db.update_job(job_id, "completed", "Selesai", result=payload)
        except Exception as exc:
            db.update_job(job_id, "failed", "Error", error=str(exc))

    _JOB_EXECUTOR.submit(_worker)
    return JSONResponse({"job_id": job_id, "status": "running"}, status_code=202)


async def api_job_status(request):
    jid = request.path_params["job_id"]
    job = _get_db().get_job(jid)
    if not job:
        return JSONResponse({"error": "Job tidak ditemukan."}, status_code=404)
    return JSONResponse(job)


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
        payload = _process_and_store(demo_files, is_demo=True)
        return JSONResponse(payload)
    except Exception as exc:
        return JSONResponse({"error": f"Simulasi gagal: {exc}"}, status_code=500)


async def api_attach_poc(request):
    raw_id = request.path_params["batch_id"]
    bdir = _resolve_batch_dir(raw_id)
    if not bdir:
        return JSONResponse({"error": "ID batch tidak valid."}, status_code=400)
    if not os.path.isdir(bdir):
        return JSONResponse({"error": "Batch tidak ditemukan."}, status_code=404)

    state = _load_batch_state(bdir)
    if not state:
        return JSONResponse({"error": "State batch tidak tersedia untuk re-render PoC."}, status_code=400)
    auditor, scans, logo_image = state

    try:
        form = await request.form(max_files=10, max_part_size=MAX_POC_IMAGE_BYTES)
    except Exception as exc:
        return JSONResponse({"error": f"Upload PoC tidak valid: {exc}"}, status_code=400)

    up = form.get("image")
    if not up:
        return JSONResponse({"error": "Berkas gambar tidak ditemukan."}, status_code=400)
    raw = await up.read()
    fname = getattr(up, "filename", "poc.png") or "poc.png"
    target_name = str(form.get("target") or "").strip()
    caption = str(form.get("caption") or "").strip()
    slot_raw = str(form.get("finding_index") or "1").strip()
    slot_idx = int(slot_raw) if slot_raw.isdigit() and int(slot_raw) > 0 else 1

    poc_img = make_poc_image(raw, fname, caption=caption, target=target_name, finding_index=slot_idx)
    if not poc_img:
        return JSONResponse({"error": "Format gambar tidak valid atau melebihi 10 MB (gunakan PNG/JPG/WEBP)."}, status_code=400)

    matched_sc = None
    for idx, sc in enumerate(scans, 1):
        if not target_name or sc.target.lower() == target_name.lower():
            sc.poc_images = [p for p in sc.poc_images if p.finding_index != slot_idx]
            sc.poc_images.append(poc_img)
            sc.raw_stats["poc_images"] = len(sc.poc_images)
            generate_target_reports(sc, bdir, index_num=idx, auditor_name=auditor, logo_image=logo_image)
            matched_sc = sc
            break

    if not matched_sc:
        return JSONResponse({"error": "Target tidak ditemukan dalam batch."}, status_code=404)

    _save_batch_state(bdir, scans, auditor, logo_image=logo_image)
    disk_files = sorted(f for f in os.listdir(bdir) if f.endswith((".docx", ".pdf")))
    total_bytes = sum(os.path.getsize(os.path.join(bdir, f)) for f in disk_files)
    _get_db().update_batch_files(raw_id, disk_files, total_bytes, poc_count=sum(len(s.poc_images) for s in scans))

    user = getattr(request.state, "user", {})
    _get_db().log_audit(user.get("username", "system"), user.get("role", ""), "ATTACH_POC", f"{raw_id}:{matched_sc.target}#4.{slot_idx}", _client_ip(request))
    return JSONResponse({"ok": True, "batch_id": raw_id, "target": matched_sc.target, "poc_count": len(matched_sc.poc_images)})


async def api_rerender_batch(request):
    """Re-render DOCX & PDF for a batch applying SQLite status/severity overrides & FALSE_POSITIVE suppressions."""
    raw_id = request.path_params["batch_id"]
    bdir = _resolve_batch_dir(raw_id)
    if not bdir:
        return JSONResponse({"error": "ID batch tidak valid."}, status_code=400)
    if not os.path.isdir(bdir):
        return JSONResponse({"error": "Batch tidak ditemukan."}, status_code=404)

    state = _load_batch_state(bdir)
    if not state:
        return JSONResponse({"error": "State batch tidak ditemukan."}, status_code=400)
    auditor, scans, logo_image = state
    db = _get_db()
    db_findings = db.list_findings(batch_id=raw_id, limit=2000)
    by_key = {(f["target"], f["title"]): f for f in db_findings}

    for idx, sc in enumerate(scans, 1):
        new_findings: list[Finding] = []
        suppressed = 0
        for f in sc.findings:
            rec = by_key.get((sc.target, f.title))
            if rec:
                if rec["status"] == "FALSE_POSITIVE":
                    suppressed += 1
                    continue
                if rec["severity"] in VALID_SEVERITIES:
                    f.severity = rec["severity"]
            new_findings.append(f)
        sc.findings = new_findings
        sc.suppressed_count += suppressed
        sc.raw_stats["suppressed"] = sc.suppressed_count
        generate_target_reports(sc, bdir, index_num=idx, auditor_name=auditor, logo_image=logo_image)

    if len(scans) > 1:
        generate_master_summary_reports(scans, bdir, auditor_name=auditor, logo_image=logo_image)

    _save_batch_state(bdir, scans, auditor, logo_image=logo_image)
    disk_files = sorted(f for f in os.listdir(bdir) if f.endswith((".docx", ".pdf")))
    total_bytes = sum(os.path.getsize(os.path.join(bdir, f)) for f in disk_files)
    db.refresh_batch_metrics(raw_id, scans, disk_files, total_bytes)

    user = getattr(request.state, "user", {})
    db.log_audit(user.get("username", "system"), user.get("role", ""), "RERENDER_BATCH", raw_id, _client_ip(request))
    return JSONResponse({"ok": True, "batch_id": raw_id, "targets_rerendered": len(scans)})


def _csv_safe(val: Any) -> str:
    s = str(val if val is not None else "")
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


async def api_export_batch(request):
    raw_id = request.path_params["batch_id"]
    bdir = _resolve_batch_dir(raw_id)
    if not bdir:
        return JSONResponse({"error": "ID batch tidak valid."}, status_code=400)
    if not os.path.isdir(bdir):
        return JSONResponse({"error": "Batch tidak ditemukan."}, status_code=404)

    fmt = str(request.query_params.get("format") or "json").lower()
    db = _get_db()
    if fmt == "html":
        state = _load_batch_state(bdir)
        if not state:
            return JSONResponse({"error": "State batch tidak tersedia untuk ekspor HTML."}, status_code=400)
        auditor, scans, _ = state
        html_doc = generate_interactive_html_report(scans, raw_id, auditor_name=auditor)
        return Response(
            html_doc.encode("utf-8"),
            media_type="text/html; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{raw_id}_Interactive_Report.html"'},
        )

    findings = db.list_findings(batch_id=raw_id, limit=2000)
    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["ID", "Target", "Severity", "Status", "Regression", "OWASP", "Title", "CWE", "CVSS", "Location", "Mitigation", "Notes"])
        for f in findings:
            writer.writerow([
                f["id"], _csv_safe(f["target"]), _csv_safe(f["severity"]), _csv_safe(f["status"]),
                "YES" if f["is_regression"] else "NO",
                _csv_safe(f.get("owasp", "")), _csv_safe(f["title"]), _csv_safe(f["cwe"]), _csv_safe(f["cvss"]),
                _csv_safe(f["loc"]), _csv_safe(f["mitigation"]), _csv_safe(f["notes"]),
            ])
        return Response(
            buf.getvalue().encode("utf-8-sig"),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{raw_id}_findings.csv"'},
        )
    batch_meta = db.get_batch(raw_id) or {"batch_id": raw_id}
    return Response(
        json.dumps({"batch": batch_meta, "findings": findings}, ensure_ascii=False, indent=2).encode("utf-8"),
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{raw_id}_findings.json"'},
    )


async def api_compare_batches(request):
    base_id = str(request.query_params.get("base") or "").strip()
    head_id = str(request.query_params.get("head") or "").strip()
    if not _resolve_batch_dir(base_id) or not _resolve_batch_dir(head_id):
        return JSONResponse({"error": "ID batch perbandingan tidak valid."}, status_code=400)
    diff = _get_db().compare_batches(base_id, head_id)
    if not diff:
        return JSONResponse({"error": "Salah satu batch tidak ditemukan di SQLite."}, status_code=404)
    return JSONResponse(diff)


async def api_compare_report(request):
    base_id = str(request.query_params.get("base") or "").strip()
    head_id = str(request.query_params.get("head") or "").strip()
    fmt = str(request.query_params.get("format") or "pdf").lower()
    head_dir = _resolve_batch_dir(head_id)
    if not _resolve_batch_dir(base_id) or not head_dir:
        return JSONResponse({"error": "ID batch tidak valid."}, status_code=400)
    diff = _get_db().compare_batches(base_id, head_id)
    if not diff:
        return JSONResponse({"error": "Batch tidak ditemukan."}, status_code=404)
    user = getattr(request.state, "user", {})
    auditor = user.get("username") or "Senior Security Auditor"
    docx_p, pdf_p = generate_retest_comparison_reports(diff, head_dir, auditor_name=auditor)
    target_path = docx_p if fmt == "docx" else pdf_p
    return FileResponse(target_path, filename=os.path.basename(target_path))


async def api_history(request):
    db = _get_db()
    db.sync_disk_batches(OUTPUT_BASE, lambda n: _resolve_batch_dir(n) is not None)
    try:
        ret_days = int(os.environ.get("VA_RETENTION_DAYS", "0") or 0)
    except ValueError:
        ret_days = 0
    if ret_days > 0:
        db.prune_old_batches(ret_days, _resolve_batch_dir)
    return JSONResponse({"batches": db.list_batches(limit=25)})


async def api_admin_prune(request):
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        days = int(body.get("days") if body.get("days") is not None else os.environ.get("VA_RETENTION_DAYS", "90"))
    except ValueError:
        return JSONResponse({"error": "Parameter days harus berupa angka."}, status_code=400)
    if days <= 0:
        return JSONResponse({"error": "Parameter days harus > 0."}, status_code=400)
    db = _get_db()
    pruned = db.prune_old_batches(days, _resolve_batch_dir)
    user = getattr(request.state, "user", {})
    db.log_audit(user.get("username", "admin"), user.get("role", "admin"), "PRUNE_BATCHES", f"days={days}, count={len(pruned)}", _client_ip(request))
    return JSONResponse({"pruned": pruned, "count": len(pruned)})


async def delete_history(request):
    raw_id = request.path_params["batch_id"]
    bdir = _resolve_batch_dir(raw_id)
    if not bdir:
        return JSONResponse({"error": "ID batch tidak valid."}, status_code=400)
    db = _get_db()
    existed_disk = os.path.isdir(bdir)
    existed_db = db.delete_batch(raw_id)
    if existed_disk:
        shutil.rmtree(bdir, ignore_errors=True)
    if existed_disk or existed_db:
        user = getattr(request.state, "user", {})
        db.log_audit(user.get("username", "system"), user.get("role", ""), "DELETE_BATCH", raw_id, _client_ip(request))
        return JSONResponse({"deleted": raw_id})
    return JSONResponse({"error": "Batch tidak ditemukan"}, status_code=404)


async def api_findings(request):
    rows = _get_db().list_findings(
        batch_id=request.query_params.get("batch_id") or None,
        target=request.query_params.get("target") or None,
        status=request.query_params.get("status") or None,
        severity=request.query_params.get("severity") or None,
        limit=300,
    )
    return JSONResponse({"findings": rows})


async def api_update_finding(request):
    try:
        fid = int(request.path_params["finding_id"])
    except ValueError:
        return JSONResponse({"error": "ID temuan tidak valid."}, status_code=400)
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "JSON tidak valid."}, status_code=400)

    status = body.get("status")
    severity = body.get("severity")
    notes = body.get("notes")
    user = getattr(request.state, "user", {})
    db = _get_db()
    try:
        updated = db.update_finding(
            fid,
            status=str(status) if status is not None else None,
            severity=str(severity) if severity is not None else None,
            notes=str(notes) if notes is not None else None,
            updated_by=user.get("username", "auditor"),
        )
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)

    if not updated:
        return JSONResponse({"error": "Temuan tidak ditemukan."}, status_code=404)
    db.log_audit(user.get("username", "system"), user.get("role", ""), "UPDATE_FINDING", f"#{fid} -> {updated['status']}/{updated['severity']}", _client_ip(request))
    return JSONResponse({"finding": updated})


async def api_trends(request):
    target = request.query_params.get("target") or None
    return JSONResponse(_get_db().get_trends(target=target))


async def api_llm_test(request):
    try:
        body = await request.json()
    except Exception:
        body = {}
    return JSONResponse(test_llm_connection(body))


async def api_webhook_test(request):
    try:
        body = await request.json()
    except Exception:
        body = {}
    return JSONResponse(send_webhook_message("🛡️ VA-GUARDIAN v1.0: Tes koneksi webhook berhasil!", body))


async def api_users_list(request):
    return JSONResponse({"users": _get_db().list_users()})


async def api_users_create(request):
    try:
        body = await request.json()
        u = _get_db().create_or_update_user(
            str(body.get("username") or ""),
            str(body.get("password") or ""),
            role=str(body.get("role") or "auditor"),
            display_name=str(body.get("display_name") or ""),
        )
        user = getattr(request.state, "user", {})
        _get_db().log_audit(user.get("username", "admin"), user.get("role", "admin"), "UPSERT_USER", f"{u['username']} ({u['role']})", _client_ip(request))
        return JSONResponse({"user": u})
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)


async def api_users_delete(request):
    uname = request.path_params["username"]
    actor = getattr(request.state, "user", {})
    if uname == actor.get("username"):
        return JSONResponse({"error": "Tidak dapat menghapus akun yang sedang aktif."}, status_code=400)
    if _get_db().delete_user(uname):
        _get_db().log_audit(actor.get("username", "admin"), actor.get("role", "admin"), "DELETE_USER", uname, _client_ip(request))
        return JSONResponse({"deleted": uname})
    return JSONResponse({"error": "Pengguna tidak ditemukan."}, status_code=404)


async def api_audit_logs(request):
    return JSONResponse({"logs": _get_db().list_audit_logs()})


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
    Route("/login", login_page, methods=["GET"]),
    Route("/health", healthcheck, methods=["GET"]),
    Route("/api/config", api_config, methods=["GET"]),
    Route("/api/auth/login", api_auth_login, methods=["POST"]),
    Route("/api/auth/logout", api_auth_logout, methods=["POST"]),
    Route("/api/auth/me", api_auth_me, methods=["GET"]),
    Route("/api/analyze", api_analyze, methods=["POST"]),
    Route("/api/analyze-async", api_analyze_async, methods=["POST"]),
    Route("/api/jobs/{job_id}", api_job_status, methods=["GET"]),
    Route("/api/demo", api_demo, methods=["POST"]),
    Route("/api/batches/{batch_id}/poc", api_attach_poc, methods=["POST"]),
    Route("/api/batches/{batch_id}/rerender", api_rerender_batch, methods=["POST"]),
    Route("/api/batches/{batch_id}/export", api_export_batch, methods=["GET"]),
    Route("/api/compare", api_compare_batches, methods=["GET"]),
    Route("/api/compare/report", api_compare_report, methods=["GET"]),
    Route("/api/history", api_history, methods=["GET"]),
    Route("/api/history/{batch_id}", delete_history, methods=["DELETE"]),
    Route("/api/findings", api_findings, methods=["GET"]),
    Route("/api/findings/{finding_id}", api_update_finding, methods=["PATCH"]),
    Route("/api/trends", api_trends, methods=["GET"]),
    Route("/api/llm/test", api_llm_test, methods=["POST"]),
    Route("/api/webhook/test", api_webhook_test, methods=["POST"]),
    Route("/api/users", api_users_list, methods=["GET"]),
    Route("/api/users", api_users_create, methods=["POST"]),
    Route("/api/users/{username}", api_users_delete, methods=["DELETE"]),
    Route("/api/audit-logs", api_audit_logs, methods=["GET"]),
    Route("/api/admin/prune", api_admin_prune, methods=["POST"]),
    Route("/download/{batch_id}/{filename}", download_file, methods=["GET"]),
    Route("/view/{batch_id}/{filename}", view_file, methods=["GET"]),
    Route("/download-zip/{batch_id}", download_zip, methods=["GET"]),
]

app = Starlette(routes=routes)
app.add_middleware(AuthAndCsrfMiddleware)
app.add_middleware(SecurityHeadersMiddleware)


if __name__ == "__main__":
    host = os.environ.get("VA_HOST", "0.0.0.0")
    port = int(os.environ.get("VA_PORT", "8899"))
    auth_mode = "RBAC + CSRF" if _is_rbac_enabled() else ("AKTIF (Basic Auth)" if (os.environ.get("VA_ADMIN_USER") and os.environ.get("VA_ADMIN_PASS")) else "TERBUKA (Lokal/LAN)")
    print(ASCII_BANNER)
    print(f"🚀 Dashboard Web v{APP_VERSION} aktif di http://127.0.0.1:{port} (bind {host}) | Auth: {auth_mode}\n")
    uvicorn.run(app, host=host, port=port, log_level="info")
