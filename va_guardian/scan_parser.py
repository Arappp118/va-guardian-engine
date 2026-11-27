#!/usr/bin/env python3
"""
Security Scan Artifact Parser & Findings Intelligence Engine.
Parses security reconnaissance and vulnerability scan artifacts
(Nuclei results, SecretFinder, Httpx/Subdomains, Sensitive 200/403 endpoints,
Parameters, JS files, js-saved/, Wayback/Katana/Gau URLs) into structured VA findings.
"""

from __future__ import annotations

import io
import json
import os
import re
import zipfile
import zlib
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, urlparse

ANSI_ESCAPE_RE = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")
CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
URL_RE = re.compile(r"https?://[^\s\"'<>\]\)]+")
DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,24}\b")
VALID_DOMAIN_RE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$"
)

# Extensions and common JS/code property tokens that look like domains in regex matches
NON_DOMAIN_TLDS_OR_EXTS = (
    ".txt", ".json", ".jsonl", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx",
    ".php", ".asp", ".aspx", ".jsp", ".html", ".htm", ".png", ".jpg", ".jpeg",
    ".gif", ".svg", ".webp", ".ico", ".css", ".scss", ".less", ".map", ".min",
    ".log", ".csv", ".xml", ".yml", ".yaml", ".toml", ".ini", ".conf", ".env",
    ".sql", ".bak", ".old", ".zip", ".gz", ".tar", ".rar", ".7z", ".pdf",
    ".docx", ".doc", ".xlsx", ".py", ".go", ".rb", ".sh", ".bat", ".md",
    ".exe", ".dll", ".so", ".woff", ".woff2", ".ttf", ".eot",
)
NON_DOMAIN_CODE_IDENTIFIERS = {
    "console.log", "console.error", "console.warn", "console.info",
    "window.location", "window.top", "window.self", "window.open",
    "document.cookie", "document.domain", "document.location", "document.write",
    "process.env", "object.keys", "object.values", "object.entries",
    "math.floor", "math.random", "math.round", "date.now", "json.parse",
    "json.stringify", "array.from", "promise.all", "navigator.useragent",
    "localstorage.getitem", "sessionstorage.getitem", "localhost.localdomain",
}
NON_DOMAIN_JS_PREFIXES = (
    "window.", "document.", "console.", "navigator.", "location.", "history.",
    "process.", "module.", "exports.", "object.", "array.", "string.",
    "number.", "boolean.", "math.", "date.", "json.", "promise.",
    "localstorage.", "sessionstorage.", "this.", "self.", "parent.",
)
NON_DOMAIN_JS_SUFFIXES = (
    ".href", ".src", ".value", ".length", ".name", ".type", ".style",
    ".target", ".body", ".head", ".data", ".status", ".headers", ".params",
    ".query", ".hash", ".hostname", ".pathname", ".protocol", ".origin",
    ".search", ".prototype", ".constructor", ".tostring", ".valueof",
)

MAX_ZIP_FILES = 2000
MAX_ZIP_MEMBER_BYTES = 50 * 1024 * 1024
MAX_ZIP_TOTAL_BYTES = 150 * 1024 * 1024

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
DEFAULT_CVSS = {
    "CRITICAL": "9.8 (CRITICAL)",
    "HIGH": "7.5 (HIGH)",
    "MEDIUM": "5.3 (MEDIUM)",
    "LOW": "3.1 (LOW)",
    "INFO": "0.0 (INFORMATIONAL)",
}


def strip_ansi(text: str) -> str:
    return CONTROL_CHARS_RE.sub("", ANSI_ESCAPE_RE.sub("", text))


def decode_text_bytes(raw_bytes: bytes) -> str:
    """Decode uploaded text bytes safely (handles UTF-8 BOM, UTF-16LE/BE, strips ANSI/control chars)."""
    if not raw_bytes:
        return ""
    if raw_bytes.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = raw_bytes.decode("utf-16", errors="replace")
    elif raw_bytes.startswith(b"\xef\xbb\xbf"):
        text = raw_bytes.decode("utf-8-sig", errors="replace")
    elif raw_bytes[:200].count(b"\x00") > max(10, len(raw_bytes[:200]) // 4):
        try:
            text = raw_bytes.decode("utf-16-le", errors="replace")
        except Exception:
            text = raw_bytes.decode("utf-8", errors="replace")
    else:
        text = raw_bytes.decode("utf-8", errors="replace")
    return strip_ansi(text)


def is_plausible_domain(candidate: str) -> bool:
    d = candidate.strip().lower().rstrip(".")
    if not d or len(d) > 253:
        return False
    if d in NON_DOMAIN_CODE_IDENTIFIERS:
        return False
    if d.startswith(NON_DOMAIN_JS_PREFIXES) or d.endswith(NON_DOMAIN_JS_SUFFIXES):
        return False
    if d.endswith(NON_DOMAIN_TLDS_OR_EXTS):
        return False
    if not VALID_DOMAIN_RE.fullmatch(d):
        return False
    if d.startswith("127.") or d == "localhost":
        return False
    return True


def _clean_url(url: str) -> str:
    return url.strip().rstrip(".,;\"'")


def infer_instansi_from_domain(domain: str) -> str:
    """Infer Indonesian institution name from .go.id / .ac.id / general domain."""
    d = domain.lower().strip()
    if not d:
        return "Instansi / Organisasi Terkait"
    parts = d.split(".")
    if d.endswith(".go.id") and len(parts) >= 4:
        sub = parts[0].replace("-", " ").upper()
        region = parts[-3]
        if region.endswith("prov"):
            region_clean = f"Pemerintah Provinsi {region[:-4].title()}"
        elif region.endswith("kab"):
            region_clean = f"Pemerintah Kabupaten {region[:-3].title()}"
        elif region.endswith("kota"):
            region_clean = f"Pemerintah Kota {region[:-4].title()}"
        else:
            region_clean = region.title()
        return f"Unit / Instansi {sub} — {region_clean}"
    if d.endswith(".ac.id") and len(parts) >= 3:
        return f"Institusi Akademik ({parts[-3].upper()})"
    return f"Pengelola Sistem {d}"


@dataclass
class Finding:
    title: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    cwe: str
    cvss: str
    loc: str
    desc: str
    impact: str
    mitigation: str
    evidence: str = ""
    source_file: str = ""
    category: str = "Vulnerability"
    poc_clue: str = ""


@dataclass
class TargetScanResult:
    target: str
    instansi: str = ""
    app_name: str = ""
    subdomains: list[str] = field(default_factory=list)
    active_hosts: list[str] = field(default_factory=list)
    urls_crawled: list[str] = field(default_factory=list)
    params: list[str] = field(default_factory=list)
    js_files: list[str] = field(default_factory=list)
    sens_200: list[str] = field(default_factory=list)
    sens_403: list[str] = field(default_factory=list)
    secrets: list[dict[str, str]] = field(default_factory=list)
    nuclei_raw: list[dict[str, Any]] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    files_processed: list[str] = field(default_factory=list)
    raw_stats: dict[str, int] = field(default_factory=dict)

    def overall_risk(self) -> tuple[str, str, str]:
        sevs = {f.severity for f in self.findings}
        if "CRITICAL" in sevs:
            return (
                "CRITICAL (RISIKO SANGAT TINGGI)",
                "danger",
                "Sistem memiliki temuan berstatus CRITICAL yang membutuhkan penanganan darurat segera (Immediate Remediation), seperti kerentanan CVE kritis, RCE/SQLi terverifikasi, kebocoran kredensial/berkas sensitif terbuka, atau indikasi pengambilalihan subdomain.",
            )
        if "HIGH" in sevs:
            return (
                "HIGH (RISIKO TINGGI)",
                "danger",
                "Sistem memiliki temuan berisiko tinggi (HIGH) berupa kelemahan konfigurasi keamanan, kebocoran token/rahasia pada aset JavaScript, atau endpoint berparameter yang rentan dieksploitasi.",
            )
        if "MEDIUM" in sevs:
            return (
                "MEDIUM (RISIKO MENENGAH)",
                "warning",
                "Sistem memiliki beberapa celah keamanan berisiko menengah (MEDIUM), termasuk kekurangan HTTP Security Headers, eksposur informasi teknis, atau endpoint sensitif yang perlu diperketat.",
            )
        if "LOW" in sevs:
            return (
                "LOW (RISIKO RENDAH)",
                "info",
                "Secara umum permukaan serangan sistem terkendali, namun terdapat temuan berisiko rendah / pengerasan sistem (hardening) yang direkomendasikan untuk ditindaklanjuti.",
            )
        return (
            "INFORMATIONAL (PEMETAAN ASET)",
            "success",
            "Pemindaian tidak mendeteksi kerentanan eksplisit berisiko tinggi pada berkas yang diunggah; laporan merangkum pemetaan permukaan serangan (attack surface) dan rekomendasi pengerasan preventif.",
        )


# ==============================================================================
# KNOWLEDGE BASE FOR NUCLEI / SECRETFINDER / SENSITIVE PATHS / PARAMS / JS
# ==============================================================================

NUCLEI_RULES: list[tuple[re.Pattern, dict[str, str]]] = [
    (
        re.compile(r"sql|sqli", re.I),
        {
            "cwe": "CWE-89: Improper Neutralization of Special Elements used in an SQL Command",
            "impact": "Penyerang dapat membaca, memodifikasi, atau menghapus isi basis data secara tidak sah serta berpotensi mengambil alih hak akses administrator.",
            "mitigation": "Terapkan Prepared Statements / Parameterized Queries pada seluruh query database dan aktifkan validasi tipe input ketat.",
            "category": "Injection (SQLi)",
        },
    ),
    (
        re.compile(r"xss|cross-site", re.I),
        {
            "cwe": "CWE-79: Improper Neutralization of Input During Web Page Generation",
            "impact": "Penyerang dapat menyisipkan skrip berbahaya pada browser korban untuk mencuri token sesi, memanipulasi tampilan, atau melakukan aksi atas nama pengguna.",
            "mitigation": "Terapkan context-aware output encoding (htmlspecialchars/esc), Content-Security-Policy (CSP), serta flag HttpOnly pada cookie sesi.",
            "category": "Cross-Site Scripting (XSS)",
        },
    ),
    (
        re.compile(r"rce|command-injection|eval|webshell|exec", re.I),
        {
            "cwe": "CWE-94 / CWE-78: Improper Control of Generation of Code / OS Command Injection",
            "impact": "Penyerang dapat mengeksekusi perintah sistem operasi secara jarak jauh (Remote Code Execution) dan menguasai server sepenuhnya.",
            "mitigation": "Nonaktifkan fungsi eksekusi shell dinamis, lakukan isolasi proses, perbarui komponen terdampak ke versi teraman, dan audit integritas file server.",
            "category": "Remote Code Execution",
        },
    ),
    (
        re.compile(r"lfi|path-traversal|traversal|file-read", re.I),
        {
            "cwe": "CWE-22: Improper Limitation of a Pathname to a Restricted Directory",
            "impact": "Penyerang dapat membaca file konfigurasi sensitif sistem seperti /etc/passwd, .env, atau source code aplikasi.",
            "mitigation": "Gunakan whitelist jalur/nama berkas yang diizinkan, normalisasi path, dan blokir karakter traversal (../).",
            "category": "Path Traversal / LFI",
        },
    ),
    (
        re.compile(r"ssrf", re.I),
        {
            "cwe": "CWE-918: Server-Side Request Forgery (SSRF)",
            "impact": "Penyerang dapat memaksa server melakukan request ke layanan internal atau metadata cloud (169.254.169.254).",
            "mitigation": "Validasi URL tujuan dengan allowlist domain/IP dan blokir akses ke rentang IP privat/loopback/link-local.",
            "category": "Server-Side Request Forgery",
        },
    ),
    (
        re.compile(r"takeover|subdomain", re.I),
        {
            "cwe": "CWE-284 / CWE-350: Improper Access Control (Subdomain Takeover)",
            "impact": "Subdomain instansi yang mengarah ke layanan eksternal tidak terpakai (dangling DNS) dapat diklaim pihak luar untuk phishing resmi atau pencurian cookie.",
            "mitigation": "Hapus record DNS (CNAME/A) yang tidak lagi terhubung ke layanan aktif atau klaim kembali resource pada penyedia layanan terkait.",
            "category": "Subdomain Takeover",
        },
    ),
    (
        re.compile(r"\.env|dotenv|git|config|backup|sql-dump|db-dump|exposure|disclosure|phpinfo|htaccess|ds-store|log", re.I),
        {
            "cwe": "CWE-200 / CWE-532: Exposure of Sensitive Information to an Unauthorized Actor",
            "impact": "Berkas konfigurasi, metadata repositori, log, atau salinan database dapat diakses publik dan mengungkap kredensial serta arsitektur internal.",
            "mitigation": "Hapus berkas sensitif dari webroot, blokir akses dotfile/backup pada konfigurasi web server (Nginx/Apache), dan lakukan rotasi kredensial yang sempat terekspos.",
            "category": "Sensitive File & Config Exposure",
        },
    ),
    (
        re.compile(r"token|secret|api-key|credential|password|jwt|aws|firebase|telegram|slack", re.I),
        {
            "cwe": "CWE-798: Use of Hard-coded Credentials",
            "impact": "Kunci API, token layanan pihak ketiga, atau rahasia autentikasi yang bocor memungkinkan penyalahgunaan kuota, akses API internal, dan kebocoran data.",
            "mitigation": "Cabut (revoke) dan rotasi seluruh token/API key yang terdeteksi, lalu pindahkan penyimpanan rahasia ke server-side environment variables.",
            "category": "Secrets & Credential Leakage",
        },
    ),
    (
        re.compile(r"panel|admin|login|dashboard|phpmyadmin|wp-login", re.I),
        {
            "cwe": "CWE-284: Improper Access Control (Exposed Management Interface)",
            "impact": "Panel administratif yang terbuka langsung ke internet meningkatkan risiko serangan brute-force, credential stuffing, maupun eksploitasi celah admin.",
            "mitigation": "Batasi akses panel administrasi melalui VPN/IP Allowlist, aktifkan Multi-Factor Authentication (MFA), serta terapkan rate limiting.",
            "category": "Exposed Admin / Service Panel",
        },
    ),
    (
        re.compile(r"ssl|tls|cert|cipher|deprecated", re.I),
        {
            "cwe": "CWE-326 / CWE-295: Inadequate Encryption Strength / TLS Misconfiguration",
            "impact": "Konfigurasi SSL/TLS lemah atau sertifikat kedaluwarsa membuka peluang serangan Man-in-the-Middle (MitM) dan penyadapan trafik.",
            "mitigation": "Perbarui sertifikat SSL/TLS valid, nonaktifkan protokol TLS 1.0/1.1 dan cipher lemah, serta aktifkan HSTS.",
            "category": "Transport Security / TLS",
        },
    ),
    (
        re.compile(r"header|cors|csp|hsts|clickjack|x-frame|missing-", re.I),
        {
            "cwe": "CWE-693: Protection Mechanism Failure (Security Headers Misconfiguration)",
            "impact": "Ketiadaan header keamanan HTTP atau konfigurasi CORS longgar memperbesar dampak serangan XSS, Clickjacking, dan MIME-sniffing.",
            "mitigation": "Terapkan header keamanan standar (Strict-Transport-Security, Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Referrer-Policy) dan perketat Access-Control-Allow-Origin.",
            "category": "Security Misconfiguration",
        },
    ),
    (
        re.compile(r"cve-\d{4}-\d+", re.I),
        {
            "cwe": "CWE-1395 / Known Vulnerable Component (CVE)",
            "impact": "Komponen perangkat lunak atau framework mengandung kerentanan terpublikasi (CVE) yang berisiko dieksploitasi secara otomatis oleh penyerang.",
            "mitigation": "Segera lakukan pembaruan (patching) perangkat lunak/CMS/framework ke versi rilis aman terbaru sesuai advisori resmi CVE terkait.",
            "category": "Known CVE Vulnerability",
        },
    ),
]

HIGH_RISK_SENSITIVE_PATTERNS = [
    (re.compile(r"(\.env|\.git/|wp-config|config\.php|database\.php|\.sql(\.gz|\.zip)?$|backup|\.bak$|dump)", re.I), "CRITICAL", "Eksposur Berkas Konfigurasi / Cadangan Database Sensitif (HTTP 200)"),
    (re.compile(r"(phpinfo|info\.php|server-status|actuator|swagger|api-docs|graphql|debug|telescope|horizon)", re.I), "HIGH", "Eksposur Endpoint Diagnostik / Dokumentasi API Internal (HTTP 200)"),
    (re.compile(r"(admin|login|cpanel|phpmyadmin|webmail|manager|dashboard|console)", re.I), "MEDIUM", "Eksposur Halaman Panel Administrasi / Manajemen Sistem (HTTP 200)"),
]

RISKY_PARAM_GROUPS = {
    "SQL Injection / IDOR Candidate": {"id", "uid", "user_id", "pid", "cat", "cid", "item", "page", "no", "kd", "nip", "nik", "kode", "order", "sort", "key"},
    "SSRF / Open Redirect Candidate": {"url", "uri", "link", "next", "redirect", "redir", "return", "returnurl", "dest", "target", "goto", "callback", "feed", "host"},
    "LFI / File Inclusion Candidate": {"file", "path", "dir", "doc", "document", "download", "filename", "img", "image", "view", "template", "include", "folder"},
    "XSS / Template Injection Candidate": {"q", "s", "search", "keyword", "query", "msg", "message", "error", "name", "title", "comment", "lang"},
    "RCE / Command Execution Candidate": {"cmd", "exec", "command", "run", "ping", "shell", "code", "eval"},
}

JS_SECRET_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("Google / Firebase API Key", re.compile(r"AIza[0-9A-Za-z\-_]{35}")),
    ("Telegram Bot Token", re.compile(r"\b\d{8,10}:[0-9A-Za-z_-]{35}\b")),
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("JSON Web Token (JWT)", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("GitHub Personal Access Token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b")),
    ("Private Key Material", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("Hardcoded Secret / Bearer Assignment", re.compile(r"(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)\s*[:=]\s*['\"]([A-Za-z0-9_\-\.]{12,})['\"]", re.I)),
]

SENSITIVE_SUBDOMAIN_RE = re.compile(r"^(?:dev|staging|stage|test|testing|uat|qa|beta|old|backup|db|phpmyadmin|pma|admin|cpanel|webmail|internal|intranet|vpn|git|jenkins|gitlab)[.-]", re.I)

NON_SECRET_METADATA_KEYS = {
    "total", "total secrets found", "secrets found", "status", "error", "warning",
    "info", "elapsed", "time", "duration", "count", "checked", "scanned",
    "date", "user-agent", "content-type", "server", "host", "method",
}
NON_SECRET_VALUES = {"0", "none", "null", "n/a", "false", "completed", "done", "ok", "-"}
SECRET_KEY_HINT_RE = re.compile(r"(secret|token|key|pass|pwd|cred|auth|bearer|jwt|aws|firebase|telegram|slack|stripe|github|private|api)", re.I)


def classify_nuclei(template_id: str, severity: str, tags: list[str] | None = None, cve_id: str | None = None) -> dict[str, str]:
    blob = " ".join([template_id, *(tags or []), cve_id or ""])
    for pattern, meta in NUCLEI_RULES:
        if pattern.search(blob):
            result = dict(meta)
            if cve_id and cve_id.upper() not in result["cwe"]:
                result["cwe"] = f"{cve_id.upper()} ({result['cwe']})"
            return result
    prefix = f"{cve_id.upper()} — " if cve_id else ""
    return {
        "cwe": prefix + "CWE-16 / CWE-200: Security Misconfiguration or Exposure",
        "impact": "Berpotensi mengungkap informasi teknis sistem atau membuka celah eksploitasi lanjutan terhadap layanan target.",
        "mitigation": "Lakukan verifikasi manual pada endpoint terdampak, terapkan pembatasan akses, dan perbarui konfigurasi atau versi layanan terkait.",
        "category": "Nuclei Security Finding",
    }


def parse_nuclei_obj(obj: dict[str, Any], source_file: str, raw_fallback: str = "") -> dict[str, Any] | None:
    if not isinstance(obj, dict):
        return None
    tpl_id = obj.get("template-id") or obj.get("templateID") or obj.get("template")
    if not tpl_id and "info" not in obj:
        return None
    tpl_id = str(tpl_id or "nuclei-finding")
    info = obj.get("info", {}) if isinstance(obj.get("info"), dict) else {}
    name = str(info.get("name") or tpl_id)
    sev = str(info.get("severity") or obj.get("severity") or "info").upper()
    matched = str(obj.get("matched-at") or obj.get("host") or obj.get("url") or obj.get("ip") or "")
    desc = str(info.get("description") or "")
    tags = info.get("tags") or []
    if isinstance(tags, str):
        tags = [t.strip() for t in tags.split(",") if t.strip()]
    classification = info.get("classification") if isinstance(info.get("classification"), dict) else {}
    cwe_id = classification.get("cwe-id")
    if isinstance(cwe_id, list) and cwe_id:
        cwe_id = ", ".join(str(x) for x in cwe_id)
    cvss_score = classification.get("cvss-score")
    cve_id = classification.get("cve-id")
    if isinstance(cve_id, list) and cve_id:
        cve_id = ", ".join(str(x) for x in cve_id)
    extracted = obj.get("extracted-results") or []
    return {
        "template_id": tpl_id,
        "name": name,
        "severity": sev if sev in SEVERITY_ORDER else "INFO",
        "protocol": str(obj.get("type") or "http"),
        "matched": matched,
        "description": desc,
        "tags": tags,
        "cwe_id": str(cwe_id) if cwe_id else "",
        "cve_id": str(cve_id) if cve_id else "",
        "cvss_score": str(cvss_score) if cvss_score else "",
        "extracted": extracted if isinstance(extracted, list) else [str(extracted)],
        "raw": raw_fallback or json.dumps(obj, ensure_ascii=False)[:400],
        "source_file": source_file,
    }


def parse_nuclei_line(line: str, source_file: str) -> dict[str, Any] | None:
    clean = strip_ansi(line).strip()
    if not clean or clean.startswith("#"):
        return None

    # Format 1: Nuclei JSON / JSONL line
    if clean.startswith("{") and clean.endswith("}"):
        try:
            obj = json.loads(clean)
            parsed = parse_nuclei_obj(obj, source_file, clean)
            if parsed:
                return parsed
        except json.JSONDecodeError:
            pass

    # Format 2: Standard Nuclei CLI output: [template-id] [protocol] [severity] url [extra...]
    m = re.match(
        r"^\[([^\]]+)\]\s+\[([^\]]+)\]\s+\[(critical|high|medium|low|info|unknown)\]\s+(\S+)(?:\s+(.*))?$",
        clean,
        re.I,
    )
    if m:
        tpl_id, proto, sev, matched, extra = m.groups()
        sev_up = "INFO" if sev.upper() == "UNKNOWN" else sev.upper()
        cve_match = re.search(r"CVE-\d{4}-\d+", tpl_id, re.I)
        return {
            "template_id": tpl_id.strip(),
            "name": tpl_id.replace("-", " ").replace("_", " ").title(),
            "severity": sev_up,
            "protocol": proto.strip(),
            "matched": matched.strip(),
            "description": "",
            "tags": [],
            "cwe_id": "",
            "cve_id": cve_match.group(0).upper() if cve_match else "",
            "cvss_score": "",
            "extracted": [extra.strip()] if extra else [],
            "raw": clean,
            "source_file": source_file,
        }

    # Format 3: [tpl] [sev] url
    m2 = re.match(
        r"^\[([^\]]+)\]\s+\[(critical|high|medium|low|info)\]\s+(\S+)(?:\s+(.*))?$",
        clean,
        re.I,
    )
    if m2:
        tpl_id, sev, matched, extra = m2.groups()
        cve_match = re.search(r"CVE-\d{4}-\d+", tpl_id, re.I)
        return {
            "template_id": tpl_id.strip(),
            "name": tpl_id.replace("-", " ").replace("_", " ").title(),
            "severity": sev.upper(),
            "protocol": "http",
            "matched": matched.strip(),
            "description": "",
            "tags": [],
            "cwe_id": "",
            "cve_id": cve_match.group(0).upper() if cve_match else "",
            "cvss_score": "",
            "extracted": [extra.strip()] if extra else [],
            "raw": clean,
            "source_file": source_file,
        }

    return None


def parse_secretfinder_lines(lines: list[str], source_file: str) -> list[dict[str, str]]:
    """Parse SecretFinder output (URL + '[ + ]' / '->' / 'possible_Creds' / regex hits)."""
    secrets: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    current_url = ""

    for raw in lines:
        line = strip_ansi(raw).strip()
        if not line:
            continue
        if re.match(r"^\[\s*\+\s*\]\s*URL\s*:", line, re.I) or line.lower().startswith("url:"):
            current_url = line.split(":", 1)[1].strip()
            continue
        url_m = URL_RE.search(line)
        if line.startswith("http") and "->" not in line and " " not in line:
            current_url = _clean_url(line)
            continue

        # Handle "[ + ] google_api -> AIza..." and "possible_Creds -> ..."
        m = re.match(r"^(?:\[\s*\+\s*\]\s*)?([A-Za-z0-9_ \-]+?)\s*(->|:)\s*(.+)$", line)
        if m:
            stype, sep, val = m.group(1).strip(), m.group(2), m.group(3).strip()
            low_type = stype.lower()
            low_val = val.lower()
            if low_type in {"url", "http", "https"}:
                current_url = _clean_url(url_m.group(0)) if url_m else val
                continue
            if low_type in NON_SECRET_METADATA_KEYS or low_val in NON_SECRET_VALUES:
                continue
            # Colon delimiter requires a genuine secret indicator so status/log lines don't false-positive
            if sep == ":":
                has_secret_hint = bool(SECRET_KEY_HINT_RE.search(stype)) or any(
                    pat.search(val) for _, pat in JS_SECRET_PATTERNS
                )
                if not has_secret_hint:
                    continue
            key = (stype, val[:160])
            if key not in seen:
                seen.add(key)
                secrets.append({
                    "type": stype,
                    "value": val[:160],
                    "url": current_url or (_clean_url(url_m.group(0)) if url_m else source_file),
                    "source_file": source_file,
                })
        elif any(kw in line.lower() for kw in ["api_key", "apikey", "secret", "token", "bearer", "aiza", "sk_live", "ghp_", "password", "aws_"]):
            if line.lower().startswith(("total ", "no secrets", "0 secrets")):
                continue
            key = ("Potential Hardcoded Secret / Token", line[:160])
            if key not in seen:
                seen.add(key)
                secrets.append({
                    "type": "Potential Hardcoded Secret / Token",
                    "value": line[:160],
                    "url": current_url or (_clean_url(url_m.group(0)) if url_m else source_file),
                    "source_file": source_file,
                })
    return secrets


def scan_raw_js_for_secrets(content: str, source_file: str) -> list[dict[str, str]]:
    """Scan downloaded .js files (from js-saved/) for hardcoded secrets."""
    secrets: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for stype, pat in JS_SECRET_PATTERNS:
        for m in pat.finditer(content):
            val = m.group(0)[:140]
            key = (stype, val)
            if key not in seen:
                seen.add(key)
                secrets.append({
                    "type": stype,
                    "value": val,
                    "url": source_file,
                    "source_file": os.path.basename(source_file),
                })
    return secrets


def detect_target_from_texts(texts: list[str], fallback_hint: str = "") -> str:
    """Detect primary target domain from file paths or URLs inside scan results."""
    if fallback_hint:
        cleaned = fallback_hint.strip().lower()
        cleaned = re.sub(r"^https?://", "", cleaned).split("/")[0].split(":")[0]
        if is_plausible_domain(cleaned):
            return cleaned

    host_counts: dict[str, int] = defaultdict(int)
    for txt in texts:
        for url in URL_RE.findall(txt[:60000]):
            parsed = urlparse(_clean_url(url))
            h = (parsed.hostname or "").lower()
            if is_plausible_domain(h):
                host_counts[h] += 1

    if not host_counts:
        for txt in texts:
            for dom in DOMAIN_RE.findall(txt[:30000]):
                dl = dom.lower()
                if is_plausible_domain(dl):
                    host_counts[dl] += 1

    if not host_counts:
        return "target-audit.local"

    sorted_hosts = sorted(host_counts.items(), key=lambda x: (-x[1], len(x[0])))
    return sorted_hosts[0][0]


def classify_file_role(filename: str, content: str) -> str:
    """Classify which scan artifact a file represents."""
    norm = filename.replace("\\", "/").lower()
    base = os.path.basename(norm)
    if base.endswith(".js") or "/js-saved/" in "/" + norm:
        return "js_saved"
    if "nuc" in base or "nuclei" in base:
        return "nuclei"
    if "sec_finder" in base or "secretfinder" in base or "secret" in base:
        return "secrets"
    if "200_sens" in base or ("200" in base and "sens" in base):
        return "sens_200"
    if "403_sens" in base or ("403" in base and "sens" in base):
        return "sens_403"
    if "param" in base:
        return "params"
    if base in {"js.txt", "js_urls.txt", "all_js.txt"} or ("js" in base and base.endswith((".txt", ".log"))):
        return "js"
    if "sub" in base and base.endswith((".txt", ".log", ".csv", ".json")):
        return "subdomains"
    if any(k in base for k in ["active", "httpx", "live", "alive"]):
        return "active_hosts"
    if any(k in base for k in ["wayback", "katana", "gau", "all_url", "urls", "crawl"]):
        return "urls"

    sample = strip_ansi(content[:4000])
    if re.search(r"^\[[^\]]+\]\s+\[[^\]]+\]\s+\[(critical|high|medium|low|info|unknown)\]", sample, re.I | re.M):
        return "nuclei"
    if '"template-id"' in sample or '"templateID"' in sample:
        return "nuclei"
    if re.search(r"\[\s*\+\s*\]\s*URL\s*:", sample, re.I) or "possible_Creds" in sample:
        return "secrets"
    lines = [ln.strip() for ln in sample.splitlines() if ln.strip()]
    if lines:
        if all(not ln.startswith("http") and is_plausible_domain(ln.split()[0]) for ln in lines[:10]):
            return "subdomains"
        if any("?" in ln and "=" in ln for ln in lines[:15]):
            return "params"
        if any(ln.startswith("http") for ln in lines[:10]):
            return "active_hosts"
    return "generic"


def build_findings(scan: TargetScanResult) -> list[Finding]:
    """Synthesize deduplicated, expert-grade Indonesian VA findings from parsed scan artifacts."""
    findings: list[Finding] = []

    # 1. Group Nuclei findings by (template_id, severity)
    nuc_groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for item in scan.nuclei_raw:
        nuc_groups[(item["template_id"], item["severity"])].append(item)

    for (tpl_id, sev), items in nuc_groups.items():
        first = items[0]
        meta = classify_nuclei(tpl_id, sev, first.get("tags"), first.get("cve_id"))
        urls = []
        seen_u = set()
        for it in items:
            u = it.get("matched", "")
            if u and u not in seen_u:
                seen_u.add(u)
                urls.append(u)

        loc_str = urls[0] if len(urls) == 1 else f"{urls[0]} (+{len(urls)-1} endpoint lain)" if urls else scan.target
        cvss_str = (
            f"{first['cvss_score']} ({sev})"
            if first.get("cvss_score")
            else DEFAULT_CVSS.get(sev, "5.0 (MEDIUM)")
        )
        cwe_str = first.get("cwe_id") or meta["cwe"]
        if first.get("cve_id") and first["cve_id"] not in cwe_str:
            cwe_str = f"{first['cve_id']} | {cwe_str}"

        extracted_notes = []
        for it in items[:5]:
            if it.get("extracted"):
                extracted_notes.extend(str(x) for x in it["extracted"][:2])
        ev_lines = [f"- {u}" for u in urls[:8]]
        if len(urls) > 8:
            ev_lines.append(f"... dan {len(urls) - 8} target/endpoint tambahan.")
        if extracted_notes:
            ev_lines.append("Ekstrak Data/Matcher: " + "; ".join(extracted_notes[:4]))

        desc = first.get("description") or (
            f"Pemindaian otomatis (modul Nuclei template '{tpl_id}') mendeteksi kondisi kerentanan "
            f"atau eksposur keamanan pada {len(urls) or 1} lokasi target ({', '.join(urls[:3]) or scan.target})."
        )

        findings.append(
            Finding(
                title=f"{first['name']} ({tpl_id})" if first["name"].lower() != tpl_id.lower() else tpl_id,
                severity=sev,
                cwe=cwe_str,
                cvss=cvss_str,
                loc=loc_str,
                desc=desc,
                impact=meta["impact"],
                mitigation=meta["mitigation"],
                evidence="\n".join(ev_lines) or f"- {scan.target}",
                source_file=first.get("source_file", "nuc_*.txt"),
                category=meta["category"],
                poc_clue=f"Tempelkan screenshot hasil verifikasi Nuclei template '{tpl_id}' pada URL {urls[0] if urls else scan.target} (respons HTTP / browser / terminal output).",
            )
        )

    # 2. SecretFinder & js-saved Findings
    if scan.secrets:
        by_type: dict[str, list[dict[str, str]]] = defaultdict(list)
        for s in scan.secrets:
            by_type[s["type"]].append(s)

        for stype, items in by_type.items():
            sev = "CRITICAL" if any(k in stype.lower() for k in ["aws", "private", "password", "db", "secret_key", "stripe", "live"]) else "HIGH"
            sample_urls = list(dict.fromkeys(x["url"] for x in items))
            ev_lines = [f"- [{x['type']}] {x['value']} (Sumber: {x['url']})" for x in items[:6]]
            if len(items) > 6:
                ev_lines.append(f"... serta {len(items) - 6} temuan rahasia sejenis lainnya.")
            findings.append(
                Finding(
                    title=f"Kebocoran Kredensial / Token Sensitif pada Aset JavaScript ({stype})",
                    severity=sev,
                    cwe="CWE-798: Use of Hard-coded Credentials",
                    cvss="8.6 (HIGH)" if sev == "HIGH" else "9.1 (CRITICAL)",
                    loc=", ".join(sample_urls[:3]) + (f" (+{len(sample_urls)-3} berkas)" if len(sample_urls) > 3 else ""),
                    desc=f"Analisis SecretFinder / js-saved menemukan {len(items)} indikasi token, API key, atau kredensial sensitif bertipe '{stype}' yang tertanam pada skrip sisi klien.",
                    impact="Penyerang dapat mengekstrak kunci akses secara pasif dari file JavaScript publik untuk menyalahgunakan integrasi API, membaca data sensitif, atau mengambil alih layanan terkait.",
                    mitigation="Segera cabut dan rotasi kunci/token yang terekspos, lalu pindahkan seluruh kredensial ke backend proxy atau environment variables yang aman.",
                    evidence="\n".join(ev_lines),
                    source_file=items[0].get("source_file", "sec_finder.txt"),
                    category="Secrets & Credential Leakage",
                    poc_clue=f"Tempelkan screenshot potongan kode JavaScript / output SecretFinder yang memperlihatkan token '{stype}' pada {sample_urls[0] if sample_urls else scan.target}.",
                )
            )

    # 3. Sensitive HTTP 200 Endpoints (200_sens.txt)
    if scan.sens_200:
        matched_groups: dict[str, tuple[str, list[str]]] = {}
        unmatched_200: list[str] = []
        for u in scan.sens_200:
            hit = False
            for pat, sev, title in HIGH_RISK_SENSITIVE_PATTERNS:
                if pat.search(u):
                    if title not in matched_groups:
                        matched_groups[title] = (sev, [])
                    matched_groups[title][1].append(u)
                    hit = True
                    break
            if not hit:
                unmatched_200.append(u)

        for title, (sev, urls) in matched_groups.items():
            findings.append(
                Finding(
                    title=title,
                    severity=sev,
                    cwe="CWE-538 / CWE-200: Insertion of Sensitive Information into Externally-Accessible File",
                    cvss=DEFAULT_CVSS[sev],
                    loc=urls[0] + (f" (+{len(urls)-1} path lain)" if len(urls) > 1 else ""),
                    desc=f"Enumerasi path sensitif mendeteksi {len(urls)} endpoint sensitif yang mengembalikan status HTTP 200 OK secara terbuka kepada publik.",
                    impact="Membuka akses langsung terhadap file konfigurasi, backup database, dokumentasi API internal, atau antarmuka manajemen yang seharusnya dibatasi.",
                    mitigation="Hapus berkas cadangan/sensitif dari direktori publik, terapkan aturan deny pada web server, dan batasi akses panel internal dengan VPN/IP Allowlist.",
                    evidence="\n".join(f"- [HTTP 200] {u}" for u in urls[:8]),
                    source_file="200_sens.txt",
                    category="Sensitive Path Exposure",
                    poc_clue=f"Tempelkan screenshot browser atau respons curl HTTP 200 OK saat mengakses {urls[0]}.",
                )
            )

        if unmatched_200:
            findings.append(
                Finding(
                    title="Endpoint Sensitif Terdeteksi Dapat Diakses Publik (HTTP 200)",
                    severity="MEDIUM",
                    cwe="CWE-200: Exposure of Sensitive Information",
                    cvss="5.3 (MEDIUM)",
                    loc=unmatched_200[0] + (f" (+{len(unmatched_200)-1} path)" if len(unmatched_200) > 1 else ""),
                    desc=f"Ditemukan {len(unmatched_200)} URL dari daftar sensitif yang merespons HTTP 200 OK.",
                    impact="Berpotensi mengekspos direktori aplikasi, halaman utilitas, atau informasi struktur backend kepada pihak luar.",
                    mitigation="Evaluasi setiap endpoint dalam daftar 200_sens.txt dan nonaktifkan akses publik untuk endpoint yang tidak diperuntukkan bagi pengguna umum.",
                    evidence="\n".join(f"- [HTTP 200] {u}" for u in unmatched_200[:8]),
                    source_file="200_sens.txt",
                    category="Sensitive Path Exposure",
                    poc_clue=f"Tempelkan screenshot respons HTTP 200 dari endpoint {unmatched_200[0]}.",
                )
            )

    # 4. High-Risk Parameterized URLs (param.txt)
    matched_param_urls = set()
    if scan.params:
        param_hits: dict[str, list[str]] = defaultdict(list)
        for u in scan.params:
            qs = parse_qs(urlparse(u).query)
            keys = {k.lower() for k in qs.keys()}
            for group_name, risky_keys in RISKY_PARAM_GROUPS.items():
                if keys & risky_keys:
                    param_hits[group_name].append(u)
                    matched_param_urls.add(u)

        for group_name, urls in param_hits.items():
            uniq = list(dict.fromkeys(urls))
            sev = "HIGH" if any(k in group_name for k in ["RCE", "SQL Injection", "LFI"]) else "MEDIUM"
            findings.append(
                Finding(
                    title=f"Permukaan Serangan Parameter Berisiko Tinggi: {group_name}",
                    severity=sev,
                    cwe="CWE-20: Improper Input Validation",
                    cvss="7.1 (HIGH)" if sev == "HIGH" else "5.4 (MEDIUM)",
                    loc=uniq[0] + (f" (+{len(uniq)-1} URL berparameter)" if len(uniq) > 1 else ""),
                    desc=f"Pemindaian mengidentifikasi {len(uniq)} endpoint dengan parameter kueri yang secara umum rentan terhadap vektor {group_name.replace(' Candidate', '')}. Diperlukan validasi DAST/manual lanjutan untuk konfirmasi eksploitasi.",
                    impact="Apabila parameter tidak disanitasi dengan benar di backend, penyerang dapat memanipulasi query database, membaca berkas lokal, atau menyisipkan payload skrip berbahaya.",
                    mitigation="Terapkan validasi tipe data ketat (strict allowlist/casting), parameterized queries, serta output encoding pada seluruh endpoint yang menerima parameter pengguna.",
                    evidence="\n".join(f"- {u}" for u in uniq[:8]),
                    source_file="param.txt",
                    category="Attack Surface (Parameters)",
                    poc_clue=f"Tempelkan screenshot hasil pengujian DAST/fuzzing parameter pada endpoint {uniq[0]}.",
                )
            )

        if not matched_param_urls:
            findings.append(
                Finding(
                    title=f"Inventarisasi Endpoint Berparameter ({len(scan.params)} URL Terpetakan)",
                    severity="INFO",
                    cwe="CWE-20: Input Validation Surface",
                    cvss="0.0 (INFORMATIONAL)",
                    loc=scan.params[0] + (f" (+{len(scan.params)-1} URL lain)" if len(scan.params) > 1 else ""),
                    desc=f"Crawler mengekstrak {len(scan.params)} URL berparameter dari proses crawling untuk pengujian injeksi lanjutan.",
                    impact="Setiap parameter masukan berpotensi menjadi titik masuk serangan jika validasi sisi server tidak konsisten.",
                    mitigation="Pastikan seluruh handler parameter menerapkan validasi skema input dan sanitasi keluaran.",
                    evidence="\n".join(f"- {u}" for u in scan.params[:6]),
                    source_file="param.txt",
                    category="Attack Surface (Parameters)",
                    poc_clue=f"Tempelkan screenshot pengujian parameter pada {scan.params[0]}.",
                )
            )

    # 5. Sensitive Subdomains / Non-Production Environments Exposed (subdomains.txt / active.txt)
    all_hosts = set(scan.subdomains)
    for u in scan.active_hosts:
        h = urlparse(u).hostname
        if h:
            all_hosts.add(h.lower())
    sensitive_subs = sorted(h for h in all_hosts if SENSITIVE_SUBDOMAIN_RE.match(h))
    if sensitive_subs:
        findings.append(
            Finding(
                title="Eksposur Subdomain Non-Produksi / Administrasi Internal (Dev/Staging/Admin)",
                severity="LOW",
                cwe="CWE-489 / CWE-200: Active Debug Code / Exposed Non-Production Infrastructure",
                cvss="3.7 (LOW)",
                loc=", ".join(sensitive_subs[:3]) + (f" (+{len(sensitive_subs)-3} subdomain)" if len(sensitive_subs) > 3 else ""),
                desc=f"Enumerasi subdomain mendeteksi {len(sensitive_subs)} subdomain berindikasi lingkungan pengembangan, staging, administrasi, atau utilitas internal yang terekspos di DNS publik.",
                impact="Lingkungan staging/dev umumnya memiliki konfigurasi debug aktif, kredensial default, atau patch keamanan yang tertinggal dibanding sistem produksi.",
                mitigation="Isolasi subdomain non-produksi dan internal di balik VPN atau IP Allowlist serta nonaktifkan record DNS yang sudah tidak aktif.",
                evidence="\n".join(f"- {s}" for s in sensitive_subs[:10]),
                source_file="subdomains.txt / active.txt",
                category="Infrastructure Attack Surface",
                poc_clue=f"Tempelkan screenshot akses atau status DNS/HTTP dari subdomain {sensitive_subs[0]}.",
            )
        )

    # 6. HTTP 403 Protected Endpoints
    if scan.sens_403:
        findings.append(
            Finding(
                title="Pemetaan Endpoint Terbatas (HTTP 403 Forbidden) — Potensi Uji Bypass ACL",
                severity="INFO",
                cwe="CWE-284: Improper Access Control (Verification Required)",
                cvss="0.0 (INFORMATIONAL)",
                loc=scan.sens_403[0] + (f" (+{len(scan.sens_403)-1} endpoint)" if len(scan.sens_403) > 1 else ""),
                desc=f"Terdapat {len(scan.sens_403)} endpoint sensitif yang saat ini mengembalikan HTTP 403 Forbidden. Endpoint ini perlu diuji terhadap teknik 403-bypass (header X-Original-URL, path normalization).",
                impact="Jika mekanisme pembatasan hanya berbasis path/proxy sederhana, akses berpotensi ditembus untuk membuka fitur tersembunyi.",
                mitigation="Pastikan kontrol akses diterapkan secara konsisten di level aplikasi maupun reverse proxy dan hindari kepercayaan terhadap header forwarding klien.",
                evidence="\n".join(f"- [HTTP 403] {u}" for u in scan.sens_403[:6]),
                source_file="403_sens.txt",
                category="Access Control Surface",
                poc_clue=f"Tempelkan screenshot verifikasi pembatasan akses (403 Forbidden) pada {scan.sens_403[0]}.",
            )
        )

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.title))
    return findings


def _extract_zip_safely(raw_bytes: bytes) -> list[tuple[str, str]]:
    items: list[tuple[str, str]] = []
    total_uncompressed = 0
    try:
        with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
            for info in zf.infolist()[:MAX_ZIP_FILES]:
                if info.is_dir():
                    continue
                if info.file_size > MAX_ZIP_MEMBER_BYTES:
                    continue
                if total_uncompressed + info.file_size > MAX_ZIP_TOTAL_BYTES:
                    break
                norm_name = info.filename.replace("\\", "/").lstrip("/")
                if ".." in norm_name.split("/"):
                    continue
                low = norm_name.lower()
                if low.endswith((".txt", ".json", ".jsonl", ".log", ".csv", ".js", ".xml")):
                    data = zf.read(info.filename)
                    total_uncompressed += len(data)
                    if total_uncompressed > MAX_ZIP_TOTAL_BYTES:
                        break
                    txt = decode_text_bytes(data)
                    if txt.strip():
                        items.append((norm_name, txt))
    except (zipfile.BadZipFile, RuntimeError, zlib.error, EOFError):
        return []
    return items


def _parse_nuclei_content(content: str, source_file: str) -> list[dict[str, Any]]:
    stripped = content.lstrip()
    # Handle JSON array export (`nuclei -je`) or multi-line single JSON object
    if stripped.startswith(("[", "{")):
        try:
            loaded = json.loads(stripped)
            if isinstance(loaded, list):
                out = []
                for item in loaded:
                    parsed = parse_nuclei_obj(item, source_file)
                    if parsed:
                        out.append(parsed)
                if out:
                    return out
            elif isinstance(loaded, dict):
                parsed = parse_nuclei_obj(loaded, source_file)
                if parsed:
                    return [parsed]
        except json.JSONDecodeError:
            pass

    out = []
    for raw_ln in content.splitlines():
        ln = strip_ansi(raw_ln).strip()
        if ln:
            parsed = parse_nuclei_line(ln, source_file)
            if parsed:
                out.append(parsed)
    return out


def parse_scan_files(
    file_items: list[tuple[str, bytes]],
    target_override: str = "",
    instansi_override: str = "",
    app_name_override: str = "",
) -> list[TargetScanResult]:
    """Parse individual scan files or .zip archives into structured TargetScanResult objects."""
    expanded: list[tuple[str, str]] = []

    for fname, raw_bytes in file_items:
        if fname.lower().endswith(".zip"):
            expanded.extend(_extract_zip_safely(raw_bytes))
        else:
            txt = decode_text_bytes(raw_bytes)
            if txt.strip():
                expanded.append((fname, txt))

    if not expanded:
        return []

    grouped: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for path, content in expanded:
        norm = path.replace("\\", "/").strip("/")
        parts = [p for p in norm.split("/") if p]
        group_key = "__SINGLE__"
        if len(parts) >= 2:
            for seg in reversed(parts[:-1]):
                if is_plausible_domain(seg):
                    group_key = seg.lower()
                    break
        grouped[group_key].append((path, content))

    results: list[TargetScanResult] = []
    single_target = len(grouped) == 1
    for gkey, items in grouped.items():
        hint = target_override.strip() if (target_override.strip() and single_target) else ("" if gkey == "__SINGLE__" else gkey)
        target_domain = detect_target_from_texts([c for _, c in items], fallback_hint=hint)
        if target_override.strip() and single_target and target_domain == "target-audit.local":
            target_domain = target_override.strip()
        instansi = instansi_override.strip() if instansi_override.strip() else infer_instansi_from_domain(target_domain)
        app_name = app_name_override.strip() if (app_name_override.strip() and single_target) else f"Aplikasi Web & Layanan Digital ({target_domain})"

        scan = TargetScanResult(target=target_domain, instansi=instansi, app_name=app_name)
        sub_set, host_set, url_set, param_set, js_set, s200_set, s403_set = (
            set(), set(), set(), set(), set(), set(), set()
        )

        for path, content in items:
            scan.files_processed.append(path)
            role = classify_file_role(path, content)
            src_base = os.path.basename(path)
            if role == "js_saved":
                scan.secrets.extend(scan_raw_js_for_secrets(content, path))
                js_set.add(path)
                continue

            if role == "nuclei":
                scan.nuclei_raw.extend(_parse_nuclei_content(content, src_base))
                continue

            lines = [strip_ansi(ln).strip() for ln in content.splitlines() if strip_ansi(ln).strip()]
            if role == "secrets":
                scan.secrets.extend(parse_secretfinder_lines(lines, src_base))
            elif role == "sens_200":
                for ln in lines:
                    u = URL_RE.search(ln)
                    s200_set.add(_clean_url(u.group(0)) if u else ln)
            elif role == "sens_403":
                for ln in lines:
                    u = URL_RE.search(ln)
                    s403_set.add(_clean_url(u.group(0)) if u else ln)
            elif role == "params":
                for ln in lines:
                    if "?" in ln or ln.startswith("http"):
                        u = URL_RE.search(ln)
                        param_set.add(_clean_url(u.group(0)) if u else ln)
            elif role == "js":
                for ln in lines:
                    u = URL_RE.search(ln)
                    js_set.add(_clean_url(u.group(0)) if u else ln)
            elif role == "subdomains":
                for ln in lines:
                    dom = ln.split()[0].lower().rstrip(".")
                    if is_plausible_domain(dom):
                        sub_set.add(dom)
            elif role == "active_hosts":
                for ln in lines:
                    u = URL_RE.search(ln)
                    host_set.add(_clean_url(u.group(0)) if u else ln.split()[0])
            elif role == "urls":
                for ln in lines:
                    u = URL_RE.search(ln)
                    url_set.add(_clean_url(u.group(0)) if u else ln)
            else:
                # Fallback for generic file (might also be JSON array nuclei or mixed URLs)
                nuc_hits = _parse_nuclei_content(content, src_base)
                if nuc_hits:
                    scan.nuclei_raw.extend(nuc_hits)
                else:
                    for ln in lines:
                        if ln.startswith("http"):
                            clean_u = _clean_url(ln.split()[0])
                            url_set.add(clean_u)
                            if "?" in clean_u and "=" in clean_u:
                                param_set.add(clean_u)

        scan.subdomains = sorted(sub_set)
        scan.active_hosts = sorted(host_set)
        scan.urls_crawled = sorted(url_set)
        scan.params = sorted(param_set)
        scan.js_files = sorted(js_set)
        scan.sens_200 = sorted(s200_set)
        scan.sens_403 = sorted(s403_set)

        scan.raw_stats = {
            "subdomains": len(scan.subdomains),
            "active_hosts": len(scan.active_hosts),
            "urls_crawled": len(scan.urls_crawled),
            "params": len(scan.params),
            "js_files": len(scan.js_files),
            "sens_200": len(scan.sens_200),
            "sens_403": len(scan.sens_403),
            "secrets": len(scan.secrets),
            "nuclei_hits": len(scan.nuclei_raw),
        }
        scan.findings = build_findings(scan)
        results.append(scan)

    return results
