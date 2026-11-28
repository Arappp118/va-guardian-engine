# AI Handoff & Conversation Memory — VA-GUARDIAN Forensic VA Report Engine v1.0

Dokumen ini berfungsi sebagai **memori persisten proyek** agar apabila pengembang berpindah AI assistant, akun, atau perangkat, AI/developer penerus langsung memahami konteks lengkap, arsitektur menyeluruh, keputusan keamanan (*security invariants*), alur kerja, riwayat pengembangan, serta rencana pengembangan selanjutnya tanpa perlu mengulang analisis dari nol.

---

## 1. Identitas & Status Proyek Terkini
- **Nama Proyek:** VA-GUARDIAN // Forensic VA Report Engine
- **Versi Rilis Resmi:** `v1.0` (`APP_VERSION = "1.0"` di `va_guardian/app.py`, banner `v1.0` di `va_guardian/branding.py`)
- **Bahasa & Stack:**
  - Python 3 (Starlette + Uvicorn), PyGObject (`Pango` + `PangoCairo`) untuk PDF vektor A4, OOXML murni via `zipfile` + `xml.sax.saxutils` untuk `.DOCX` (tanpa `python-docx`), `Pillow` untuk validasi & normalisasi gambar PoC/Logo, `sqlite3` (WAL mode + Foreign Keys) untuk persistensi, `httpx` untuk AI LLM Advisor & Webhook opsional, serta Vanilla HTML/CSS/JS dark theme tertanam di `va_guardian/app.py`.
- **Peta Modul Proyek:**
  - `va_guardian/branding.py` — Banner ASCII (`80-col`), Watermark Seal (`85-col`), teks header/footer klasifikasi.
  - `va_guardian/scan_parser.py` — Parser multi-scanner (Nuclei JSON array/JSONL/CLI, Burp Suite XML, OWASP ZAP JSON/XML, Nmap XML, TestSSL/SSLyze JSON, SQLMap/Dalfox logs, FFUF JSON, SARIF 2.1.0, SecretFinder + raw `.js` termasuk pola Midtrans/Xendit/Stripe/Slack/Discord/DB URI, `200_sens`/`403_sens`/`param`/`subdomains`/`active`, `.vaignore` suppression), pemetaan **OWASP Top 10:2021** (`map_owasp_top10`), Tech-Stack Fingerprinting (`detect_tech_stack`), Posture Score (`0–100` Grade `A–F`), dan validator gambar PoC/Logo (`make_poc_image`).
  - `va_guardian/report_engine.py` — Generator OOXML `.DOCX` (`word/media/` + `<w:drawing>` + `PAGE`/`NUMPAGES` footer), `.PDF` vektor A4 **2-pass** (`Halaman X dari Y`, `cairo.ImageSurface.create_from_png`, Cover Page berlogo, Daftar Isi, Severity Bar, anti-orphan heading & sign-off block `ensure_space`), **Interactive Standalone HTML** (`generate_interactive_html_report`), serta **Re-Test Verification Report** (`generate_retest_comparison_reports`).
  - `va_guardian/database.py` — `DatabaseManager` berbasis SQLite WAL menyimpan `batches`, `findings` (status `OPEN`/`IN_PROGRESS`/`FIXED`/`ACCEPTED_RISK`/`FALSE_POSITIVE`, `finding_hash`, `is_regression`, `owasp`), `jobs` (persistent async queue multi-worker safe), `users`, `sessions`, `login_attempts` (brute-force rate limiter), dan `audit_logs`, plus `compare_batches()`, `refresh_batch_metrics()`, dan `prune_old_batches()`.
  - `va_guardian/llm_advisor.py` — Integrasi AI LLM opsional (`openai`, `gemini`, `ollama`) dengan redaksi secret (`redact_secrets`) sebelum panggilan eksternal dan *fallback* otomatis ke rule-based offline.
  - `va_guardian/notifier.py` — Webhook dispatcher opsional (`telegram`, `slack`, `discord`) yang tidak pernah menggagalkan pembuatan laporan bila jaringan gagal.
  - `va_guardian/app.py` — Web Server Starlette + Dashboard UI + `AuthAndCsrfMiddleware` + `SecurityHeadersMiddleware` + CLI companion `va_report_cli.py`.
- **Status QA/QC:** Siap operasional & siap deploy (`pytest -v va_guardian/test_qa_qc.py` → **`14 passed`**), `.gitignore` menggunakan mode allowlist ketat.

---

## 2. Keputusan Arsitektur Kunci (Jangan Diubah Sembarangan)
1. **DOCX Generator Tanpa `python-docx`:**
   - Dibangun langsung sebagai paket OOXML valid (`save_docx`, `make_table`, `make_callout`, `make_ascii_seal`, `make_cover_logo`, `make_screenshot_placeholder`, `make_screenshot_evidence`).
   - **Penting:** Semua teks yang masuk ke XML wajib melalui `sanitize_xml_text()` dan `xml_escape()`. Gambar PoC/Logo disisipkan melalui `word/media/`, `[Content_Types].xml`, `word/_rels/document.xml.rels`, dan `<w:drawing>` dengan namespace `wp`, `a`, `pic`, `r` pada `<w:document>`. Footer memakai `<w:fldSimple w:instr="PAGE"/>` dan `<w:fldSimple w:instr="NUMPAGES"/>`.
2. **2-Pass PDF Renderer Menggunakan `PangoCairo`:**
   - `_render_elements()` menjalankan Pass 1 in-memory (`cairo.PDFSurface(io.BytesIO(), ...)`) untuk menghitung `total_pages` eksak, lalu Pass 2 menulis `.pdf` final dengan footer `Halaman X dari Y`, watermark diagonal transparan, Cover Logo, Daftar Isi, Severity Bar, dan anti-orphan block (`ensure_space(350)` sebelum blok pengesahan + segel akhir).
   - Membutuhkan library OS GI/Pango/Cairo (`python3-gi`, `gir1.2-pango-1.0`, `libcairo2`) dan `Pillow` (atau `GdkPixbuf`) untuk mengonversi JPEG/WEBP menjadi PNG sebelum `cairo.ImageSurface.create_from_png()`.
3. **Pure 7-Bit ASCII Branding (`va_guardian/branding.py`):**
   - `ASCII_BANNER` (tepat `80` kolom/baris) dan `ASCII_WATERMARK_SEAL` (tepat `85` kolom/baris) wajib tetap 7-bit ASCII dengan lebar seragam per baris (diuji otomatis oleh `test_branding_ascii_column_alignment()`).
4. **Template UI Tanpa f-string Brace Collision & Delegated Event Listeners (`va_guardian/app.py`):**
   - `DASHBOARD_HTML_TEMPLATE` dan `LOGIN_HTML` memakai placeholder `__ASCII_BANNER__` / `__APP_VERSION__` (`.replace(...)`), bukan f-string.
   - Tombol dinamis hasil analisis & riwayat **dilarang** memakai inline `onclick="fn('${val}')"` dengan data tidak terpercaya; wajib memakai `data-*` attributes + `findingsRegistry` + delegated `document.addEventListener('click' / 'change')`.
5. **Resolusi Database Dinamis untuk Isolasi Test (`_get_db()`):**
   - `_get_db()` di `va_guardian/app.py` selalu menyelesaikan path `VA_DB_PATH` atau `os.path.join(OUTPUT_BASE, "va_guardian.db")` secara dinamis agar monkeypatch `OUTPUT_BASE` di `test_qa_qc.py` terisolasi sempurna di `tmp_path`.

---

## 3. Security Invariants & Bug Historis yang Sudah Diperbaiki (JANGAN DILANGGAR)

AI penerus **tidak boleh** meregresi satu pun mekanisme keamanan di bawah ini:

1. **Path Traversal / Arbitrary Directory Deletion (`CWE-22`) & Proteksi Berkas Internal (`va_guardian/app.py`):**
   - Wajib gunakan `_resolve_batch_dir()` dan `_resolve_batch_file()` (`SAFE_NAME_RE`, tolak `.`/`..`/`/`/`\`, verifikasi `os.path.realpath(...).startswith(...)`).
   - `_resolve_batch_file()` wajib membatasi ekstensi hanya `.docx` dan `.pdf` agar `_batch_state.json`, `_pocs/`, dan `va_guardian.db` tidak pernah bocor lewat `/download/` atau `/view/`.
2. **ANSI Escape vs Control Char Stripping (`va_guardian/scan_parser.py`):**
   - `decode_text_bytes()` memanggil `strip_ansi()` yang menjalankan `ANSI_ESCAPE_RE.sub("", text)` **terlebih dahulu** sebelum `CONTROL_CHARS_RE.sub(...)`.
3. **Anti-XXE pada Parser XML (`_parse_nmap_xml`, `_parse_burp_xml`, `_parse_zap_xml`):**
   - Wajib menolak konten yang mengandung `<!DOCTYPE` atau `<!ENTITY` sebelum memanggil `ET.fromstring()`.
4. **Nuclei JSON Array, `200_sens.txt` Non-Pola, & Anti-False-Positive SecretFinder/JS:**
   - `_parse_nuclei_content()` mem-parsing JSON array/objek utuh sebelum fallback per-baris.
   - `if unmatched_200:` berdiri sendiri (tidak boleh digandeng `and not matched_groups`).
   - `parse_secretfinder_lines()` menolak baris metadata; `is_plausible_domain()` menolak identifier kode JS (`console.log`, `window.location.href`, `process.env`, ekstensi file).
5. **Filename Length Limit, ZIP Bomb / Zip-Slip, & Image Magic Bytes:**
   - `safe_filename_slug()` memotong slug + hash SHA-1; `_extract_zip_safely()` membatasi `2000` file, `50 MB/member`, `150 MB` total; `make_poc_image()` memvalidasi magic bytes PNG/JPEG/WEBP (maks `10 MB`).
6. **Redaksi Secret AI LLM (`va_guardian/llm_advisor.py`) & Anti-CSV-Injection (`CWE-1236`):**
   - Prompt LLM wajib melewati `redact_secrets()`.
   - Ekspor CSV (`api_export_batch` & `va_report_cli.py`) wajib melewati `_csv_safe()` untuk menetralisir awalan `=`, `+`, `-`, `@`, `\t`, `\r`.
7. **Autentikasi Ganda, RBAC, CSRF, Rate-Limit, & Auto-`Secure` Cookie:**
   - Mode Basic Auth (`VA_ADMIN_USER` & `VA_ADMIN_PASS`) tetap 100% kompatibel (`hmac.compare_digest`, `/health` bebas auth).
   - Mode RBAC (`VA_AUTH_MODE=rbac`) menegakkan password `pbkdf2_hmac` SHA-256 200k iterasi, cookie `HttpOnly; SameSite=Lax` (otomatis `Secure` saat HTTPS / `X-Forwarded-Proto: https` atau `VA_COOKIE_SECURE=true`), validasi `X-CSRF-Token` pada request sesi state-changing, pembatasan role (`viewer` read-only, `auditor` non-destruktif, `admin` penuh), dan rate limiter login (`5` gagal/`60` detik → `429`).
8. **Sinkronisasi DB Saat Re-Render & Persistent Async Jobs:**
   - `api_rerender_batch()` wajib memanggil `db.refresh_batch_metrics()` agar `posture_score` & `finding_count` di SQLite tetap sinkron dengan `.DOCX`/`.PDF`.
   - `/api/analyze-async` menyimpan status di tabel SQLite `jobs` agar aman pada konfigurasi multi-worker.

---

## 4. Lingkungan Workspace & `.gitignore` Khusus
- `.gitignore` dirancang dengan **mode allowlist ketat** (`*` lalu mengecualikan `!...` hanya untuk berkas proyek VA-GUARDIAN `v1.0`).
- **Jangan pernah mengubah `.gitignore` menjadi blacklist biasa**, dan setiap file modul baru di masa depan wajib ditambahkan eksplisit dengan `!nama_file` di `.gitignore` agar dump scan sensitif, `VA_Reports_Output/`, dan `va_guardian.db` lokal tidak pernah ter-commit.

---

## 5. Catatan & Ide Pengembangan Masa Depan (Opsional `v1.1` / `v2.0`)
Seluruh kapabilitas inti & enterprise sudah lengkap di rilis `v1.0`. Bila pengembang meminta penyempurnaan di masa depan berdasarkan pemakaian nyata di lapangan, area yang relevan antara lain:
- **Pemisahan Template UI (`va_guardian/templates/`):** Memindahkan `DASHBOARD_HTML_TEMPLATE` dan `LOGIN_HTML` dari `va_guardian/app.py` ke file HTML/JS/CSS terpisah jika tim frontend/backend dikelola terpisah (dengan tetap menjaga `SecurityHeadersMiddleware` dan XSS safety).
- **Parser Scanner Tambahan:** Integrasi format hasil scan lain bila dibutuhkan (mis. Trivy container JSON, Nikto JSON/XML, WPScan JSON).
- **Manajemen Bukti PoC Multi-Gambar per Temuan & Diff Visual Antar-Batch di UI:** Tampilan perbandingan temuan baris-demi-baris langsung di halaman web selain ekspor laporan Re-Test `.DOCX`/`.PDF`.

---

## 6. Prompt Siap Pakai Saat Pindah AI / Perangkat / Akun
Salin prompt berikut saat memulai sesi dengan AI baru agar langsung sinkron:

> *"Baca `README.md`, `AI_HANDOFF_MEMORY.md`, dan `va_guardian/` terlebih dahulu. Ini adalah proyek VA-GUARDIAN Forensic VA Report Engine v1.0 (Starlette + SQLite WAL + 2-Pass PangoCairo PDF + OOXML murni DOCX + Interactive HTML + PoC/Logo Embedding + Scan Diff/Re-Test + Optional AI LLM & Webhook + RBAC/CSRF/RateLimit). Jaga seluruh security invariants di `AI_HANDOFF_MEMORY.md` (terutama anti-CWE-22 path guard, sanitasi XML 1.0, anti-XXE, anti-ANSI ordering, delegated JS handlers tanpa inline onclick XSS, secret redaction LLM, anti-CSV-injection, RBAC/CSRF/auto-Secure cookie, dan `.gitignore` allowlist). Setelah perubahan apa pun, wajib jalankan `pytest -v va_guardian/test_qa_qc.py` dan pastikan semua test lulus."*
