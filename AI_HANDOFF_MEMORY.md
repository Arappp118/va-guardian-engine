# AI Handoff & Conversation Memory — VA-GUARDIAN Forensic VA Report Engine v1.0

Dokumen ini berfungsi sebagai **memori persisten proyek** agar apabila pengembang berpindah AI assistant, akun, atau perangkat, AI/developer penerus langsung memahami konteks lengkap, keputusan arsitektur, batas keamanan (*security invariants*), riwayat perbaikan, serta rencana pengembangan selanjutnya tanpa perlu mengulang analisis dari nol.

---

## 1. Identitas & Status Proyek Terkini
- **Nama Proyek:** VA-GUARDIAN // Forensic VA Report Engine
- **Versi Rilis:** `v1.0` (`APP_VERSION = "1.0"` di `va_guardian/app.py`, banner `v1.0` di `va_guardian/branding.py`)
- **Bahasa & Stack:** Python 3 (Starlette + Uvicorn), PyGObject (`Pango` + `PangoCairo`) untuk PDF vektor A4, OOXML murni via `zipfile` + `xml.sax.saxutils` untuk `.DOCX`, Vanilla HTML/CSS/JS dark theme di `va_guardian/app.py` (tanpa bundler/Node build step).
- **Status QA/QC:** Siap operasional & siap push ke GitHub (menggunakan `.gitignore` mode allowlist agar folder data audit lokal tidak ikut ter-push).

---

## 2. Keputusan Arsitektur Kunci (Jangan Diubah Sembarangan)
1. **DOCX Generator Tanpa `python-docx`:**
   - Sengaja dibuat menggunakan generator XML OOXML langsung (`save_docx`, `make_table`, `make_callout`, `make_ascii_seal`, `make_screenshot_placeholder` di `va_guardian/report_engine.py`) agar ringan, zero-dependency, dan identik dengan gaya format formal audit instansi.
   - **Penting:** Semua teks yang masuk ke XML wajib melalui `sanitize_xml_text()` dan `xml_escape()`. Jangan pernah mengizinkan karakter kontrol XML 1.0 (`\x00-\x08`, `\x0b`, `\x0c`, `\x0e-\x1f`, `\x7f`) masuk ke dokumen.
2. **PDF Renderer Menggunakan `PangoCairo` (bukan ReportLab/WeasyPrint):**
   - `PDFRenderer` menghasilkan PDF vektor A4 dengan watermark diagonal transparan, header/footer bernomor halaman, tabel otomatis berulang header, serta anti-orphan heading (`ensure_space(16 + h + 105)` di `add_heading_1`, `ensure_space(12 + h + 55)` di `add_heading_2`).
   - Membutuhkan library OS GI/Pango/Cairo (`python3-gi`, `gir1.2-pango-1.0`, `libcairo2`).
3. **Single-File Embedded UI di `va_guardian/app.py`:**
   - HTML/CSS/JS berada di string `DASHBOARD_HTML` dalam `app.py` (memakai double-brace `{{` `}}` karena Python f-string). Jika memisahkan ke template terpisah di versi mendatang, perhatikan `SecurityHeadersMiddleware` dan escaping XSS (`escapeHtml()`).
4. **Pure 7-Bit ASCII Branding (`va_guardian/branding.py`):**
   - `ASCII_BANNER` (tepat 80 kolom/baris) dan `ASCII_WATERMARK_SEAL` (tepat 85 kolom/baris) harus tetap 7-bit ASCII dengan lebar kolom seragam di setiap baris agar kotak seal tidak bergeser di DOCX/PDF/Terminal. Hal ini diuji otomatis oleh `test_branding_ascii_column_alignment()`.

---

## 3. Security Invariants & Bug Historis yang Sudah Diperbaiki (JANGAN DILANGGAR)

Berikut adalah daftar kerentanan dan bug nyata yang ditemukan & ditambal selama audit QA/QC v1.0. AI penerus **tidak boleh** meregresi salah satu pun dari mekanisme ini:

1. **Path Traversal / Arbitrary Directory Deletion (`CWE-22`) di `va_guardian/app.py`:**
   - *Masalah lama:* `os.path.basename(request.path_params["batch_id"])` meloloskan `".."` (dari `%2e%2e`) sehingga `shutil.rmtree(os.path.join(OUTPUT_BASE, ".."))` menghapus direktori induk.
   - *Solusi aktif:* Wajib gunakan `_resolve_batch_dir()` dan `_resolve_batch_file()` yang memvalidasi `SAFE_NAME_RE`, menolak `.`/`..`/`/`/`\`, dan memverifikasi `os.path.realpath(...).startswith(OUTPUT_BASE + os.sep)`.
2. **ANSI Escape vs Control Char Stripping di `va_guardian/scan_parser.py`:**
   - *Masalah lama:* Menghapus karakter kontrol sebelum menghapus ANSI escape membuat `\x1b` hilang dan menyisakan teks `[92m`, sehingga regex Nuclei gagal.
   - *Solusi aktif:* `decode_text_bytes()` memanggil `strip_ansi()` yang menjalankan `ANSI_ESCAPE_RE.sub("", text)` **terlebih dahulu** sebelum `CONTROL_CHARS_RE.sub(...)`.
3. **Nuclei JSON Array (`nuclei -je`) & UTF-16LE:**
   - *Solusi aktif:* `_parse_nuclei_content()` mem-parsing JSON array/objek utuh sebelum fallback per-baris; `decode_text_bytes()` mendeteksi UTF-16 BOM / pola null-byte.
4. **Endpoint `200_sens.txt` Non-Pola Terbuang:**
   - *Solusi aktif:* Dalam `build_findings()`, blok `if unmatched_200:` berdiri sendiri (tidak lagi digandeng `and not matched_groups`).
5. **False Positive SecretFinder & JS Domain:**
   - *Solusi aktif:* `parse_secretfinder_lines()` menolak metadata (`Total secrets found: 0`, `Status: Completed`) dan mewajibkan petunjuk rahasia untuk pemisah `:`; `is_plausible_domain()` menolak token kode JS (`console.log`, `window.location.href`, `process.env`, ekstensi file).
6. **Filename Length Limit (`ENAMETOOLONG`) & ZIP Bomb / Encrypted ZIP:**
   - *Solusi aktif:* `safe_filename_slug()` memotong slug + hash SHA-1; `_extract_zip_safely()` membatasi jumlah file (2000), ukuran member (50 MB), total ekstrak (150 MB), dan menangkap `BadZipFile`/`RuntimeError`/`zlib.error`/`EOFError`.
7. **Proteksi Publik Opsional:**
   - *Solusi aktif:* `OptionalBasicAuthMiddleware` aktif otomatis jika `VA_ADMIN_USER` & `VA_ADMIN_PASS` diset, menggunakan `hmac.compare_digest` dan mengecualikan `/health`.

---

## 4. Lingkungan Workspace & `.gitignore` Khusus
- Pada mesin pengembangan awal (`/home/wh4/Downloads/zip.go.id`), direktori kerja berbagi lokasi dengan arsip dan folder hasil audit eksternal.
- Oleh karena itu `.gitignore` dirancang dengan **mode allowlist ketat** (`*` lalu mengecualikan `!...` hanya untuk file proyek VA-GUARDIAN v1.0). **Jangan ubah `.gitignore` menjadi blacklist biasa** jika masih berada di workspace yang bercampur dengan data audit sensitif.

---

## 5. Roadmap Upgrade yang Disarankan untuk Versi Berikutnya (v1.1 / v2.0)
Jika pengguna meminta pengembangan atau perombakan di masa depan, area bernilai tinggi berikutnya meliputi:
- **Lampiran Gambar PoC Otomatis:** Fitur unggah screenshot `.png/.jpg` pada UI lalu menanamkannya langsung ke dalam kotak PoC di `.DOCX` (`word/media/` + relationship XML) dan `.PDF` (`cairo.ImageSurface.create_from_png`).
- **Database Ringan (SQLite):** Menyimpan metadata riwayat audit, status remediasi (Open/Fixed), dan tren risiko antar pemindaian agar tidak bergantung pada scanning folder disk.
- **Integrasi AI LLM Eksternal Opsional:** Pengayaan narasi Executive Summary & rekomendasi spesifik framework via API (OpenAI/Gemini/Ollama) dengan fallback rule-based offline yang sudah ada.
- **Role-Based / Multi-User Auth & CSRF Token:** Jika dikembangkan menjadi portal tim multi-auditor penuh (di luar kebutuhan Basic Auth saat ini).

---

## 6. Prompt Siap Pakai Saat Pindah AI / Perangkat / Akun
Salin prompt berikut saat memulai sesi dengan AI baru agar langsung sinkron:

> *"Baca `README.md`, `AI_HANDOFF_MEMORY.md`, dan `va_guardian/` terlebih dahulu. Ini adalah proyek VA-GUARDIAN Forensic VA Report Engine v1.0 (Starlette + PangoCairo PDF + OOXML murni DOCX). Jaga seluruh security invariants di `AI_HANDOFF_MEMORY.md` (terutama anti-CWE-22 path guard, sanitasi XML 1.0, anti-ANSI ordering, dan `.gitignore` allowlist). Setelah perubahan apa pun, wajib jalankan `pytest -v va_guardian/test_qa_qc.py` dan pastikan semua test lulus."*
