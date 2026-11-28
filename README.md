<div align="center">

# 🛡️ VA-GUARDIAN — Forensic VA Report Engine (`v1.0`)

**All-In Automated Vulnerability Assessment (VA), Remediation Tracking & Verification Platform — Web Dashboard & CLI**  
Mengonversi artefak hasil pemindaian keamanan + screenshot PoC + Logo Instansi menjadi laporan audit resmi **`.DOCX` (OOXML murni)**, **`.PDF` (Vector PangoCairo A4 2-Pass)**, **Interactive `.HTML`**, **`.CSV`**, dan **`.JSON`** lengkap dengan watermark forensik, pemetaan **OWASP Top 10:2021**, **Posture Score (`0–100`)**, **Scan Diff Re-Test**, **SQLite Remediation Tracking**, **AI LLM Advisor opsional**, **Webhook Alert**, dan **Multi-User RBAC + CSRF**.

![Version](https://img.shields.io/badge/version-1.0-0ea5e9?style=for-the-badge)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776ab?style=for-the-badge&logo=python&logoColor=white)
![Starlette](https://img.shields.io/badge/Starlette-ASGI-10b981?style=for-the-badge)
![SQLite](https://img.shields.io/badge/SQLite-WAL%20Diff-003b57?style=for-the-badge&logo=sqlite&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Ready-2496ed?style=for-the-badge&logo=docker&logoColor=white)
![QA/QC](https://img.shields.io/badge/Pytest-14%2F14%20Passed-22c55e?style=for-the-badge)

</div>

```text
+==============================================================================+
|  __     ___       ____ _   _   _    ____  ____ ___    _    _   _             |
|  \ \   / / \     / ___| | | | / \  |  _ \|  _ \_ _|  / \  | \ | |            |
|   \ \ / / _ \   | |  _| | | |/ _ \ | |_) | | | | |  / _ \ |  \| |            |
|    \ V / ___ \  | |_| | |_| / ___ \|  _ <| |_| | | / ___ \| |\  |            |
|     \_/_/   \_\  \____|\___/_/   \_\_| \_\____/___/_/   \_\_| \_|            |
|                                                                              |
|  FORENSIC VA REPORT ENGINE v1.0  //  AUTOMATED SECURITY AUDIT (DOCX & PDF)   |
+==============================================================================+
```

---

## ✨ Fitur Utama

| Kategori | Fitur & Kemampuan |
|---|---|
| **Multi-Scanner Input Parser** | Mendukung **Nuclei** (`nuc_*.txt` CLI/ANSI, `.json` array `nuclei -je`, `.jsonl`), **Burp Suite XML**, **OWASP ZAP** (JSON & XML), **Nmap XML (`-oX`)**, **TestSSL.sh / SSLyze JSON**, **SQLMap & Dalfox logs**, **FFUF JSON**, **SARIF 2.1.0**, **SecretFinder** (`sec_finder.txt`) & **raw `.js` (`js-saved/`)** (termasuk deteksi Midtrans/Xendit/Stripe/Slack/Discord/DB URI), `200_sens.txt`, `403_sens.txt`, `param.txt`, `subdomains.txt`, `active.txt`/`httpx`, `wayback`/`katana`/`gau`, aturan **`.vaignore`**, arsip **`.zip`**, dan **upload folder** langsung. |
| **OWASP Top 10:2021 & Intelijen** | Pemetaan otomatis setiap temuan ke **OWASP Top 10:2021** (`A01`–`A10`), **CWE/CVE**, **CVSS**, **Tech-Stack Fingerprinting** (PHP, WordPress, Laravel, Nginx, Next.js, IIS, dll.), kalkulasi **Security Posture Score (`0–100` Grade `A–F`)**, prioritas SLA (`P0`–`P3`), serta petunjuk PoC (*PoC Clue*). |
| **Lampiran Gambar PoC & Logo** | Unggah **Logo Instansi/CSIRT (`.png`/`.jpg`)** untuk halaman sampul laporan serta screenshot **PoC (`.png`/`.jpg`/`.webp`)** sebelum maupun sesudah analisis (`Gambar 4.1..4.N`). Gambar tertanam otomatis ke **`.DOCX`** (`word/media/` + `<w:drawing>`), **`.PDF`** (`cairo.ImageSurface.create_from_png`), dan **`.HTML`**. |
| **Dual Output + Interactive HTML** | Menghasilkan **`.DOCX`** (OOXML murni tanpa `python-docx`, footer `PAGE/NUMPAGES`), **`.PDF`** vektor A4 (*2-pass rendering* `Halaman X dari Y`, cover page, daftar isi, severity visual bar, watermark diagonal, segel forensik 85-kolom), **Interactive Standalone `.HTML`** (offline, dark/light toggle), **`.CSV`**, **`.JSON`**, dan bundel **`.ZIP`**. |
| **SQLite Tracking, Scan Diff & Re-Test** | Persistensi SQLite WAL untuk riwayat audit, status remediasi (`OPEN`, `IN_PROGRESS`, `FIXED`, `ACCEPTED_RISK`, `FALSE_POSITIVE`), editor temuan & *severity override* + re-render dokumen, deteksi **regresi otomatis** bila temuan `FIXED` muncul kembali, grafik tren skor postur, **Scan Diff**, serta laporan **Verifikasi Re-Test (`.DOCX` & `.PDF`)**. |
| **AI LLM & Webhook Opsional** | **AI LLM Advisor** (**OpenAI / Google Gemini / Ollama**) dengan redaksi secret otomatis (`redact_secrets`) dan *fallback* rule-based offline; serta **Webhook Alert** (**Telegram / Slack / Discord**). |
| **Keamanan & Skalabilitas Produksi** | **Persistent SQLite Async Job Queue** (`/api/analyze-async`) aman multi-worker, **Multi-User RBAC** (`admin`, `auditor`, `viewer`) + Session Cookie (`HttpOnly` + auto-`Secure` HTTPS) + **CSRF Token** + **Brute-Force Rate Limiter (`429`)**, kompatibel **HTTP Basic Auth**, anti-**CWE-22**, anti-**XXE**, anti-**ZIP-Bomb/Zip-Slip**, anti-**CWE-1236** (CSV injection), sanitasi XML 1.0, serta kebijakan **Auto-Retention Prune** (`VA_RETENTION_DAYS`). |

---

## 🖥️ Daftar Menu & Antarmuka Dashboard

Berikut peta lengkap tab, panel, dan kontrol interaktif pada Web Dashboard (`/`):

### 1. Header ASCII & Panel Status Engine
- **Banner ASCII (`80-col`) & Engine Meta:** Menampilkan versi rilis (`v1.0`), status operasional (*live indicator*), status SQLite WAL + Scan Diff, status aktif **AI LLM / Webhook**, dan identitas sesi pengguna aktif (`username` + `role`).
- **Tombol Cepat Header:** **`Uji Coba Data Simulasi`** (simulasi end-to-end dengan dataset bawaan), **`Admin & Audit Log`** (khusus `admin` pada mode RBAC), dan **`Logout`**.

### 2. Tab 1 — `Generator & Analisis Scan`
- **Panel 1 (Drop Berkas Scan, `.vaignore` & Screenshot PoC):**
  - **Drag & Drop Zone:** Mendukung multi-file, arsip `.zip`, dan upload folder (`webkitdirectory`) secara langsung.
  - **Lampiran Screenshot PoC Otomatis (`.PNG` / `.JPG` / `.WEBP`):** Upload gambar dengan pratinjau thumbnail dan pilihan slot (`Slot: Auto` atau `Gambar 4.1`–`4.8`).
- **Panel 2 (Identitas, Logo Instansi, AI & Otomasi):**
  - Input opsional `Nama Target / Domain`, `Nama Instansi Pemilik` (auto-inferensi `.go.id`/`.ac.id`/umum), `Nama Sistem / Aplikasi`, dan `Nama Auditor`.
  - Unggah **Logo Instansi / CSIRT Cover** (`.png`/`.jpg`) serta kolom cepat **Filter False-Positive (`.vaignore`)**.
  - **Panel AI LLM Opsional:** Toggle aktifkan AI (`OpenAI` / `Gemini` / `Ollama`), kolom override model/URL/API key sementara (tidak disimpan ke disk), dan tombol **`Tes Koneksi LLM`**.
  - **Toggle Otomasi:** `Mode Background Job (Anti-Timeout Batch Besar)` (`/api/analyze-async`) dan `Kirim Alert Webhook`.
- **Area Hasil Analisis (`resultsArea`):**
  - Ringkasan Batch dengan tombol **`Master DOCX`**, **`Preview Master PDF`**, **`Interactive HTML`**, **`CSV`**, **`JSON`**, dan **`Download Semua (.ZIP)`**.
  - Kartu per target lengkap dengan badge **Posture Score (`0–100` Grade `A–F`)**, **Tech Stack**, 9 kartu statistik, tab filter severity (`Semua`, `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`), pencarian real-time, dropdown **Status Remediasi**, tombol **`Edit / Detail`** (buka modal inspeksi + simpan + re-render `.DOCX`/`.PDF`), dan tombol **`+ PoC 4.X`**.

### 3. Tab 2 — `Tren Risiko & Scan Diff (Re-Test)`
- **Analitik Tren Risiko SQLite:** 6 kartu KPI (`Total Audit Batch`, `Rata-rata Skor Postur`, `OPEN`, `IN PROGRESS`, `FIXED`, `Regresi`), **Grafik SVG Tren Skor Postur**, dan tabel ringkasan target prioritas.
- **Perbandingan Scan Diff & Laporan Verifikasi Re-Test:** Pilih `Baseline Batch (Sebelum)` dan `Re-Test Batch (Sesudah)` → klik **`Bandingkan Scan`** untuk melihat delta skor postur, temuan *Resolved*, temuan baru, dan persisten, atau unduh langsung **`Laporan Re-Test .PDF`** / **`.DOCX`**.

### 4. Tab 3 — `Riwayat Arsip Laporan` & Modal Tambahan
- Daftar batch tersimpan di `VA_Reports_Output/` & SQLite beserta skor postur, jumlah PoC, pratinjau PDF inline (**`Esc`** untuk tutup), ekspor `HTML` / `CSV` / `ZIP`, dan tombol `Hapus` (khusus `admin` pada mode RBAC).
- **Modal Admin (`RBAC & Audit Log`):** Tambah/perbarui/hapus akun (`admin`, `auditor`, `viewer`) dan pantau *Audit Trail* aktivitas terbaru.

---

## 🔄 Alur Sistem (System Flow)

```mermaid
flowchart TD
    A["Input Artefak Scan + Logo + PoC + .vaignore<br/>(Web Dropzone / Folder / .ZIP / CLI)"] --> B["Validasi & Dekode Aman<br/>(UTF-8/16, Strip ANSI -> Control, Anti Zip-Bomb/Slip, Anti-XXE, Magic Bytes Gambar)"]
    B --> C["Pengelompokan Target Domain & Ekstraksi<br/>(Nuclei, Burp, ZAP, Nmap, TestSSL, SQLMap, Dalfox, FFUF, SARIF, SecretFinder, JS)"]
    C --> D["Korelasi Temuan, OWASP Top 10:2021, Tech Stack & Posture Score<br/>(+ Filter .vaignore & Optional AI LLM Advisor ber-Redaksi Secret)"]
    D --> E{"Sync atau Async Job?"}
    E -- "Async (/api/analyze-async)" --> F["SQLite Persistent Job Queue<br/>(ThreadPoolExecutor + Polling /api/jobs/{id})"]
    E -- "Sync (/api/analyze)" --> G["Unified Document Builder"]
    F --> G
    G --> H["Render Paralel:<br/>.DOCX (OOXML + media) | .PDF (PangoCairo 2-Pass) | .HTML (Interactive)"]
    H --> I["Simpan ke Disk & SQLite WAL<br/>(Deteksi Regresi, Tracking Remediasi, Tren, Scan Diff)"]
    I --> J["Opsional Webhook Alert & Ekspor<br/>(Telegram/Slack/Discord, CSV anti-CWE-1236, JSON, ZIP)"]
```

### Alur Permintaan Web & Autentikasi
1. **Middleware Keamanan (`SecurityHeadersMiddleware` & `AuthAndCsrfMiddleware`):**
   - Menambahkan header keamanan (`X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy`, `Content-Security-Policy: frame-ancestors 'self'`).
   - Mengecualikan `/health`, lalu menegakkan **RBAC Session Cookie + CSRF** (jika `VA_AUTH_MODE=rbac`) atau **HTTP Basic Auth** (jika `VA_ADMIN_USER`/`VA_ADMIN_PASS` diset), serta **Login Brute-Force Rate Limiter** (`5` kali gagal / `60` detik → `429`).
2. **Analisis & Penyimpanan:**
   - Endpoint `/api/analyze` (sinkron) atau `/api/analyze-async` (latar belakang berbasis tabel `jobs` SQLite) memanggil `parse_scan_files()`, opsional `enrich_scan_with_llm()`, lalu menghasilkan dokumen ke `VA_Reports_Output/<batch_id>/`, menyimpan `_batch_state.json` & `_pocs/` (terlindungi dari unduhan publik), serta mencatat metadata dan hash temuan (`finding_hash`) ke `va_guardian.db`.
3. **Siklus Remediasi & Verifikasi Ulang:**
   - Auditor dapat memperbarui status temuan (`PATCH /api/findings/{id}`), melampirkan PoC susulan (`POST /api/batches/{id}/poc`), me-render ulang dokumen (`POST /api/batches/{id}/rerender`), hingga membandingkan antar-scan (`/api/compare` & `/api/compare/report`).

---

## ⚙️ Algoritma & Logika Inti (Core Logic)

### A. Dekode Aman, Anti-ANSI, Anti-XXE & Proteksi ZIP (`scan_parser.py`)
- **`decode_text_bytes()` & `strip_ansi()`:** Mendeteksi BOM UTF-8, UTF-16LE/BE (termasuk dump PowerShell tanpa BOM berdasarkan frekuensi byte nol), lalu **wajib menjalankan `ANSI_ESCAPE_RE.sub` terlebih dahulu** sebelum `CONTROL_CHARS_RE.sub` agar kode warna terminal seperti `\x1b[92m` bersih sempurna tanpa meninggalkan fragmen `[92m`.
- **`_extract_zip_safely()`:** Membaca arsip `.zip` di memori dengan batas `MAX_ZIP_FILES = 2000`, `MAX_ZIP_MEMBER_BYTES = 50 MB`, `MAX_ZIP_TOTAL_BYTES = 150 MB`, menolak *Zip-Slip* (`..`), serta memisahkan berkas teks/scan dari gambar PoC (`.png/.jpg/.jpeg/.webp` maks `10 MB`).
- **Anti-XXE (`_parse_nmap_xml`, `_parse_burp_xml`, `_parse_zap_xml`):** Menolak payload XML yang mengandung `<!DOCTYPE` atau `<!ENTITY` sebelum memanggil `ET.fromstring()`.

### B. Deteksi Target, Klasifikasi Multi-Scanner & Anti-False-Positive
- **`is_plausible_domain()` & `detect_target_from_texts()`:** Menelusuri segmen folder dari belakang atau menghitung frekuensi hostname dari URL valid (`https?://...`) sambil menyaring identifier kode JavaScript (`console.log`, `window.location.href`, `process.env`) dan ekstensi berkas (`.js`, `.json`, `.env`, `.php`, dll.).
- **`classify_file_role()`:** Mengenali peran berkas berdasarkan pola nama berkas sekaligus *content sniffing* (Nuclei JSON/JSONL/CLI, Burp XML, ZAP JSON/XML, Nmap XML, TestSSL JSON, FFUF JSON, SARIF 2.1.0, SQLMap/Dalfox, SecretFinder, JS raw, `200_sens`, `403_sens`, `param`, `subdomains`, `active_hosts`, `.vaignore`).
- **Klasifikasi & Korelasi (`build_findings()`):**
  - Mengelompokkan temuan Nuclei berdasarkan `(template_id, severity)` dan memetakan CWE/Dampak/Mitigasi lewat `NUCLEI_RULES`.
  - `parse_secretfinder_lines()` menolak baris metadata non-rahasia (`Total secrets found: 0`, `Status: Completed`) dan mewajibkan indikator rahasia pada pemisah `:`.
  - Memproses `200_sens.txt` baik yang cocok pola risiko tinggi maupun endpoint sensitif non-pola (`unmatched_200`), memetakan parameter kueri berisiko (`SQLi/IDOR`, `SSRF/Redirect`, `LFI`, `XSS`, `RCE`), port berisiko Nmap (`RISKY_PORTS`), serta memetakan seluruh temuan ke **OWASP Top 10:2021** (`map_owasp_top10()`).
  - **`posture_score()`:** Menghitung skor postur kuantitatif `0–100` (Grade `A–F`) berdasarkan bobot deduksi keparahan (`CRITICAL -24`, `HIGH -12`, `MEDIUM -5`, `LOW -2`, `INFO 0`).

### C. Unified Document Builder: OOXML `.DOCX` & 2-Pass Vector `.PDF` (`report_engine.py`)
- **`.DOCX` OOXML Murni (`save_docx()`):** Merakit paket ZIP OOXML valid tanpa `python-docx`, mendukung `<w:keepNext/>`, `<w:cantSplit/>`, sanitasi karakter XML 1.0 (`sanitize_xml_text` + `xml_escape`), footer dengan field `PAGE`/`NUMPAGES`, serta penyematan logo cover & gambar PoC ke `word/media/` + `word/_rels/document.xml.rels` + `[Content_Types].xml` + DrawingML `<w:drawing>`.
- **`.PDF` 2-Pass PangoCairo (`_render_elements()` & `PDFRenderer`):**
  - **Pass 1 (In-Memory Dry Run):** Merender struktur dokumen ke `cairo.PDFSurface(io.BytesIO(), ...)` untuk menghitung jumlah halaman eksak (`total_pages`).
  - **Pass 2 (Final Vector Output):** Merender ke file `.pdf` A4 (`595.28 x 841.89 pt`) dengan footer **`Halaman X dari Y`**, watermark diagonal transparan, Cover Page berlogo, Daftar Isi, *Severity Posture Bar*, penyematan gambar PoC via `cairo.ImageSurface.create_from_png()`, serta penjagaan `ensure_space()` agar heading dan blok pengesahan + segel penutup tidak terpotong antar halaman.
- **`generate_interactive_html_report()` & `generate_retest_comparison_reports()`:** Menghasilkan laporan HTML offline mandiri (gambar PoC di-encode `base64`) serta laporan verifikasi Re-Test `.DOCX`/`.PDF`.

### D. SQLite WAL, Regresi, Scan Diff & Keamanan Web (`database.py`, `llm_advisor.py`, `notifier.py`, `app.py`)
- **`compute_finding_hash()` & Deteksi Regresi:** Setiap temuan diberi sidik jari SHA-256 `(target|title|cwe|loc)`. Ketika batch baru disimpan (`save_batch()`), temuan yang sebelumnya berstatus `FIXED` dan muncul kembali otomatis ditandai `is_regression = 1`.
- **`compare_batches()`:** Membandingkan `finding_hash` antara batch *Baseline* dan *Re-Test* (mengabaikan `FALSE_POSITIVE`) untuk menghasilkan daftar *Resolved*, *New*, *Persistent*, dan *Score Delta*.
- **AI LLM Redaction (`redact_secrets()`):** Sebelum ringkasan temuan dikirim ke OpenAI/Gemini/Ollama, seluruh pola kunci API/token/DB URI otomatis diganti `[REDACTED_SECRET]`; jika koneksi/key gagal, sistem otomatis kembali ke narasi rule-based offline.
- **Keamanan Path, Auth, CSRF, Rate-Limit & CSV:** `_resolve_batch_dir()` & `_resolve_batch_file()` menutup celah CWE-22; password RBAC memakai `pbkdf2_hmac` SHA-256 200.000 iterasi; `_csv_safe()` mencegah formula injection (`CWE-1236`).

---

## 📁 Struktur Proyek

```text
.
├── va_guardian/
│   ├── app.py                     # Web Server Starlette v1.0 + Dashboard UI + Auth/CSRF/RateLimit
│   ├── branding.py                # Banner ASCII (80-col), Watermark Seal (85-col), Header/Footer teks
│   ├── database.py                # SQLite WAL (Batches, Findings, Jobs, Trends, Diff, RBAC, Audit Log)
│   ├── llm_advisor.py             # Optional AI LLM Enrichment (OpenAI/Gemini/Ollama) + Redaction
│   ├── notifier.py                # Optional Webhook Alerts (Telegram/Slack/Discord)
│   ├── scan_parser.py             # Multi-Scanner Parser, OWASP Mapping, .vaignore & Image Validator
│   ├── report_engine.py           # OOXML DOCX, 2-Pass PangoCairo PDF, Re-Test Report & Interactive HTML
│   └── test_qa_qc.py              # Suite Pengujian Otomatis QA/QC v1.0 (14 tests)
├── va_report_cli.py               # CLI Batch Converter (--poc, --logo, --ignore, --llm, --notify, --export-*)
├── jalankan_va_agent_dashboard.sh # Launcher Web Dashboard
├── requirements.txt               # Dependensi Python
├── Dockerfile                     # Container image siap deploy
├── docker-compose.yml             # Orkestrasi layanan + volume persisten laporan & SQLite DB
├── .env.example                   # Template environment (Auth, RBAC, Retention, LLM, Webhook)
├── .gitignore                     # Allowlist ketat agar data scan lokal tidak ikut ke Git
├── README.md                      # Dokumentasi utama proyek
└── AI_HANDOFF_MEMORY.md           # Memori konteks, arsitektur & security invariants lintas-AI/device
```

---

## 🚀 Cara Penggunaan

### A. Menjalankan Secara Lokal (Web Dashboard)
```bash
# 1. Ubuntu / Debian / Kali (library OS PangoCairo)
sudo apt-get update && sudo apt-get install -y python3-gi gir1.2-pango-1.0 libcairo2

# 2. Install paket Python
pip install -r requirements.txt

# 3. Mode Lokal / LAN (terbuka)
./jalankan_va_agent_dashboard.sh

# 4. Mode HTTP Basic Auth (opsional)
VA_ADMIN_USER=admin VA_ADMIN_PASS="GantiPasswordKuat!" ./jalankan_va_agent_dashboard.sh 9000

# 5. Mode Tim Multi-User RBAC + Session Cookie + CSRF + Rate Limiter
VA_AUTH_MODE=rbac VA_ADMIN_USER=superadmin VA_ADMIN_PASS="AdminKuat123!" ./jalankan_va_agent_dashboard.sh
```
Buka browser ke `http://127.0.0.1:8899` (atau port kustom). Anda bisa langsung menekan **`Uji Coba Data Simulasi`** atau *drag-and-drop* berkas/folder/`.zip` + screenshot PoC + logo instansi.

### B. Menjalankan via CLI (Otomatisasi / Batch Pipeline)
```bash
# Satu folder target atau beberapa berkas + PoC + Logo + Ekspor HTML/JSON/CSV
python3 va_report_cli.py /path/ke/target_output/ \
  --target diskominfo.contohkab.go.id \
  --instansi "Dinas Kominfo Kabupaten Contoh" \
  --auditor "Tim CSIRT Instansi" \
  --poc ./screenshots/poc_1.png ./screenshots/poc_2.jpg \
  --logo ./logo_instansi.png \
  --ignore "missing-csp" \
  --export-html --export-json --export-csv \
  --out ./VA_Reports_Output/batch_kustom
```

### C. Menjalankan via Docker (Rekomendasi Deploy Publik)
```bash
cp .env.example .env
# Edit .env: atur VA_AUTH_MODE=rbac (atau VA_ADMIN_USER/PASS), VA_LLM_*, VA_WEBHOOK_*, VA_RETENTION_DAYS
docker compose up -d --build
```
Untuk ekspos ke internet publik, pasang reverse proxy (**Nginx / Caddy / Cloudflare Tunnel**) dengan **HTTPS/TLS** di depan port `8899`; cookie sesi otomatis menyalakan flag `Secure` saat header `X-Forwarded-Proto: https` terdeteksi.

---

## 🔌 Daftar Endpoint API & Environment Variables

### Daftar Endpoint HTTP
| Method | Endpoint | Fungsi |
|---|---|---|
| `GET` | `/` / `/login` | Halaman Web Dashboard UI & halaman login RBAC |
| `GET` | `/health` | Healthcheck JSON (`{"status":"ok","version":"1.0",...}` — bebas auth) |
| `GET` | `/api/config` | Konfigurasi aktif, status LLM/Webhook, user & CSRF token |
| `POST` | `/api/auth/login` / `/api/auth/logout` / `GET /api/auth/me` | Autentikasi sesi RBAC + CSRF |
| `POST` | `/api/analyze` / `/api/analyze-async` | Analisis scan (+ `poc_files`, `logo_file`, `ignore_rules`, LLM, Webhook) sinkron / background job |
| `GET` | `/api/jobs/{job_id}` | Polling status & hasil background job dari SQLite |
| `POST` | `/api/demo` | Jalankan simulasi audit & simpan ke SQLite |
| `POST` | `/api/batches/{batch_id}/poc` | Lampirkan screenshot PoC pasca-analisis & re-render `.DOCX`/`.PDF` |
| `POST` | `/api/batches/{batch_id}/rerender` | Re-render `.DOCX`/`.PDF` & sinkronkan metrik SQLite pasca-edit temuan/`FALSE_POSITIVE` |
| `GET` | `/api/batches/{batch_id}/export` | Ekspor batch (`?format=html`, `csv`, atau `json`) |
| `GET` | `/api/compare` / `/api/compare/report` | Scan Diff antar batch & unduh Laporan Re-Test (`?format=pdf` / `docx`) |
| `GET` / `DELETE` | `/api/history` / `/api/history/{batch_id}` | Daftar hingga 25 batch terbaru & hapus arsip batch |
| `GET` / `PATCH` | `/api/findings` / `/api/findings/{finding_id}` | Query temuan & update status/severity/notes |
| `GET` | `/api/trends` | Analitik tren skor postur, status remediasi, & regresi SQLite |
| `POST` | `/api/llm/test` / `/api/webhook/test` | Uji koneksi AI LLM & Webhook |
| `GET/POST/DELETE` | `/api/users`, `/api/audit-logs`, `/api/admin/prune` | Manajemen akun RBAC, audit trail, & pembersihan retensi (khusus `admin`) |
| `GET` | `/download/{batch_id}/{filename}` / `/view/...` / `/download-zip/{batch_id}` | Unduh `.DOCX`/`.PDF`/`.ZIP` dan pratinjau PDF inline |

### Konfigurasi Environment Variables
| Variabel | Default | Fungsi |
|---|---|---|
| `VA_HOST` / `VA_PORT` | `0.0.0.0` / `8899` | Alamat bind & port HTTP server |
| `VA_OUTPUT_BASE` | `./VA_Reports_Output` | Direktori penyimpanan laporan `.docx`/`.pdf` & `va_guardian.db` |
| `VA_DB_PATH` | `<VA_OUTPUT_BASE>/va_guardian.db` | Lokasi kustom database SQLite |
| `VA_ADMIN_USER` / `VA_ADMIN_PASS` | *(kosong)* | Kredensial HTTP Basic Auth (atau akun admin utama mode RBAC) |
| `VA_AUTH_MODE` | *(kosong)* | Isi `rbac` untuk mengaktifkan Multi-User RBAC + Session Cookie + CSRF |
| `VA_COOKIE_SECURE` | *(auto)* | `true`/`false` paksa flag `Secure` cookie (otomatis `true` saat HTTPS) |
| `VA_USERS_JSON` | *(kosong)* | JSON array akun awal `[{"username":...,"password":...,"role":"auditor"}]` |
| `VA_RETENTION_DAYS` | `0` | Hapus otomatis batch lebih lama dari *N* hari (`0` = nonaktif) |
| `VA_LLM_PROVIDER` / `VA_LLM_MODEL` / `VA_LLM_BASE_URL` / `VA_LLM_API_KEY` | `none` | Konfigurasi AI LLM Advisor (`none`, `openai`, `gemini`, `ollama`) |
| `VA_WEBHOOK_TYPE` / `VA_WEBHOOK_URL` / `VA_TELEGRAM_BOT_TOKEN` / `VA_TELEGRAM_CHAT_ID` | `none` | Konfigurasi Webhook Alert (`none`, `telegram`, `slack`, `discord`) |

---

## 🧪 Pengujian QA/QC (`pytest`)

```bash
pytest -v va_guardian/test_qa_qc.py
```
Seluruh 14 skenario QA/QC (keselarasan ASCII 80/85-kolom, parsing Nuclei/SecretFinder/JS/Nmap XML/FFUF/SARIF/Burp XML/OWASP ZAP/TestSSL/SQLMap/Dalfox, `.vaignore` & OWASP Top 10:2021, penyisipan Logo & PoC PNG/JPEG di DOCX & PDF, 2-pass `Halaman X dari Y` & footer `PAGE/NUMPAGES`, Interactive HTML, redaksi & fallback LLM, Webhook notifier, SQLite remediasi/tren/regresi/Scan Diff/Re-Test/Retensi, anti-CWE-22, Basic Auth, RBAC + CSRF + Brute-Force Rate Limit + Auto-`Secure` cookie, Async Job Queue, serta CLI) diverifikasi lulus penuh (`14 passed`).
