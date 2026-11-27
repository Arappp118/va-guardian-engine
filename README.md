<div align="center">

# 🛡️ VA-GUARDIAN — Forensic VA Report Engine (`v1.0`)

**Automated Vulnerability Assessment (VA) Reporting Platform — Web Dashboard & CLI**  
Mengonversi artefak hasil pemindaian keamanan menjadi laporan audit resmi **`.DOCX` (OOXML)** & **`.PDF` (Vector PangoCairo A4)** lengkap dengan watermark forensik, pemetaan CWE/CVSS, kotak PoC, dan rencana mitigasi SLA.

![Version](https://img.shields.io/badge/version-1.0-0ea5e9?style=for-the-badge)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776ab?style=for-the-badge&logo=python&logoColor=white)
![Starlette](https://img.shields.io/badge/Starlette-ASGI-10b981?style=for-the-badge)
![Docker](https://img.shields.io/badge/Docker-Ready-2496ed?style=for-the-badge&logo=docker&logoColor=white)
![QA/QC](https://img.shields.io/badge/Pytest-9%2F9%20Passed-22c55e?style=for-the-badge)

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
| **Multi-Format Input Parser** | Mendukung `nuc_*.txt` (CLI & ANSI-colored), `nuclei.json` / `.jsonl` (`nuclei -je` array maupun per-baris), `sec_finder.txt`, `js-saved/*.js`, `200_sens.txt`, `403_sens.txt`, `param.txt`, `subdomains.txt`, `active.txt` / `httpx`, `wayback`/`katana`/`gau`, serta arsip **`.zip`** dan **upload folder** langsung. |
| **Multi-Target & Auto-Inference** | Mendeteksi domain target secara otomatis dari struktur folder/URL, menginferensi nama instansi (`.go.id`, `.ac.id`, umum), dan membuat **`00_MASTER_EXECUTIVE_SUMMARY`** otomatis jika terdapat lebih dari 1 target dalam satu batch. |
| **Dual Output Engine (DOCX + PDF)** | Menghasilkan paket OOXML `.DOCX` murni (tanpa dependensi `python-docx`) dan `.PDF` vektor A4 (`PangoCairo`) secara paralel dari satu struktur laporan yang identik. |
| **Klasifikasi & Intelijen CWE/CVSS** | Memetakan temuan ke **CWE**, **CVSS**, dampak bisnis, rekomendasi mitigasi teknis, prioritas SLA (`P0`–`P3`), serta petunjuk pengisian screenshot (**PoC Clue**). |
| **Forensic Branding & Watermark** | Dilengkapi segel forensik ASCII (`85-col` presisi), watermark diagonal transparan pada PDF, header/footer klasifikasi `SANGAT RAHASIA / RESTRICTED`, serta tabel pengesahan auditor. |
| **Keamanan Siap Publik** | Proteksi path traversal (**CWE-22**), anti zip-bomb & zip-slip, dekode aman UTF-8/UTF-16 + sanitasi XML 1.0, batas ukuran file (`50 MB/file`, `200 MB/batch`), security headers, dan **HTTP Basic Auth opsional** (`VA_ADMIN_USER` / `VA_ADMIN_PASS`). |
| **Responsive Dark Dashboard & CLI** | Antarmuka web gelap responsif (desktop & mobile) dengan pratinjau PDF modal inline, filter severity real-time, serta CLI **`va_report_cli.py`** untuk otomasi pipeline. |

---

## 🖥️ Daftar Menu & Antarmuka Dashboard

Berikut peta lengkap menu, panel, dan kontrol interaktif pada Web Dashboard (`/`):

### 1. Header & Panel Status Engine
- **Banner ASCII & Info Mesin:** Menampilkan versi rilis (`v1.0 Production`), status operasional (*live indicator*), format output (`.DOCX + .PDF A4`), tipe watermark, dan standar audit (`OWASP / NIST / PTES`).
- **Tombol `Uji Coba Data Simulasi Audit`:** Menjalankan simulasi end-to-end dengan dataset contoh bawaan tanpa perlu mengunggah berkas terlebih dahulu.

### 2. Panel Unggah Berkas (`1. Drop Berkas Hasil Pemindaian`)
- **Drag & Drop Zone Interaktif:** Klik di mana saja pada area dropzone atau tarik langsung berkas/folder/`.zip`.
- **Tombol `Pilih File / ZIP` & `Pilih Folder Scan`:** Mendukung multi-file maupun seluruh direktori (`webkitdirectory`), otomatis melewati berkas gambar/aset non-scan saat unggah folder.
- **Kartu Panduan Format:** Ringkasan cepat format berkas yang dikenali (`Nuclei`, `Secrets & JS`, `Path & Param`, `Recon & Arsip`).
- **Daftar Berkas & Kontrol:** Menampilkan nama relatif berkas, ukuran total batch, tombol hapus satuan (`×`), serta tombol **`Reset File`**.

### 3. Panel Konfigurasi Laporan (`2. Identitas Instansi & Konfigurasi Laporan`)
- **Input `Nama Target / Domain`:** Opsional — otomatis dideteksi dari isi scan bila dikosongkan.
- **Input `Nama Instansi Pemilik`:** Opsional — otomatis diinferensi dari domain (mis. `Pemkab` / `Pemprov` / `Pemkot` / Akademik).
- **Input `Nama Sistem / Aplikasi` & `Nama Auditor / Penyusun`:** Kustomisasi metadata dokumen dan blok tanda tangan pengesahan.
- **Tombol `Analisis & Susun Laporan (.DOCX + .PDF)`:** Mendukung submit cepat via tombol **`Enter`**, dilengkapi spinner animasi progres dan status bar informatif.

### 4. Panel Hasil Analisis & Filter Temuan
- **Ringkasan Batch:** Menampilkan `Batch ID`, lokasi penyimpanan, badge mode (`MODE SIMULASI` / `HASIL ANALISIS`), tombol **`Master Summary DOCX`**, **`Preview Master PDF`** (khusus multi-target), dan **`Download Semua (.ZIP)`**.
- **9 Kartu Metrik per Target:** `Total Temuan`, `Nuclei Hits`, `Secrets`, `HTTP 200 Sens`, `HTTP 403`, `Params`, `Berkas JS`, `Subdomains`, dan `Live Hosts`.
- **Toolbar Filter & Pencarian:**
  - **Tab Severity:** `Semua`, `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO` (lengkap dengan jumlah masing-masing).
  - **Kotak Pencarian Real-Time:** Menyaring tabel berdasarkan judul temuan, CWE, URL/lokasi, atau mitigasi.
- **Aksi Dokumen:** Tombol **`Preview PDF`**, **`Download .DOCX`**, dan **`Download .PDF`**.

### 5. Modal Pratinjau PDF Inline & Manajemen Riwayat
- **Inline PDF Preview Modal:** Membuka PDF langsung di dalam halaman tanpa pindah tab, disertai tombol **`Buka Tab Baru`**, **`Download .PDF`**, dan tutup via tombol **`Esc`** atau klik area luar modal.
- **Riwayat Laporan Tersimpan (`VA_Reports_Output/`):**
  - Tombol **`Refresh`** untuk memuat ulang daftar hingga 25 batch terbaru (diurutkan dari yang paling baru, lengkap dengan tanggal & ukuran total).
  - Aksi per batch: unduh `.DOCX`, **`(Preview)`** PDF inline, unduh bundle **`ZIP`**, dan **`Hapus`** arsip batch.

---

## 🔄 Alur Sistem (System Flow)

```mermaid
flowchart TD
    A["Input Artefak Pemindaian<br/>(Drag & Drop Web / Folder / .ZIP / CLI)"] --> B["Dekode & Sanitasi Aman<br/>(UTF-8/UTF-16, Strip ANSI & Kontrol XML, Anti Zip-Bomb/Zip-Slip)"]
    B --> C["Pengelompokan Target Domain<br/>(Multi-Target Folder vs Single Target)"]
    C --> D["Klasifikasi Peran Berkas<br/>(nuclei / secrets / js_saved / 200_sens / 403_sens / params / subdomains / active)"]
    D --> E["Ekstraksi & Korelasi Temuan<br/>(Nuclei Rules, Secret Patterns, Risky Params, Sens Paths)"]
    E --> F["Kalkulasi Overall Risk Rating<br/>(CRITICAL / HIGH / MEDIUM / LOW / INFO)"]
    F --> G{"Jumlah Target > 1?"}
    G -- Ya --> H["Generate 00_MASTER_EXECUTIVE_SUMMARY (.DOCX & .PDF)"]
    G -- Tidak --> I["Generate NN_VA_Report_target (.DOCX & .PDF)"]
    H --> I
    I --> J["Simpan ke VA_Reports_Output/<batch_id>/<br/>(Unduh Satuan, Preview PDF Modal, atau Bundle .ZIP)"]
```

### Alur Permintaan Web Dashboard
1. **Unggah / Simulasi:** Pengguna menjatuhkan berkas/folder/ZIP di browser (`POST /api/analyze`) atau menekan tombol simulasi (`POST /api/demo`).
2. **Validasi Batas & Autentikasi:** `OptionalBasicAuthMiddleware` memeriksa kredensial (jika `VA_ADMIN_USER` & `VA_ADMIN_PASS` diaktifkan). Batas unggahan dijaga maks. `50 MB/berkas` dan `200 MB/batch`.
3. **Analisis & Render Paralel:** Backend memanggil `parse_scan_files()` lalu merender struktur elemen laporan tunggal menjadi `.DOCX` (OOXML murni via `zipfile`) dan `.PDF` (PangoCairo vektor A4) secara bersamaan.
4. **Inspeksi & Unduh:** Hasil langsung tampil dengan filter *severity*, pencarian real-time, **Inline PDF Preview Modal** (`/view/{batch_id}/{filename}`), unduhan `.DOCX`/`.PDF` (`/download/...`), bundel `.ZIP` (`/download-zip/{batch_id}`), serta manajemen riwayat (`/api/history`).

---

## ⚙️ Algoritma & Logika Inti (Core Logic)

### A. Dekode Teks, Anti-ANSI & Perlindungan ZIP (`scan_parser.py`)
- **`decode_text_bytes()`:** Mendeteksi BOM UTF-8, UTF-16LE/BE (termasuk file PowerShell tanpa BOM berdasarkan pola byte nol), lalu memanggil `strip_ansi()` terlebih dahulu sebelum menghapus karakter kontrol ilegal (`\x00-\x08`, `\x0b`, `\x0c`, `\x0e-\x1f`, `\x7f`).
- **`_extract_zip_safely()`:** Membaca arsip ZIP di memori dengan batas aman `MAX_ZIP_FILES = 2000`, `MAX_ZIP_MEMBER_BYTES = 50 MB`, `MAX_ZIP_TOTAL_BYTES = 150 MB`, menolak path traversal (`..`), serta menangani ZIP korup/terenkripsi tanpa menyebabkan error 500.

### B. Deteksi Target & Pengelompokan (`detect_target_from_texts` & `parse_scan_files`)
1. Menelusuri segmen folder dari belakang untuk menemukan folder bertipe domain valid (`is_plausible_domain()`).
2. Jika tidak ada override manual (`--target`), parser menghitung frekuensi hostname dari URL valid (`https?://...`), lalu fallback ke `DOMAIN_RE` dengan daftar hitam ekstensi file/kode (`.js`, `.log`, `.env`, `.json`, dsb.) serta identifier JS (`console.log`, `window.location.*`, `process.env`, dll.) agar kode JavaScript tidak pernah salah terdeteksi sebagai domain.
3. Pada batch multi-target, `instansi_override` tetap dapat diterapkan ke seluruh target dalam batch, sementara setiap target mempertahankan domain masing-masing.

### C. Klasifikasi Peran Berkas & Ekstraksi Temuan
- **`classify_file_role()`:** Mengenali artefak berdasarkan nama berkas (`nuc*`, `nuclei*`, `sec_finder*`, `200_sens*`, `403_sens*`, `param*`, `sub*`, `active*`/`httpx*`, `js-saved/*.js`) dan melakukan *content sniffing* bila nama berkas generik.
- **Nuclei (`_parse_nuclei_content()`):** Mendukung 3 format sekaligus: **JSON Array export (`nuclei -je`)**, **JSONL**, dan **CLI output** (`[tpl] [proto] [sev] url`), lalu mengelompokkan berdasarkan `(template_id, severity)` dan memetakan CWE/Dampak/Mitigasi melalui `NUCLEI_RULES`.
- **Secrets (`parse_secretfinder_lines()` & `scan_raw_js_for_secrets()`):**
  - Mendukung output SecretFinder (`->`) dan pemindaian regex langsung terhadap berkas `.js` (Google/Firebase API Key, Telegram Bot Token, AWS `AKIA...`, JWT, GitHub PAT, Private Key, hardcoded bearer/secret).
  - Mengabaikan baris metadata non-rahasia (`Total secrets found: 0`, `Status: Completed`, `User-Agent`, dll.) untuk mencegah *false positive*.
- **Endpoint Sensitif (`200_sens.txt` & `403_sens.txt`):** Mengelompokkan path berisiko (`CRITICAL` untuk `.env`/`.git`/`.sql`/backup, `HIGH` untuk `phpinfo`/swagger/actuator, `MEDIUM` untuk admin/login) **dan** tetap melaporkan endpoint sensitif kustom yang tidak cocok pola ke dalam temuan `MEDIUM`.
- **Parameter Berisiko (`param.txt`):** Mengklasifikasikan nama parameter kueri (`parse_qs`) ke dalam kandidat vektor **RCE/Command**, **SQLi/IDOR**, **LFI/Traversal**, **SSRF/Open Redirect**, dan **XSS/Template Injection**.
- **Subdomain Non-Produksi:** Mendeteksi prefix `dev.`, `staging.`, `uat.`, `admin.`, `db.`, `jenkins.`, `gitlab.`, dll.

### D. Unified Document Builder (`report_engine.py`)
- Satu struktur elemen (`_build_elements_for_target` & `generate_master_summary_reports`) dirender secara konsisten ke:
  - **`.DOCX`:** Dibangun langsung sebagai paket OOXML valid menggunakan `zipfile` + `xml.sax.saxutils` (tanpa ketergantungan `python-docx`), dilengkapi `<w:keepNext/>` pada heading, `<w:cantSplit/>` pada baris tabel, header/footer resmi, dan sanitasi XML 1.0 (`sanitize_xml_text`).
  - **`.PDF`:** Dirender menggunakan `PangoCairo` pada halaman A4 (`595.28 x 841.89 pt`), dilengkapi *diagonal watermark*, header/footer bernomor halaman, tabel zebra-striping berulang header antar halaman, pembatasan baris sel (`clamp_cell`), serta pencegahan *orphan heading* (`ensure_space(16 + h + 105)`).

### E. Lapisan Keamanan Web (`app.py`)
- Validasi ketat `batch_id` dan `filename` dengan regex `^[A-Za-z0-9][A-Za-z0-9._-]{0,180}$` + `os.path.realpath` prefix guard terhadap `OUTPUT_BASE` (menutup celah CWE-22 Path Traversal).
- `safe_filename_slug()` membatasi panjang slug target maksimal 80 karakter dengan akhiran hash SHA-1 bila terpotong (mencegah `ENAMETOOLONG`).
- `OptionalBasicAuthMiddleware` memakai `hmac.compare_digest` untuk proteksi dashboard publik tanpa mengganggu endpoint `/health`.

---

## 📁 Struktur Proyek

```text
.
├── va_guardian/
│   ├── app.py                     # Web Server Starlette + Dashboard UI + Security Middlewares
│   ├── branding.py                # Banner ASCII, Watermark Seal (85-col), Header/Footer teks
│   ├── scan_parser.py             # Parser Artefak Scan & Intelligence Engine (CWE/CVSS/Risk)
│   ├── report_engine.py           # Generator OOXML (.DOCX) & Vector PangoCairo (.PDF)
│   └── test_qa_qc.py              # Suite Pengujian Otomatis QA/QC (pytest)
├── va_report_cli.py               # CLI Batch Converter
├── jalankan_va_agent_dashboard.sh # Launcher Web Dashboard
├── requirements.txt               # Dependensi Python
├── Dockerfile                     # Container image siap deploy
├── docker-compose.yml             # Orkestrasi layanan + volume persisten laporan
├── .env.example                   # Template konfigurasi environment
├── .gitignore                     # Allowlist ketat agar data scan lokal tidak ikut ke Git
├── README.md                      # Dokumentasi utama proyek
└── AI_HANDOFF_MEMORY.md           # Memori konteks & arsitektur untuk handoff lintas-AI/device
```

---

## 🚀 Cara Penggunaan

### A. Menjalankan Secara Lokal (Web Dashboard)
Pastikan dependensi Python dan library sistem Pango/Cairo sudah terpasang:
```bash
# Ubuntu / Debian / Kali (jika PangoCairo belum terpasang)
sudo apt-get update && sudo apt-get install -y python3-gi gir1.2-pango-1.0 libcairo2

# Install paket Python
pip install -r requirements.txt

# Jalankan Dashboard (default port 8899)
./jalankan_va_agent_dashboard.sh

# Atau tentukan port & proteksi password untuk akses publik/LAN
VA_ADMIN_USER=admin VA_ADMIN_PASS="GantiPasswordKuat!" ./jalankan_va_agent_dashboard.sh 9000
```
Buka browser ke `http://127.0.0.1:8899` (atau IP LAN yang tampil di terminal). Anda dapat langsung menguji tombol **`Uji Coba Data Simulasi Audit`** atau drag-and-drop berkas/folder/ZIP hasil pemindaian.

### B. Menjalankan via CLI (Otomatisasi / Batch Pipeline)
```bash
# Satu folder target atau beberapa berkas
python3 va_report_cli.py /path/ke/target_output/

# Dengan override identitas instansi & direktori output khusus
python3 va_report_cli.py ./hasil_scan.zip \
  --target diskominfo.contohkab.go.id \
  --instansi "Dinas Kominfo Kabupaten Contoh" \
  --auditor "Tim CSIRT Instansi" \
  --out ./VA_Reports_Output/batch_kustom
```

### C. Menjalankan via Docker (Rekomendasi Deploy Publik)
1. Salin konfigurasi environment dan isi password admin:
   ```bash
   cp .env.example .env
   # Edit .env dan atur VA_ADMIN_USER & VA_ADMIN_PASS
   ```
2. Jalankan kontainer:
   ```bash
   docker compose up -d --build
   ```
3. Untuk produksi internet publik, pasang reverse proxy (**Nginx / Caddy / Cloudflare Tunnel**) dengan **HTTPS/TLS** di depan port `8899`.

---

## 🔌 Endpoint API & Environment Variables

### Daftar Endpoint HTTP
| Method | Endpoint | Fungsi |
|---|---|---|
| `GET` | `/` | Halaman Web Dashboard UI |
| `GET` | `/health` | Healthcheck JSON (`{"status":"ok","version":"1.0",...}` — bebas auth) |
| `POST` | `/api/analyze` | Analisis berkas multipart + generate `.DOCX` & `.PDF` |
| `POST` | `/api/demo` | Jalankan simulasi QA/QC dengan dataset bawaan |
| `GET` | `/api/history` | Daftar hingga 25 batch laporan tersimpan terbaru |
| `DELETE` | `/api/history/{batch_id}` | Hapus arsip batch tertentu secara aman |
| `GET` | `/download/{batch_id}/{filename}` | Unduh file `.docx` atau `.pdf` |
| `GET` | `/view/{batch_id}/{filename}` | Tampilkan PDF inline (untuk modal preview / tab browser) |
| `GET` | `/download-zip/{batch_id}` | Unduh seluruh dokumen batch dalam satu arsip `.zip` |

### Konfigurasi Environment Variables
| Variabel | Default | Fungsi |
|---|---|---|
| `VA_HOST` | `0.0.0.0` | Alamat bind server |
| `VA_PORT` | `8899` | Port HTTP server |
| `VA_OUTPUT_BASE` | `./VA_Reports_Output` | Direktori penyimpanan batch `.docx` & `.pdf` |
| `VA_ADMIN_USER` | *(kosong)* | Username HTTP Basic Auth (wajib diisi bersama `VA_ADMIN_PASS` untuk deploy publik) |
| `VA_ADMIN_PASS` | *(kosong)* | Password HTTP Basic Auth |

---

## 🧪 Pengujian QA/QC (`pytest`)

```bash
pytest -v va_guardian/test_qa_qc.py
```
Seluruh skenario (keselarasan kolom ASCII, parsing Nuclei JSON array/CLI/ANSI, anti-false-positive SecretFinder, JS scan, `200_sens` campuran, UTF-16LE & Zip-Slip, target >260 karakter & kontrol XML, validasi XML DOCX & header PDF, keamanan endpoint & Basic Auth, serta CLI) diverifikasi lulus (`9 passed`).
