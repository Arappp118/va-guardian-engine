# VA-GUARDIAN // Forensic VA Report Engine (v1.0)

```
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

**VA-GUARDIAN v1.0** adalah platform otomatis berbasis Web Dashboard & CLI untuk mengonversi artefak hasil pemindaian keamanan web (`nuc_*.txt`, `nuclei.json`, `sec_finder.txt`, `200_sens.txt`, `403_sens.txt`, `param.txt`, `subdomains.txt`, `active.txt`, `js-saved/*.js`, atau arsip `.zip` / folder hasil recon & DAST) menjadi laporan resmi **Vulnerability Assessment (VA)** berbahasa Indonesia dalam format **`.DOCX` (OOXML)** dan **`.PDF` (Vector PangoCairo A4)** lengkap dengan watermark diagonal, segel forensik ASCII, pemetaan CWE/CVSS, kotak dokumentasi PoC, dan rencana mitigasi SLA.

---

## 1. Alur Sistem (System Flow)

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

## 2. Algoritma & Logika Inti (Core Logic)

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

## 3. Struktur Proyek

```text
.
├── va_guardian/
│   ├── app.py                 # Web Server Starlette + Dashboard UI + Security Middlewares
│   ├── branding.py            # Banner ASCII, Watermark Seal (85-col), Header/Footer teks
│   ├── scan_parser.py         # Parser Artefak Scan & Intelligence Engine (CWE/CVSS/Risk)
│   ├── report_engine.py       # Generator OOXML (.DOCX) & Vector PangoCairo (.PDF)
│   └── test_qa_qc.py          # Suite Pengujian Otomatis QA/QC (pytest)
├── va_report_cli.py           # CLI Batch Converter
├── jalankan_va_agent_dashboard.sh # Launcher Web Dashboard
├── requirements.txt           # Dependensi Python
├── Dockerfile                 # Container image siap deploy
├── docker-compose.yml         # Orkestrasi layanan + volume persisten laporan
├── .env.example               # Template konfigurasi environment
├── .gitignore                 # Allowlist ketat agar data scan lokal tidak ikut ke Git
├── README.md                  # Dokumentasi utama proyek
└── AI_HANDOFF_MEMORY.md       # Memori konteks & arsitektur untuk handoff lintas-AI/device
```

---

## 4. Cara Penggunaan

### A. Menjalankan Secara Lokal (Web Dashboard)
Pastikan dependensi Python dan library sistem Pango/Cairo sudah terpasang:
```bash
# Ubuntu / Debian (jika PangoCairo belum terpasang)
sudo apt-get update && sudo apt-get install -y python3-gi gir1.2-pango-1.0 libcairo2

# Install paket Python
pip install -r requirements.txt

# Jalankan Dashboard (default port 8899)
./jalankan_va_agent_dashboard.sh

# Atau tentukan port & proteksi password untuk akses publik/LAN
VA_ADMIN_USER=admin VA_ADMIN_PASS="GantiPasswordKuat!" ./jalankan_va_agent_dashboard.sh 9000
```
Buka browser ke `http://127.0.0.1:8899` (atau IP LAN yang tampil di terminal). Anda dapat langsung menguji tombol **"Uji Coba Data Simulasi Audit"** atau drag-and-drop berkas/folder/ZIP hasil pemindaian.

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

### D. Konfigurasi Environment Variables
| Variabel | Default | Fungsi |
|---|---|---|
| `VA_HOST` | `0.0.0.0` | Alamat bind server |
| `VA_PORT` | `8899` | Port HTTP server |
| `VA_OUTPUT_BASE` | `./VA_Reports_Output` | Direktori penyimpanan batch `.docx` & `.pdf` |
| `VA_ADMIN_USER` | *(kosong)* | Username HTTP Basic Auth (wajib diisi bersama `VA_ADMIN_PASS` untuk deploy publik) |
| `VA_ADMIN_PASS` | *(kosong)* | Password HTTP Basic Auth |

---

## 5. Pengujian QA/QC (`pytest`)

```bash
pytest -v va_guardian/test_qa_qc.py
```
Seluruh skenario (keselarasan kolom ASCII, parsing Nuclei JSON array/CLI/ANSI, anti-false-positive SecretFinder, JS scan, `200_sens` campuran, UTF-16LE & Zip-Slip, target >260 karakter & kontrol XML, validasi XML DOCX & header PDF, keamanan endpoint & Basic Auth, serta CLI) diverifikasi lulus (`9 passed`).
