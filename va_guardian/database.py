#!/usr/bin/env python3
"""
Lightweight SQLite Persistence Layer for VA-GUARDIAN v1.0.
Stores audit batch metadata, finding remediation status (OPEN/IN_PROGRESS/FIXED/ACCEPTED_RISK/FALSE_POSITIVE),
cross-scan diff & regression detection, multi-user RBAC accounts, sessions,
login brute-force rate-limiting, and security audit logs.
"""

from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time
from contextlib import contextmanager
from typing import Any

VALID_FINDING_STATUSES = ("OPEN", "IN_PROGRESS", "FIXED", "ACCEPTED_RISK", "FALSE_POSITIVE")
VALID_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
VALID_ROLES = ("admin", "auditor", "viewer")

LOGIN_WINDOW_SECONDS = 60
LOGIN_MAX_ATTEMPTS = 5


def compute_finding_hash(target: str, title: str, cwe: str, loc: str) -> str:
    raw = f"{target.strip().lower()}|{title.strip().lower()}|{cwe.strip().lower()}|{loc.strip().lower()}"
    return hashlib.sha256(raw.encode("utf-8", errors="ignore")).hexdigest()[:32]


def hash_password(password: str, salt: str | None = None) -> str:
    s = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), s.encode("utf-8"), 200_000)
    return f"pbkdf2_sha256${s}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        algo, s, hex_dk = stored_hash.split("$", 2)
        if algo != "pbkdf2_sha256":
            return False
        cand = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), s.encode("utf-8"), 200_000).hex()
        return hmac.compare_digest(cand, hex_dk)
    except Exception:
        return False


class DatabaseManager:
    """Thread-safe SQLite manager for VA-GUARDIAN."""

    def __init__(self, db_path: str):
        self.db_path = os.path.realpath(db_path)
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        self._lock = threading.Lock()
        self._init_schema()

    @contextmanager
    def _conn(self):
        with self._lock:
            conn = sqlite3.connect(self.db_path, timeout=15.0, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.execute("PRAGMA journal_mode = WAL;")
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def _init_schema(self) -> None:
        with self._conn() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS batches (
                    batch_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    auditor TEXT NOT NULL DEFAULT '',
                    instansi TEXT NOT NULL DEFAULT '',
                    primary_target TEXT NOT NULL DEFAULT '',
                    target_count INTEGER NOT NULL DEFAULT 0,
                    finding_count INTEGER NOT NULL DEFAULT 0,
                    critical_count INTEGER NOT NULL DEFAULT 0,
                    high_count INTEGER NOT NULL DEFAULT 0,
                    medium_count INTEGER NOT NULL DEFAULT 0,
                    low_count INTEGER NOT NULL DEFAULT 0,
                    info_count INTEGER NOT NULL DEFAULT 0,
                    posture_score INTEGER NOT NULL DEFAULT 100,
                    overall_risk TEXT NOT NULL DEFAULT 'INFORMATIONAL',
                    total_bytes INTEGER NOT NULL DEFAULT 0,
                    is_demo INTEGER NOT NULL DEFAULT 0,
                    ai_enhanced INTEGER NOT NULL DEFAULT 0,
                    poc_count INTEGER NOT NULL DEFAULT 0,
                    output_dir TEXT NOT NULL DEFAULT '',
                    files_json TEXT NOT NULL DEFAULT '[]',
                    targets_json TEXT NOT NULL DEFAULT '[]'
                );

                CREATE TABLE IF NOT EXISTS findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    batch_id TEXT NOT NULL,
                    target TEXT NOT NULL,
                    finding_hash TEXT NOT NULL,
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    cwe TEXT NOT NULL DEFAULT '',
                    owasp TEXT NOT NULL DEFAULT '',
                    cvss TEXT NOT NULL DEFAULT '',
                    loc TEXT NOT NULL DEFAULT '',
                    category TEXT NOT NULL DEFAULT '',
                    source_file TEXT NOT NULL DEFAULT '',
                    mitigation TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'OPEN',
                    is_regression INTEGER NOT NULL DEFAULT 0,
                    notes TEXT NOT NULL DEFAULT '',
                    updated_at TEXT NOT NULL,
                    updated_by TEXT NOT NULL DEFAULT 'system',
                    FOREIGN KEY(batch_id) REFERENCES batches(batch_id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_findings_batch ON findings(batch_id);
                CREATE INDEX IF NOT EXISTS idx_findings_hash ON findings(finding_hash);
                CREATE INDEX IF NOT EXISTS idx_findings_target ON findings(target);

                CREATE TABLE IF NOT EXISTS users (
                    username TEXT PRIMARY KEY,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'auditor',
                    display_name TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS sessions (
                    token TEXT PRIMARY KEY,
                    username TEXT NOT NULL,
                    role TEXT NOT NULL,
                    csrf_token TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    FOREIGN KEY(username) REFERENCES users(username) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS login_attempts (
                    key TEXT NOT NULL,
                    ts REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_login_attempts_key ON login_attempts(key);

                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    username TEXT NOT NULL DEFAULT 'anonymous',
                    role TEXT NOT NULL DEFAULT 'none',
                    action TEXT NOT NULL,
                    detail TEXT NOT NULL DEFAULT '',
                    ip_addr TEXT NOT NULL DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS jobs (
                    job_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    progress TEXT NOT NULL DEFAULT '',
                    result_json TEXT NOT NULL DEFAULT '',
                    error TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )
            # Safe schema migration for older databases lacking 'owasp' column
            cols = {r["name"] for r in conn.execute("PRAGMA table_info(findings)").fetchall()}
            if "owasp" not in cols:
                conn.execute("ALTER TABLE findings ADD COLUMN owasp TEXT NOT NULL DEFAULT ''")

    @staticmethod
    def _now_iso() -> str:
        return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    def save_batch(
        self,
        batch_id: str,
        output_dir: str,
        scans: list[Any],
        targets_payload: list[dict[str, Any]],
        files: list[str],
        total_bytes: int,
        auditor: str = "",
        is_demo: bool = False,
        ai_enhanced: bool = False,
        poc_count: int = 0,
    ) -> dict[str, list[dict[str, Any]]]:
        """Persist batch metadata and findings; return stored finding rows keyed by target."""
        now = self._now_iso()
        sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        posture_scores: list[int] = []
        for sc in scans:
            for f in sc.findings:
                sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1
            score, _ = sc.posture_score()
            posture_scores.append(score)

        avg_score = round(sum(posture_scores) / len(posture_scores)) if posture_scores else 100
        primary_target = scans[0].target if scans else ""
        primary_instansi = scans[0].instansi if scans else ""
        overall_risk = "INFORMATIONAL"
        for lvl in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            if sev_counts[lvl] > 0:
                overall_risk = lvl
                break

        stored_findings_by_target: dict[str, list[dict[str, Any]]] = {sc.target: [] for sc in scans}

        with self._conn() as conn:
            prev_rows = conn.execute(
                """
                SELECT finding_hash, status
                FROM findings
                WHERE id IN (SELECT MAX(id) FROM findings GROUP BY finding_hash)
                """
            ).fetchall()
            prev_status_map = {r["finding_hash"]: r["status"] for r in prev_rows}

            conn.execute(
                """
                INSERT OR REPLACE INTO batches (
                    batch_id, created_at, updated_at, auditor, instansi, primary_target,
                    target_count, finding_count, critical_count, high_count, medium_count,
                    low_count, info_count, posture_score, overall_risk, total_bytes,
                    is_demo, ai_enhanced, poc_count, output_dir, files_json, targets_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    batch_id,
                    now,
                    now,
                    auditor,
                    primary_instansi,
                    primary_target,
                    len(scans),
                    sum(sev_counts.values()),
                    sev_counts["CRITICAL"],
                    sev_counts["HIGH"],
                    sev_counts["MEDIUM"],
                    sev_counts["LOW"],
                    sev_counts["INFO"],
                    avg_score,
                    overall_risk,
                    total_bytes,
                    1 if is_demo else 0,
                    1 if ai_enhanced else 0,
                    poc_count,
                    output_dir,
                    json.dumps(files),
                    json.dumps(targets_payload),
                ),
            )

            conn.execute("DELETE FROM findings WHERE batch_id = ?", (batch_id,))
            for sc in scans:
                for f in sc.findings:
                    f_hash = compute_finding_hash(sc.target, f.title, f.cwe, f.loc)
                    is_reg = 1 if prev_status_map.get(f_hash) == "FIXED" else 0
                    cur = conn.execute(
                        """
                        INSERT INTO findings (
                            batch_id, target, finding_hash, title, severity, cwe, owasp, cvss, loc,
                            category, source_file, mitigation, status, is_regression, notes,
                            updated_at, updated_by
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'OPEN', ?, '', ?, ?)
                        """,
                        (
                            batch_id,
                            sc.target,
                            f_hash,
                            f.title,
                            f.severity,
                            f.cwe,
                            getattr(f, "owasp", ""),
                            f.cvss,
                            f.loc,
                            f.category,
                            f.source_file,
                            f.mitigation,
                            is_reg,
                            now,
                            auditor or "system",
                        ),
                    )
                    stored_findings_by_target[sc.target].append(
                        {
                            "id": cur.lastrowid,
                            "finding_hash": f_hash,
                            "status": "OPEN",
                            "is_regression": bool(is_reg),
                            "notes": "",
                        }
                    )

        return stored_findings_by_target

    def update_batch_files(self, batch_id: str, files: list[str], total_bytes: int, poc_count: int | None = None) -> None:
        now = self._now_iso()
        with self._conn() as conn:
            if poc_count is not None:
                conn.execute(
                    "UPDATE batches SET updated_at = ?, files_json = ?, total_bytes = ?, poc_count = ? WHERE batch_id = ?",
                    (now, json.dumps(files), total_bytes, poc_count, batch_id),
                )
            else:
                conn.execute(
                    "UPDATE batches SET updated_at = ?, files_json = ?, total_bytes = ? WHERE batch_id = ?",
                    (now, json.dumps(files), total_bytes, batch_id),
                )

    def refresh_batch_metrics(self, batch_id: str, scans: list[Any], files: list[str], total_bytes: int) -> None:
        """Recalculate batch severity counts, posture score, and overall risk after finding edits/re-render."""
        now = self._now_iso()
        sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        posture_scores: list[int] = []
        for sc in scans:
            for f in sc.findings:
                sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1
            score, _ = sc.posture_score()
            posture_scores.append(score)
        avg_score = round(sum(posture_scores) / len(posture_scores)) if posture_scores else 100
        overall_risk = "INFORMATIONAL"
        for lvl in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            if sev_counts[lvl] > 0:
                overall_risk = lvl
                break
        with self._conn() as conn:
            conn.execute(
                """
                UPDATE batches SET
                    updated_at = ?, finding_count = ?, critical_count = ?, high_count = ?,
                    medium_count = ?, low_count = ?, info_count = ?, posture_score = ?,
                    overall_risk = ?, files_json = ?, total_bytes = ?
                WHERE batch_id = ?
                """,
                (
                    now,
                    sum(sev_counts.values()),
                    sev_counts["CRITICAL"],
                    sev_counts["HIGH"],
                    sev_counts["MEDIUM"],
                    sev_counts["LOW"],
                    sev_counts["INFO"],
                    avg_score,
                    overall_risk,
                    json.dumps(files),
                    total_bytes,
                    batch_id,
                ),
            )

    def sync_disk_batches(self, output_base: str, valid_name_fn) -> None:
        if not os.path.isdir(output_base):
            return
        with self._conn() as conn:
            existing = {r["batch_id"] for r in conn.execute("SELECT batch_id FROM batches").fetchall()}
            for name in os.listdir(output_base):
                if name in existing or not valid_name_fn(name):
                    continue
                bdir = os.path.join(output_base, name)
                if not os.path.isdir(bdir):
                    continue
                files = sorted(f for f in os.listdir(bdir) if f.endswith((".docx", ".pdf")))
                if not files:
                    continue
                mtime = os.path.getmtime(bdir)
                dt_str = datetime.datetime.fromtimestamp(mtime).strftime("%Y-%m-%d %H:%M:%S")
                total_bytes = sum(
                    os.path.getsize(os.path.join(bdir, f))
                    for f in files
                    if os.path.isfile(os.path.join(bdir, f))
                )
                conn.execute(
                    """
                    INSERT OR IGNORE INTO batches (
                        batch_id, created_at, updated_at, primary_target, target_count,
                        total_bytes, output_dir, files_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (name, dt_str, dt_str, name, max(1, len([f for f in files if f.endswith(".pdf")])), total_bytes, bdir, json.dumps(files)),
                )

    def list_batches(self, limit: int = 25) -> list[dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM batches ORDER BY updated_at DESC, created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            try:
                d["files"] = json.loads(d.pop("files_json", "[]"))
            except Exception:
                d["files"] = []
            d.pop("targets_json", None)
            out.append(d)
        return out

    def get_batch(self, batch_id: str) -> dict[str, Any] | None:
        with self._conn() as conn:
            r = conn.execute("SELECT * FROM batches WHERE batch_id = ?", (batch_id,)).fetchone()
        if not r:
            return None
        d = dict(r)
        try:
            d["files"] = json.loads(d.pop("files_json", "[]"))
        except Exception:
            d["files"] = []
        try:
            d["targets"] = json.loads(d.pop("targets_json", "[]"))
        except Exception:
            d["targets"] = []
        return d

    def delete_batch(self, batch_id: str) -> bool:
        with self._conn() as conn:
            cur = conn.execute("DELETE FROM batches WHERE batch_id = ?", (batch_id,))
            return cur.rowcount > 0

    def list_findings(
        self,
        batch_id: str | None = None,
        target: str | None = None,
        status: str | None = None,
        severity: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        clauses = ["1=1"]
        params: list[Any] = []
        if batch_id:
            clauses.append("batch_id = ?")
            params.append(batch_id)
        if target:
            clauses.append("target = ?")
            params.append(target)
        if status and status in VALID_FINDING_STATUSES:
            clauses.append("status = ?")
            params.append(status)
        if severity:
            clauses.append("severity = ?")
            params.append(severity.upper())
        params.append(limit)
        sql = f"SELECT * FROM findings WHERE {' AND '.join(clauses)} ORDER BY id DESC LIMIT ?"
        with self._conn() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]

    def get_finding(self, finding_id: int) -> dict[str, Any] | None:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
        return dict(row) if row else None

    def update_finding(
        self,
        finding_id: int,
        status: str | None = None,
        severity: str | None = None,
        notes: str | None = None,
        updated_by: str = "auditor",
    ) -> dict[str, Any] | None:
        now = self._now_iso()
        with self._conn() as conn:
            existing = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
            if not existing:
                return None
            new_status = existing["status"]
            if status is not None:
                st = status.upper().strip()
                if st not in VALID_FINDING_STATUSES:
                    raise ValueError(f"Status remediasi tidak valid: {status}")
                new_status = st
            new_sev = existing["severity"]
            if severity is not None:
                sv = severity.upper().strip()
                if sv not in VALID_SEVERITIES:
                    raise ValueError(f"Severity tidak valid: {severity}")
                new_sev = sv
            new_notes = existing["notes"] if notes is None else str(notes)[:2000]
            conn.execute(
                "UPDATE findings SET status = ?, severity = ?, notes = ?, updated_at = ?, updated_by = ? WHERE id = ?",
                (new_status, new_sev, new_notes, now, updated_by, finding_id),
            )
            updated = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
        return dict(updated) if updated else None

    def update_finding_status(
        self,
        finding_id: int,
        status: str,
        notes: str | None = None,
        updated_by: str = "auditor",
    ) -> dict[str, Any] | None:
        return self.update_finding(finding_id, status=status, notes=notes, updated_by=updated_by)

    def compare_batches(self, base_batch_id: str, head_batch_id: str) -> dict[str, Any] | None:
        """Compare baseline batch vs head (re-test) batch across finding hashes & posture score."""
        base = self.get_batch(base_batch_id)
        head = self.get_batch(head_batch_id)
        if not base or not head:
            return None

        with self._conn() as conn:
            base_rows = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM findings WHERE batch_id = ? AND status != 'FALSE_POSITIVE'",
                    (base_batch_id,),
                ).fetchall()
            ]
            head_rows = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM findings WHERE batch_id = ? AND status != 'FALSE_POSITIVE'",
                    (head_batch_id,),
                ).fetchall()
            ]

        base_map = {r["finding_hash"]: r for r in base_rows}
        head_map = {r["finding_hash"]: r for r in head_rows}

        new_findings = [head_map[h] for h in head_map if h not in base_map]
        resolved_findings = [base_map[h] for h in base_map if h not in head_map]
        persistent_findings = [head_map[h] for h in head_map if h in base_map]

        score_delta = int(head.get("posture_score", 100)) - int(base.get("posture_score", 100))
        return {
            "base": base,
            "head": head,
            "score_delta": score_delta,
            "summary": {
                "base_total": len(base_rows),
                "head_total": len(head_rows),
                "new_count": len(new_findings),
                "resolved_count": len(resolved_findings),
                "persistent_count": len(persistent_findings),
            },
            "new_findings": new_findings,
            "resolved_findings": resolved_findings,
            "persistent_findings": persistent_findings,
        }

    def get_trends(self, target: str | None = None, limit: int = 20) -> dict[str, Any]:
        with self._conn() as conn:
            if target:
                batch_rows = conn.execute(
                    """
                    SELECT batch_id, created_at, primary_target, finding_count, critical_count,
                           high_count, medium_count, low_count, info_count, posture_score, overall_risk
                    FROM batches
                    WHERE primary_target = ?
                    ORDER BY created_at DESC LIMIT ?
                    """,
                    (target, limit),
                ).fetchall()
                f_rows = conn.execute(
                    "SELECT status, COUNT(*) as cnt FROM findings WHERE target = ? GROUP BY status",
                    (target,),
                ).fetchall()
                reg_count = conn.execute(
                    "SELECT COUNT(*) FROM findings WHERE target = ? AND is_regression = 1",
                    (target,),
                ).fetchone()[0]
            else:
                batch_rows = conn.execute(
                    """
                    SELECT batch_id, created_at, primary_target, finding_count, critical_count,
                           high_count, medium_count, low_count, info_count, posture_score, overall_risk
                    FROM batches
                    ORDER BY created_at DESC LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
                f_rows = conn.execute(
                    "SELECT status, COUNT(*) as cnt FROM findings GROUP BY status"
                ).fetchall()
                reg_count = conn.execute(
                    "SELECT COUNT(*) FROM findings WHERE is_regression = 1"
                ).fetchone()[0]

            total_batches = conn.execute("SELECT COUNT(*) FROM batches").fetchone()[0]
            top_targets = conn.execute(
                """
                SELECT target, COUNT(*) as total,
                       SUM(CASE WHEN status = 'FIXED' THEN 1 ELSE 0 END) as fixed_cnt,
                       SUM(CASE WHEN severity = 'CRITICAL' AND status NOT IN ('FIXED', 'FALSE_POSITIVE') THEN 1 ELSE 0 END) as open_crit
                FROM findings
                GROUP BY target
                ORDER BY open_crit DESC, total DESC
                LIMIT 10
                """
            ).fetchall()

        status_summary = {s: 0 for s in VALID_FINDING_STATUSES}
        for r in f_rows:
            status_summary[r["status"]] = r["cnt"]

        timeline = [dict(r) for r in reversed(batch_rows)]
        avg_posture = round(sum(x["posture_score"] for x in timeline) / len(timeline)) if timeline else 100
        return {
            "total_batches": total_batches,
            "avg_posture_score": avg_posture,
            "regression_count": reg_count,
            "remediation_summary": status_summary,
            "timeline": timeline,
            "top_targets": [dict(r) for r in top_targets],
        }

    # --- Login Brute-Force Rate Limiting ---

    def is_login_rate_limited(self, key: str) -> bool:
        cutoff = time.time() - LOGIN_WINDOW_SECONDS
        with self._conn() as conn:
            conn.execute("DELETE FROM login_attempts WHERE ts < ?", (cutoff,))
            cnt = conn.execute(
                "SELECT COUNT(*) FROM login_attempts WHERE key = ? AND ts >= ?",
                (key, cutoff),
            ).fetchone()[0]
        return cnt >= LOGIN_MAX_ATTEMPTS

    def record_login_failure(self, key: str) -> None:
        now = time.time()
        with self._conn() as conn:
            conn.execute("INSERT INTO login_attempts (key, ts) VALUES (?, ?)", (key, now))

    def clear_login_failures(self, key: str) -> None:
        with self._conn() as conn:
            conn.execute("DELETE FROM login_attempts WHERE key = ?", (key,))

    # --- RBAC Users, Sessions & Audit Log ---

    def ensure_user(self, username: str, password: str, role: str = "admin", display_name: str = "") -> None:
        uname = username.strip()
        if not uname or not password:
            return
        r = role if role in VALID_ROLES else "auditor"
        with self._conn() as conn:
            existing = conn.execute("SELECT username FROM users WHERE username = ?", (uname,)).fetchone()
            if not existing:
                conn.execute(
                    "INSERT INTO users (username, password_hash, role, display_name, created_at) VALUES (?, ?, ?, ?, ?)",
                    (uname, hash_password(password), r, display_name or uname, self._now_iso()),
                )

    def create_or_update_user(self, username: str, password: str, role: str = "auditor", display_name: str = "") -> dict[str, str]:
        uname = username.strip()
        if not uname or len(uname) > 64 or not all(c.isalnum() or c in "._-" for c in uname):
            raise ValueError("Username tidak valid (hanya huruf/angka/._-, maks 64 karakter).")
        if len(password) < 6:
            raise ValueError("Password minimal 6 karakter.")
        r = role.lower().strip()
        if r not in VALID_ROLES:
            raise ValueError(f"Role harus salah satu dari: {', '.join(VALID_ROLES)}")
        now = self._now_iso()
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO users (username, password_hash, role, display_name, created_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(username) DO UPDATE SET
                    password_hash = excluded.password_hash,
                    role = excluded.role,
                    display_name = excluded.display_name
                """,
                (uname, hash_password(password), r, display_name or uname, now),
            )
        return {"username": uname, "role": r, "display_name": display_name or uname}

    def authenticate_user(self, username: str, password: str) -> dict[str, Any] | None:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM users WHERE username = ?", (username.strip(),)).fetchone()
        if not row:
            return None
        if not verify_password(password, row["password_hash"]):
            return None
        return {
            "username": row["username"],
            "role": row["role"],
            "display_name": row["display_name"],
        }

    def list_users(self) -> list[dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT username, role, display_name, created_at FROM users ORDER BY created_at ASC"
            ).fetchall()
        return [dict(r) for r in rows]

    def user_count(self) -> int:
        with self._conn() as conn:
            return conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]

    def delete_user(self, username: str) -> bool:
        with self._conn() as conn:
            cur = conn.execute("DELETE FROM users WHERE username = ?", (username.strip(),))
            return cur.rowcount > 0

    def create_session(self, username: str, role: str, ttl_hours: int = 12) -> dict[str, str]:
        token = secrets.token_urlsafe(32)
        csrf_token = secrets.token_urlsafe(24)
        now = datetime.datetime.now()
        exp = now + datetime.timedelta(hours=ttl_hours)
        with self._conn() as conn:
            conn.execute(
                "INSERT INTO sessions (token, username, role, csrf_token, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
                (
                    token,
                    username,
                    role,
                    csrf_token,
                    now.strftime("%Y-%m-%d %H:%M:%S"),
                    exp.strftime("%Y-%m-%d %H:%M:%S"),
                ),
            )
        return {"token": token, "csrf_token": csrf_token, "username": username, "role": role}

    def get_session(self, token: str) -> dict[str, str] | None:
        if not token:
            return None
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM sessions WHERE token = ?", (token,)).fetchone()
            if not row:
                return None
            now_str = self._now_iso()
            if row["expires_at"] < now_str:
                conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
                return None
        return {
            "token": row["token"],
            "username": row["username"],
            "role": row["role"],
            "csrf_token": row["csrf_token"],
        }

    def delete_session(self, token: str) -> None:
        if not token:
            return
        with self._conn() as conn:
            conn.execute("DELETE FROM sessions WHERE token = ?", (token,))

    def log_audit(self, username: str, role: str, action: str, detail: str = "", ip_addr: str = "") -> None:
        with self._conn() as conn:
            conn.execute(
                "INSERT INTO audit_logs (created_at, username, role, action, detail, ip_addr) VALUES (?, ?, ?, ?, ?, ?)",
                (self._now_iso(), username or "anonymous", role or "none", action[:120], detail[:500], ip_addr[:64]),
            )

    def list_audit_logs(self, limit: int = 80) -> list[dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT id, created_at, username, role, action, detail, ip_addr FROM audit_logs ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    # --- Persistent Async Background Jobs (Multi-Worker Safe) ---

    def create_job(self, job_id: str, progress: str = "Memulai analisis...") -> None:
        now = self._now_iso()
        with self._conn() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO jobs (job_id, status, progress, result_json, error, created_at, updated_at) VALUES (?, 'running', ?, '', '', ?, ?)",
                (job_id, progress, now, now),
            )
            conn.execute(
                "DELETE FROM jobs WHERE job_id NOT IN (SELECT job_id FROM jobs ORDER BY created_at DESC LIMIT 200)"
            )

    def update_job(
        self,
        job_id: str,
        status: str,
        progress: str,
        result: dict[str, Any] | None = None,
        error: str | None = None,
    ) -> None:
        now = self._now_iso()
        res_json = json.dumps(result, ensure_ascii=False) if result is not None else ""
        with self._conn() as conn:
            conn.execute(
                "UPDATE jobs SET status = ?, progress = ?, result_json = ?, error = ?, updated_at = ? WHERE job_id = ?",
                (status, progress, res_json, error or "", now, job_id),
            )

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
        if not row:
            return None
        res_obj = None
        if row["result_json"]:
            try:
                res_obj = json.loads(row["result_json"])
            except Exception:
                res_obj = None
        return {
            "job_id": row["job_id"],
            "status": row["status"],
            "progress": row["progress"],
            "result": res_obj,
            "error": row["error"] or None,
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    # --- Automatic Batch Retention Cleanup ---

    def prune_old_batches(self, retention_days: int, resolve_dir_fn) -> list[str]:
        """Delete batches older than retention_days from SQLite and disk safely."""
        if retention_days <= 0:
            return []
        import shutil

        cutoff_dt = datetime.datetime.now() - datetime.timedelta(days=retention_days)
        cutoff_str = cutoff_dt.strftime("%Y-%m-%d %H:%M:%S")
        pruned: list[str] = []
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT batch_id FROM batches WHERE updated_at < ?",
                (cutoff_str,),
            ).fetchall()
            for r in rows:
                bid = r["batch_id"]
                bdir = resolve_dir_fn(bid)
                conn.execute("DELETE FROM batches WHERE batch_id = ?", (bid,))
                if bdir and os.path.isdir(bdir):
                    shutil.rmtree(bdir, ignore_errors=True)
                pruned.append(bid)
        return pruned
