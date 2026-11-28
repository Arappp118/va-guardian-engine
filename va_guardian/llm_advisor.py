#!/usr/bin/env python3
"""
Optional External AI LLM Narrative & Remediation Advisor for VA-GUARDIAN v1.0.
Supports OpenAI-compatible APIs, Google Gemini, and local Ollama instances.
Automatically redacts raw secrets/tokens before outbound prompt construction and
gracefully falls back to the built-in offline Indonesian rule engine on any error.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any

import httpx

SECRET_REDACT_PATTERNS = [
    re.compile(r"AIza[0-9A-Za-z\-_]{20,}"),
    re.compile(r"\b\d{8,10}:[0-9A-Za-z_-]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|sk_live|xnd_production|Mid-server-|SB-Mid-server-)[A-Za-z0-9_-]{12,}\b"),
    re.compile(r"(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis)://[^/\s:@]+:[^@\s]+@[^\s\"']+", re.I),
]


def redact_secrets(text: str) -> str:
    """Mask raw credentials/tokens before sending summary context to external LLM APIs."""
    out = text
    for pat in SECRET_REDACT_PATTERNS:
        out = pat.sub("[REDACTED_SECRET]", out)
    return out


def get_llm_config(override: dict[str, Any] | None = None) -> dict[str, Any]:
    ov = override or {}
    provider = str(ov.get("provider") or os.environ.get("VA_LLM_PROVIDER", "none")).strip().lower()
    if provider in {"", "off", "disabled", "false", "0"}:
        provider = "none"

    default_models = {
        "openai": "gpt-4o-mini",
        "gemini": "gemini-2.5-flash",
        "ollama": "llama3.1:8b",
    }
    default_urls = {
        "openai": "https://api.openai.com/v1",
        "gemini": "https://generativelanguage.googleapis.com/v1beta",
        "ollama": "http://127.0.0.1:11434",
    }

    model = str(ov.get("model") or os.environ.get("VA_LLM_MODEL") or default_models.get(provider, "")).strip()
    base_url = str(ov.get("base_url") or os.environ.get("VA_LLM_BASE_URL") or default_urls.get(provider, "")).strip().rstrip("/")
    api_key = str(ov.get("api_key") or os.environ.get("VA_LLM_API_KEY") or "").strip()
    try:
        timeout = float(ov.get("timeout") or os.environ.get("VA_LLM_TIMEOUT") or 18.0)
    except ValueError:
        timeout = 18.0

    configured = provider != "none" and (provider == "ollama" or bool(api_key))
    return {
        "provider": provider,
        "model": model,
        "base_url": base_url,
        "api_key": api_key,
        "timeout": max(3.0, min(timeout, 60.0)),
        "configured": configured,
    }


def get_public_llm_status(override: dict[str, Any] | None = None) -> dict[str, Any]:
    cfg = get_llm_config(override)
    return {
        "provider": cfg["provider"],
        "model": cfg["model"],
        "base_url": cfg["base_url"],
        "configured": cfg["configured"],
        "has_api_key": bool(cfg["api_key"]),
    }


def _call_llm_raw(prompt: str, cfg: dict[str, Any]) -> str:
    provider = cfg["provider"]
    timeout = cfg["timeout"]

    if provider == "openai":
        url = f"{cfg['base_url']}/chat/completions"
        headers = {
            "Authorization": f"Bearer {cfg['api_key']}",
            "Content-Type": "application/json",
        }
        body = {
            "model": cfg["model"],
            "temperature": 0.2,
            "messages": [
                {
                    "role": "system",
                    "content": "Anda adalah Principal Cyber Security Auditor berbahasa Indonesia yang menyusun laporan Vulnerability Assessment formal.",
                },
                {"role": "user", "content": prompt},
            ],
        }
        with httpx.Client(timeout=timeout) as client:
            resp = client.post(url, headers=headers, json=body)
            resp.raise_for_status()
            data = resp.json()
            return str(data["choices"][0]["message"]["content"]).strip()

    if provider == "gemini":
        url = f"{cfg['base_url']}/models/{cfg['model']}:generateContent?key={cfg['api_key']}"
        body = {
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {"temperature": 0.2},
        }
        with httpx.Client(timeout=timeout) as client:
            resp = client.post(url, json=body)
            resp.raise_for_status()
            data = resp.json()
            cands = data.get("candidates") or []
            if not cands:
                raise RuntimeError("Gemini returned empty candidates")
            parts = cands[0].get("content", {}).get("parts", [])
            return "".join(str(p.get("text", "")) for p in parts).strip()

    if provider == "ollama":
        url = f"{cfg['base_url']}/api/chat"
        body = {
            "model": cfg["model"],
            "stream": False,
            "messages": [
                {
                    "role": "system",
                    "content": "Anda adalah Principal Cyber Security Auditor berbahasa Indonesia.",
                },
                {"role": "user", "content": prompt},
            ],
        }
        with httpx.Client(timeout=timeout) as client:
            resp = client.post(url, json=body)
            resp.raise_for_status()
            data = resp.json()
            return str(data.get("message", {}).get("content", "")).strip()

    raise RuntimeError(f"Unsupported LLM provider: {provider}")


def _extract_json_block(text: str) -> dict[str, Any] | None:
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    try:
        obj = json.loads(cleaned)
        if isinstance(obj, dict):
            return obj
    except Exception:
        m = re.search(r"\{.*\}", cleaned, re.S)
        if m:
            try:
                obj = json.loads(m.group(0))
                if isinstance(obj, dict):
                    return obj
            except Exception:
                pass
    return None


def enrich_scan_with_llm(scan: Any, config_override: dict[str, Any] | None = None) -> dict[str, Any]:
    """
    Optionally enrich TargetScanResult with executive narrative and stack-specific remediation.
    Always falls back cleanly without failing report generation.
    """
    cfg = get_llm_config(config_override)
    if not cfg["configured"]:
        return {
            "enhanced": False,
            "mode": "offline_rule_based",
            "provider": cfg["provider"],
            "error": None,
        }

    top_findings = [
        {
            "severity": f.severity,
            "title": redact_secrets(f.title),
            "cwe": f.cwe,
            "loc": redact_secrets(f.loc),
            "category": f.category,
        }
        for f in scan.findings[:8]
    ]
    score, grade = scan.posture_score()
    prompt_payload = {
        "target": scan.target,
        "instansi": scan.instansi,
        "tech_stack": getattr(scan, "tech_stack", []),
        "posture_score": f"{score}/100 (Grade {grade})",
        "stats": scan.raw_stats,
        "top_findings": top_findings,
    }
    prompt = (
        "Berdasarkan ringkasan hasil Vulnerability Assessment berikut (data rahasia sudah disamarkan), "
        "buatkan JSON valid tanpa teks di luar JSON dengan skema:\n"
        '{"executive_narrative": "1 paragraf ringkasan eksekutif strategis berbahasa Indonesia formal (maks 110 kata)", '
        '"stack_recommendations": ["maksimal 4 poin rekomendasi teknis spesifik sesuai tech_stack & temuan teratas"]}\n\n'
        f"DATA_AUDIT:\n{json.dumps(prompt_payload, ensure_ascii=False)}"
    )

    try:
        raw_reply = _call_llm_raw(prompt, cfg)
        parsed = _extract_json_block(raw_reply)
        if parsed and parsed.get("executive_narrative"):
            scan.ai_summary = str(parsed["executive_narrative"]).strip()[:1400]
            recs = parsed.get("stack_recommendations") or []
            if isinstance(recs, list):
                scan.ai_recommendations = [str(r).strip()[:320] for r in recs[:5] if str(r).strip()]
        else:
            scan.ai_summary = raw_reply[:1200]
        scan.ai_provider = f"{cfg['provider']}:{cfg['model']}"
        return {
            "enhanced": True,
            "mode": "llm_enriched",
            "provider": cfg["provider"],
            "model": cfg["model"],
            "error": None,
        }
    except Exception as exc:
        return {
            "enhanced": False,
            "mode": "fallback_offline",
            "provider": cfg["provider"],
            "model": cfg["model"],
            "error": str(exc)[:220],
        }


def test_llm_connection(config_override: dict[str, Any] | None = None) -> dict[str, Any]:
    cfg = get_llm_config(config_override)
    if not cfg["configured"]:
        return {
            "ok": False,
            "provider": cfg["provider"],
            "message": "Provider LLM belum dikonfigurasi (mode offline rule-based aktif).",
        }
    try:
        reply = _call_llm_raw('Balas hanya dengan kata: "VA_GUARDIAN_LLM_OK"', cfg)
        return {
            "ok": True,
            "provider": cfg["provider"],
            "model": cfg["model"],
            "message": f"Koneksi berhasil ({cfg['provider']} / {cfg['model']}): {reply[:80]}",
        }
    except Exception as exc:
        return {
            "ok": False,
            "provider": cfg["provider"],
            "model": cfg["model"],
            "message": f"Koneksi gagal (fallback offline tetap siap): {exc}",
        }
