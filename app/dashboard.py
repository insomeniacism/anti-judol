"""Encrypted static analyst dashboard data builder (AES-256-GCM + PBKDF2)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.db import Database

PBKDF2_ITERATIONS = 210_000

COMPOUND_SUFFIXES = (
    "pages.dev",
    "workers.dev",
    "vercel.app",
    "netlify.app",
    "blogspot.com",
    "wordpress.com",
    "github.io",
    "firebaseapp.com",
    "web.app",
    "co.id",
    "my.id",
    "web.id",
    "biz.id",
    "or.id",
    "ac.id",
    "sch.id",
    "go.id",
    "com.br",
    "co.uk",
)


def extract_tld(domain: str) -> str:
    """Extract normalized TLD or common PaaS hosting suffix (e.g. .pages.dev, .com)."""
    d = domain.strip().lower().rstrip(".")
    for suffix in COMPOUND_SUFFIXES:
        if d == suffix or d.endswith("." + suffix):
            return "." + suffix
    parts = d.split(".")
    if len(parts) >= 2:
        return "." + parts[-1]
    return d or "unknown"


def encrypt_payload(payload: dict[str, Any], passphrase: str) -> dict[str, Any]:
    """Encrypt a JSON-serializable dict with PBKDF2-HMAC-SHA256 + AES-256-GCM.

    Output format is directly decryptable in the browser via Web Crypto API.
    """
    if not passphrase or len(passphrase) < 6:
        raise ValueError("DASHBOARD_PASSPHRASE minimal 6 karakter.")

    salt = os.urandom(16)
    iv = os.urandom(12)
    key = hashlib.pbkdf2_hmac(
        "sha256",
        passphrase.encode("utf-8"),
        salt,
        PBKDF2_ITERATIONS,
        dklen=32,
    )
    plaintext = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ciphertext = AESGCM(key).encrypt(iv, plaintext, None)

    return {
        "v": 1,
        "alg": "AES-256-GCM",
        "kdf": "PBKDF2-SHA256",
        "iter": PBKDF2_ITERATIONS,
        "salt": base64.b64encode(salt).decode("ascii"),
        "iv": base64.b64encode(iv).decode("ascii"),
        "ct": base64.b64encode(ciphertext).decode("ascii"),
    }


def decrypt_payload(envelope: dict[str, Any], passphrase: str) -> dict[str, Any]:
    """Decrypt an AES-256-GCM envelope back into a dict (used for verification/tests)."""
    salt = base64.b64decode(envelope["salt"])
    iv = base64.b64decode(envelope["iv"])
    ct = base64.b64decode(envelope["ct"])
    iterations = int(envelope.get("iter", PBKDF2_ITERATIONS))
    key = hashlib.pbkdf2_hmac(
        "sha256",
        passphrase.encode("utf-8"),
        salt,
        iterations,
        dklen=32,
    )
    plaintext = AESGCM(key).decrypt(iv, ct, None)
    return json.loads(plaintext.decode("utf-8"))


def build_dashboard_data(
    db: Database,
    *,
    output_dir: Path,
    passphrase: str,
    max_items: int = 2000,
) -> tuple[Path, dict[str, int]]:
    """Fetch analytics from DB, encrypt with AES-256-GCM, and write data.enc.json."""
    raw = db.get_dashboard_data(max_items=max_items)
    domains: list[str] = raw.pop("illegal_domains", [])
    tld_counts = Counter(extract_tld(d) for d in domains).most_common(10)

    total = sum(raw["by_status"].values())
    payload: dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total": total,
        "by_status": raw["by_status"],
        "by_category": raw["by_category"],
        "isp_summary": raw["isp_summary"],
        "daily_trend": raw["daily_trend"],
        "by_source": raw["by_source"],
        "by_engine": raw["by_engine"],
        "top_tlds": [{"tld": k, "count": v} for k, v in tld_counts],
        "threats": raw["threats"],
    }

    envelope = encrypt_payload(payload, passphrase)
    output_dir.mkdir(parents=True, exist_ok=True)
    out_path = output_dir / "data.enc.json"
    out_path.write_text(json.dumps(envelope, separators=(",", ":")), encoding="utf-8")

    return out_path, {
        "total": total,
        "threats_exported": len(raw["threats"]),
        "bytes": out_path.stat().st_size,
    }
