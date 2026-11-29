"""Indonesian ISP / TrustPositif / Komdigi block checker (run from local PC in Indonesia)."""

from __future__ import annotations

import asyncio
import socket
from collections.abc import Callable
from typing import Any

import httpx

from app.db import Database
from app.verifier import BROWSER_HEADERS

# Domain yang secara konsisten diblokir TrustPositif/Komdigi di ISP Indonesia
DEFAULT_CANARY_DOMAIN = "reddit.com"

# Known Indonesian ISP DNS sinkhole / TrustPositif block IPs
TRUSTPOSITIF_SINKHOLE_IPS = {
    "36.86.63.185",     # Telkom / TrustPositif
    "118.97.115.30",    # Telkom Mercusuar
    "114.6.128.4",      # Indosat
    "180.131.144.144",  # Nawala / DNS Nawala
    "180.131.145.145",
    "103.28.148.200",
    "127.0.0.1",
    "0.0.0.0",
}

# Signatures of Indonesian ISP / Komdigi block pages
BLOCK_PAGE_SIGNATURES = (
    "trustpositif",
    "internetpositif",
    "internet positif",
    "internetbaik",
    "internet baik",
    "block.uzone.id",
    "mercusuar.uzone.id",
    "positif.telkomsel",
    "situs ini diblokir",
    "situs yang anda tuju diblokir",
    "akses diblokir",
    "kementerian komunikasi",
    "komdigi",
    "kominfo",
    "undang-undang nomor 11 tahun 2008",
    "peraturan menteri komunikasi",
)


def _resolve_ips(domain: str) -> list[str]:
    """Resolve IPv4 addresses for a domain using the local Indonesian ISP DNS."""
    infos = socket.getaddrinfo(domain, None, family=socket.AF_INET)
    return sorted({info[4][0] for info in infos})


async def check_isp_canary(domain: str = DEFAULT_CANARY_DOMAIN) -> tuple[bool, str]:
    """Check whether local DNS/ISP actively blocks a known Komdigi-blocked canary domain.

    Returns (isp_filter_active, detail_message).
    """
    try:
        ips = await asyncio.to_thread(_resolve_ips, domain)
    except socket.gaierror as exc:
        return True, f"Canary '{domain}' gagal resolve (DNS blokir aktif: {exc})"

    sinkholed = [ip for ip in ips if ip in TRUSTPOSITIF_SINKHOLE_IPS]
    if sinkholed:
        return True, f"Canary '{domain}' terkena DNS sinkhole ISP ({', '.join(sinkholed)})"

    async with httpx.AsyncClient(
        headers=BROWSER_HEADERS,
        timeout=8.0,
        follow_redirects=True,
        verify=False,
    ) as client:
        try:
            resp = await client.get(f"https://{domain}")
            final_url_lower = str(resp.url).lower()
            body_lower = resp.text[:4000].lower()
            for sig in BLOCK_PAGE_SIGNATURES:
                if sig in final_url_lower or sig in body_lower:
                    return True, f"Canary '{domain}' diarahkan ke halaman blokir ISP ('{sig}')"
            if resp.status_code < 400:
                return (
                    False,
                    f"Canary '{domain}' TEMBUS (HTTP {resp.status_code}) — kemungkinan PC memakai DNS publik/DoH/VPN",
                )
            return True, f"Canary '{domain}' tidak dapat diakses (HTTP {resp.status_code})"
        except httpx.HTTPError as exc:
            return True, f"Canary '{domain}' terblokir/DPI reset ({type(exc).__name__})"


async def _check_one_isp(
    row: dict[str, Any],
    *,
    client: httpx.AsyncClient,
    db: Database,
    semaphore: asyncio.Semaphore,
    stats: dict[str, int],
    on_progress: Callable[[dict[str, int]], None] | None = None,
) -> None:
    async with semaphore:
        candidate_id = int(row["id"])
        domain = str(row["domain"])
        url = str(row["original_url"])

        try:
            # 1. DNS sinkhole check
            try:
                ips = await asyncio.to_thread(_resolve_ips, domain)
            except socket.gaierror as exc:
                await db.update_isp_check(
                    candidate_id,
                    accessible=False,
                    note=f"DNS resolution failed (likely NXDOMAIN/blocked): {exc}",
                )
                stats["blocked"] += 1
                return

            sinkholed = [ip for ip in ips if ip in TRUSTPOSITIF_SINKHOLE_IPS]
            if sinkholed:
                await db.update_isp_check(
                    candidate_id,
                    accessible=False,
                    note=f"DNS sinkhole detected: {', '.join(sinkholed)}",
                )
                stats["blocked"] += 1
                return

            # 2. HTTP / DPI / Redirect block-page check (with http:// fallback)
            targets = [url]
            if url.startswith("https://"):
                targets.append("http://" + url[len("https://") :])

            last_exc: httpx.HTTPError | None = None
            resp: httpx.Response | None = None
            for target in targets:
                try:
                    resp = await client.get(target)
                    break
                except httpx.HTTPError as exc:
                    last_exc = exc
                    continue

            if resp is None:
                await db.update_isp_check(
                    candidate_id,
                    accessible=False,
                    note=f"Connection/DPI reset from ID ISP: {type(last_exc).__name__ if last_exc else 'HTTPError'}",
                )
                stats["blocked"] += 1
                return

            final_url_lower = str(resp.url).lower()
            body_lower = resp.text[:4000].lower()

            for sig in BLOCK_PAGE_SIGNATURES:
                if sig in final_url_lower or sig in body_lower:
                    await db.update_isp_check(
                        candidate_id,
                        accessible=False,
                        note=f"ISP block page detected ('{sig}')",
                    )
                    stats["blocked"] += 1
                    return

            if resp.status_code < 400:
                await db.update_isp_check(
                    candidate_id,
                    accessible=True,
                    note=f"Accessible from ID ISP (HTTP {resp.status_code})",
                )
                stats["accessible"] += 1
            else:
                await db.update_isp_check(
                    candidate_id,
                    accessible=False,
                    note=f"HTTP error {resp.status_code} from ID ISP",
                )
                stats["blocked"] += 1
        finally:
            stats["done"] += 1
            if on_progress is not None:
                on_progress(stats)


async def check_isp_accessibility(
    db: Database,
    *,
    limit: int = 100,
    recheck: bool = False,
    concurrency: int = 10,
    on_progress: Callable[[dict[str, int]], None] | None = None,
) -> dict[str, int]:
    """Check VERIFIED_ILLEGAL candidates from the local Indonesian network."""
    rows = await db.get_candidates_for_isp_check(limit=limit, recheck=recheck)
    stats = {"checked": len(rows), "done": 0, "accessible": 0, "blocked": 0}
    if not rows:
        return stats

    semaphore = asyncio.Semaphore(concurrency)
    async with httpx.AsyncClient(
        headers=BROWSER_HEADERS,
        timeout=10.0,
        follow_redirects=True,
        verify=False,
    ) as client:
        tasks = [
            _check_one_isp(
                row,
                client=client,
                db=db,
                semaphore=semaphore,
                stats=stats,
                on_progress=on_progress,
            )
            for row in rows
        ]
        await asyncio.gather(*tasks)

    return stats
