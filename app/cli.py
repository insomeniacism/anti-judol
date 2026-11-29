"""Typer CLI entrypoint for anti-judol-hunter."""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.progress import BarColumn, Progress, SpinnerColumn, TaskProgressColumn, TextColumn
from rich.table import Table

from app.config import get_settings
from app.dashboard import build_dashboard_data
from app.db import CandidateInput, Database
from app.harvester import harvest_once, run_certstream
from app.isp_checker import check_isp_accessibility, check_isp_canary
from app.submitter import export_candidates, run_submitter
from app.url_utils import InvalidURLError, domain_to_url, validate_and_normalize
from app.classifier import AIClassifier
from app.verifier import verify_batch

app = typer.Typer(
    name="anti-judol",
    help="OSINT harvester, async AI verifier, ISP checker, and solo submitter CLI.",
    no_args_is_help=True,
)
console = Console()


@app.callback()
def _setup_logging() -> None:
    """Show router cooldown/disable messages without noisy third-party INFO logs."""
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s")
    logging.getLogger("app").setLevel(logging.INFO)


def _get_db() -> Database:
    settings = get_settings()
    return Database(settings.database_url)


@app.command()
def harvest(
    source: str = typer.Option(
        "crtsh,urlscan",
        help="Comma-separated OSINT sources: crtsh, urlscan",
    ),
    keyword: Optional[list[str]] = typer.Option(
        None,
        "--keyword",
        "-k",
        help="Custom keyword(s) instead of default Indonesian illegal-site list",
    ),
) -> None:
    """Harvest fresh candidate domains from passive OSINT sources."""
    settings = get_settings()
    db = Database(settings.database_url)
    sources = [s.strip().lower() for s in source.split(",") if s.strip()]
    console.print(f"[cyan]Memulai panen OSINT dari: {', '.join(sources)}...[/cyan]")
    stats = asyncio.run(harvest_once(db, settings, sources=sources, keywords=keyword or None))
    console.print("[green]Panen selesai:[/green]", stats)


@app.command()
def certstream(
    duration: int = typer.Option(120, help="Listen duration in seconds"),
) -> None:
    """Listen to real-time Certstream CT logs (best run on local PC)."""
    db = _get_db()
    console.print(f"[cyan]Mendengarkan Certstream selama {duration} detik...[/cyan]")
    inserted = asyncio.run(run_certstream(db, duration_seconds=duration))
    console.print(f"[green]Selesai! Domain baru tersimpan: {inserted}[/green]")


@app.command()
def verify(
    batch_size: Optional[int] = typer.Option(None, help="Candidates per batch"),
    loops: int = typer.Option(1, help="Number of sequential batches to process"),
) -> None:
    """Claim PENDING candidates atomically, check HTTP liveness, and classify with AI."""
    settings = get_settings()
    db = Database(settings.database_url)

    classifier = AIClassifier(settings)
    console.print(
        "[cyan]LLM providers:[/cyan] "
        + ", ".join(f"{p.name}({p.model})" for p in classifier.providers)
    )

    async def _run() -> None:
        for i in range(1, loops + 1):
            res = await verify_batch(db, settings, batch_size=batch_size, classifier=classifier)
            console.print(f"[cyan]Batch {i}/{loops}:[/cyan] {res}")
            if res.get("claimed", 0) == 0:
                console.print("[yellow]Antrean PENDING kosong.[/yellow]")
                break
            if all(p.disabled for p in classifier.providers):
                console.print("[red]Semua LLM provider nonaktif (key/model salah). Jalankan `anti-judol llm-check`.[/red]")
                break

    asyncio.run(_run())


@app.command("llm-check")
def llm_check() -> None:
    """Test every configured LLM provider (key, model, JSON mode, latency)."""
    settings = get_settings()
    try:
        classifier = AIClassifier(settings)
    except ValueError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1)

    async def _run() -> list[tuple[str, str, bool, str, float]]:
        results = await asyncio.gather(*(classifier.probe(p) for p in classifier.providers))
        return [
            (p.name, p.model, ok, info, secs)
            for p, (ok, info, secs) in zip(classifier.providers, results)
        ]

    table = Table(title="LLM Provider Check")
    table.add_column("Provider", style="bold")
    table.add_column("Model")
    table.add_column("Status")
    table.add_column("Detail")
    table.add_column("Latency", justify="right")
    rows = asyncio.run(_run())
    for name, model, ok, info, secs in rows:
        table.add_row(
            name,
            model,
            "[green]OK[/green]" if ok else "[red]GAGAL[/red]",
            info,
            f"{secs:.1f}s",
        )
    console.print(table)
    ok_count = sum(1 for r in rows if r[2])
    console.print(f"[bold]{ok_count}/{len(rows)} provider siap dipakai.[/bold]")
    if ok_count == 0:
        raise typer.Exit(code=1)


@app.command("check-isp")
def check_isp(
    limit: int = typer.Option(100, help="Max VERIFIED_ILLEGAL candidates to check"),
    recheck: bool = typer.Option(False, help="Re-check already checked candidates"),
    concurrency: int = typer.Option(10, help="Concurrent checks"),
    skip_canary: bool = typer.Option(
        False,
        "--skip-canary",
        help="Skip canary check against a known Komdigi-blocked domain",
    ),
) -> None:
    """Check which verified sites are still unblocked by Indonesian ISPs (run in Indonesia)."""
    db = _get_db()

    if not skip_canary:
        filter_active, detail = asyncio.run(check_isp_canary())
        if filter_active:
            console.print(f"[green]Canary ISP OK:[/green] {detail}")
        else:
            console.print(
                f"[bold yellow]PERINGATAN:[/bold yellow] {detail}\n"
                "[yellow]Matikan VPN / DoH / DNS publik (1.1.1.1 / 8.8.8.8) agar hasil cek ISP akurat.[/yellow]"
            )

    console.print(f"[cyan]Mengecek aksesibilitas ISP Indonesia (limit={limit})...[/cyan]")

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
        TextColumn("{task.fields[summary]}"),
        console=console,
    ) as progress:
        task_id = progress.add_task("Cek ISP ID", total=None, summary="")

        def _on_progress(st: dict[str, int]) -> None:
            progress.update(
                task_id,
                total=st["checked"],
                completed=st["done"],
                summary=f"[green]Tembus: {st['accessible']}[/green] | [red]Diblokir: {st['blocked']}[/red]",
            )

        stats = asyncio.run(
            check_isp_accessibility(
                db,
                limit=limit,
                recheck=recheck,
                concurrency=concurrency,
                on_progress=_on_progress,
            )
        )

    console.print("[green]Hasil cek ISP ID:[/green]", stats)


@app.command()
def submit(
    limit: int = typer.Option(50, help="Max candidates to load in this session"),
    only_isp_ok: bool = typer.Option(
        False,
        "--only-isp-ok",
        help="Only show links confirmed accessible from Indonesian ISP",
    ),
) -> None:
    """Interactive rapid-fire CLI: auto-copy best links & mark SUBMITTED on Enter."""
    db = _get_db()
    run_submitter(db, limit=limit, only_isp_accessible=only_isp_ok)


@app.command()
def export(
    output: Optional[Path] = typer.Option(
        None,
        "--output",
        "-o",
        help="Output file path (default: export_judol.<fmt>)",
    ),
    fmt: str = typer.Option(
        "txt",
        "--format",
        "-f",
        help="Export format: txt (1 URL/line) or csv",
    ),
    limit: int = typer.Option(500, help="Max candidates to export"),
    only_isp_ok: bool = typer.Option(
        False,
        "--only-isp-ok",
        help="Only export links confirmed accessible from Indonesian ISP",
    ),
    category: Optional[str] = typer.Option(
        None,
        "--category",
        "-c",
        help="Filter by category (e.g. JUDOL, PINJOL_ILEGAL, SCAM_PHISHING)",
    ),
    mark_submitted: bool = typer.Option(
        False,
        "--mark-submitted",
        help="Mark exported candidates as SUBMITTED in the database",
    ),
) -> None:
    """Bulk-export VERIFIED_ILLEGAL candidates to TXT or CSV."""
    fmt_clean = fmt.strip().lower()
    if fmt_clean not in ("txt", "csv"):
        console.print("[red]Format tidak valid. Gunakan 'txt' atau 'csv'.[/red]")
        raise typer.Exit(code=1)

    target_path = output or Path(f"export_judol.{fmt_clean}")
    db = _get_db()
    written = export_candidates(
        db,
        output_path=target_path,
        fmt=fmt_clean,
        limit=limit,
        only_isp_accessible=only_isp_ok,
        category=category,
        mark_submitted=mark_submitted,
    )
    if written == 0:
        console.print("[yellow]Tidak ada kandidat VERIFIED_ILLEGAL yang cocok untuk diekspor.[/yellow]")
        return

    extra = " dan ditandai SUBMITTED" if mark_submitted else ""
    console.print(f"[green]Berhasil mengekspor {written} URL ke {target_path}{extra}.[/green]")


@app.command("build-dashboard")
def build_dashboard(
    output_dir: Path = typer.Option(
        Path("dashboard"),
        "--output-dir",
        "-o",
        help="Directory where data.enc.json will be written",
    ),
    passphrase: Optional[str] = typer.Option(
        None,
        "--passphrase",
        "-p",
        help="Passphrase for AES-256-GCM encryption (defaults to DASHBOARD_PASSPHRASE env)",
    ),
    max_items: int = typer.Option(
        2000,
        help="Max VERIFIED_ILLEGAL/SUBMITTED rows to include in the threat table",
    ),
) -> None:
    """Build AES-256-GCM encrypted analyst data for the private GitHub Pages dashboard."""
    settings = get_settings()
    secret = (passphrase or settings.dashboard_passphrase or "").strip()
    if len(secret) < 6:
        console.print(
            "[red]Passphrase belum diatur atau kurang dari 6 karakter.[/red] "
            "Set `DASHBOARD_PASSPHRASE` di `.env` / GitHub Secrets atau gunakan `--passphrase`."
        )
        raise typer.Exit(code=1)

    db = Database(settings.database_url)
    out_path, meta = build_dashboard_data(
        db,
        output_dir=output_dir,
        passphrase=secret,
        max_items=max_items,
    )
    size_kb = meta["bytes"] / 1024
    console.print(
        f"[green]Dashboard data terenkripsi selesai:[/green] {out_path} "
        f"({size_kb:.1f} KB · {meta['total']} total · {meta['threats_exported']} ancaman)"
    )


@app.command()
def add(
    url: str = typer.Argument(..., help="URL or domain to validate, normalize, and enqueue"),
    source: str = typer.Option("manual", help="Source label"),
) -> None:
    """Manually validate, normalize, and enqueue a single URL/domain."""
    db = _get_db()
    try:
        norm = validate_and_normalize(domain_to_url(url))
    except InvalidURLError as exc:
        console.print(f"[red]URL tidak valid:[/red] {exc}")
        raise typer.Exit(code=1)

    inserted = asyncio.run(
        db.insert_candidates(
            [
                CandidateInput(
                    normalized_url=norm.normalized_url,
                    original_url=norm.original_url,
                    domain=norm.domain,
                    source=source,
                )
            ]
        )
    )
    if inserted:
        console.print(f"[green]Ditambahkan:[/green] {norm.normalized_url}")
    else:
        console.print(f"[yellow]Duplikat (sudah ada di DB):[/yellow] {norm.normalized_url}")


@app.command()
def stats() -> None:
    """Show database queue & submission statistics."""
    db = _get_db()
    data = db.get_stats()

    table = Table(title="anti-judol-hunter Status")
    table.add_column("Status", style="bold")
    table.add_column("Jumlah", justify="right")
    for k, v in data["by_status"].items():
        table.add_row(k, str(v))
    console.print(table)

    if data["by_category"]:
        cat_table = Table(title="Kategori (VERIFIED_ILLEGAL + SUBMITTED)")
        cat_table.add_column("Kategori", style="bold")
        cat_table.add_column("Jumlah", justify="right")
        for k, v in data["by_category"].items():
            cat_table.add_row(str(k), str(v))
        console.print(cat_table)

    isp = data["isp_summary"]
    console.print(
        f"[bold]ISP ID Status (VERIFIED_ILLEGAL):[/bold] "
        f"[green]Tembus: {isp.get('isp_ok', 0)}[/green] | "
        f"[red]Diblokir: {isp.get('isp_blocked', 0)}[/red] | "
        f"[yellow]Belum Cek: {isp.get('isp_unchecked', 0)}[/yellow]"
    )


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    app()
