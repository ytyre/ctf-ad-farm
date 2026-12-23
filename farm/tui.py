"""Cross-platform Rich terminal monitor for ctf-ad-farm."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from rich import box
from rich.console import Console, Group, RenderableType
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from .telemetry import FarmTelemetry


def _fmt_uptime(sec: int) -> str:
    sec = max(0, int(sec))
    h, rem = divmod(sec, 3600)
    m, s = divmod(rem, 60)
    return f"{h:02d}:{m:02d}:{s:02d}"


def render_dashboard(snapshot: dict[str, Any]) -> RenderableType:
    """Build a crisp Rich renderable from a FarmTelemetry snapshot."""
    meta = snapshot.get("meta") or {}
    kpis = snapshot.get("kpis") or {}
    services = snapshot.get("services") or []
    matrix = snapshot.get("matrix") or {}
    events = snapshot.get("events") or []

    header = Text()
    header.append("ctf-ad-farm ", style="bold bright_cyan")
    mode = str(meta.get("mode") or "journal").upper()
    mode_style = {
        "LIVE": "bold green",
        "DEMO": "bold cyan",
        "DRY-RUN": "bold yellow",
    }.get(mode, "bold magenta")
    header.append(f"[{mode}] ", style=mode_style)
    header.append(f"up={_fmt_uptime(int(meta.get('uptime_sec') or 0))}  ", style="dim")
    header.append(f"accepted={kpis.get('accepted', 0)} ", style="bold green")
    header.append(f"fpm={kpis.get('flags_per_min', 0)} ", style="bold cyan")
    header.append(f"rejected={kpis.get('rejected', 0)} ", style="bold red")
    header.append(f"rate={kpis.get('accept_rate', 100)}% ", style="white")
    header.append(f"workers={kpis.get('active_workers', 0)} ", style="magenta")
    header.append(f"pending={kpis.get('pending', 0)}", style="yellow")

    svc_table = Table(title="Services Summary", box=box.SIMPLE_HEAVY, expand=True)
    svc_table.add_column("Service", style="bold cyan")
    svc_table.add_column("Accepted", justify="right", style="green")
    svc_table.add_column("Rejected", justify="right", style="red")
    svc_table.add_column("Runs", justify="right")
    svc_table.add_column("Errors", justify="right", style="yellow")
    svc_table.add_column("Targets", justify="right")

    if not services:
        svc_table.add_row("—", "0", "0", "0", "0", "0")
    else:
        for svc in services:
            cells = (matrix.get(svc) or {}).values()
            acc = sum(int(c.get("flags_accepted") or 0) for c in cells)
            rej = sum(int(c.get("flags_rejected") or 0) for c in cells)
            runs = sum(int(c.get("runs") or 0) for c in cells)
            errs = sum(int(c.get("errors") or 0) for c in cells)
            svc_table.add_row(svc, str(acc), str(rej), str(runs), str(errs), str(len(cells)))

    ev_table = Table(title="Recent Submissions (masked)", box=box.SIMPLE_HEAVY, expand=True)
    ev_table.add_column("Time", style="dim", width=8)
    ev_table.add_column("Status", width=10)
    ev_table.add_column("Service", style="cyan", width=14)
    ev_table.add_column("Target", width=18)
    ev_table.add_column("Tag", style="dim", width=16)
    ev_table.add_column("Message")

    if not events:
        ev_table.add_row("—", "idle", "—", "—", "—", "waiting for events…")
    else:
        for ev in events[:8]:
            st = str(ev.get("status") or "")
            st_style = {
                "accepted": "bold green",
                "rejected": "bold red",
                "dry-run": "bold yellow",
            }.get(st, "white")
            ev_table.add_row(
                str(ev.get("time_str") or ""),
                Text(st.upper(), style=st_style),
                str(ev.get("service") or ""),
                str(ev.get("target") or ""),
                str(ev.get("flag_tag") or ""),
                str(ev.get("message") or ""),
            )

    return Group(
        Panel(header, border_style="cyan", padding=(0, 1)),
        svc_table,
        ev_table,
    )


def run_watch(journal_path: Path, *, once: bool = False, refresh_sec: float = 1.5) -> int:
    """Tail submissions.jsonl and render a live Rich terminal dashboard."""
    console = Console()
    telemetry = FarmTelemetry(mode="journal", event_name="journal-watch", acs_kind="log")
    offset = telemetry.load_journal_lines(journal_path, 0)
    if once:
        console.print(render_dashboard(telemetry.snapshot()))
        return 0
    try:
        with Live(render_dashboard(telemetry.snapshot()), console=console, refresh_per_second=2) as live:
            while True:
                time.sleep(max(0.25, float(refresh_sec)))
                offset = telemetry.load_journal_lines(journal_path, offset)
                live.update(render_dashboard(telemetry.snapshot()))
    except KeyboardInterrupt:
        return 0
