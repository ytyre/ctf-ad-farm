"""Shared vulnerability register (`FINDINGS.md` + state/findings.jsonl).

The teammate who patches our own services reads FINDINGS.md.  Agents append
via this module (CLI: ``python -m farm findings add ...``), never by hand-editing
the generated Markdown.
"""

from __future__ import annotations

import json
import os
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

WORKSPACE = Path(__file__).resolve().parent.parent
STATE_DIR = WORKSPACE / "state"
JSONL_PATH = STATE_DIR / "findings.jsonl"
MD_PATH = WORKSPACE / "FINDINGS.md"
LOCK_PATH = STATE_DIR / "findings.lock"
ALLOWED_STATUSES = ("hypothesis", "local-proof", "live-proof", "stale")
STATUS_LABEL = {
    "hypothesis": "гипотеза",
    "local-proof": "локально доказано",
    "live-proof": "подтверждено на игре",
    "stale": "устарело/закрыто",
}


@contextmanager
def _lock(timeout: float = 10.0) -> Iterator[None]:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + timeout
    while True:
        try:
            os.mkdir(LOCK_PATH)
            break
        except FileExistsError:
            if time.monotonic() > deadline:
                raise TimeoutError(f"timed out waiting for {LOCK_PATH}")
            time.sleep(0.05)
    try:
        yield
    finally:
        try:
            os.rmdir(LOCK_PATH)
        except OSError:
            pass


def load_findings() -> list[dict[str, Any]]:
    if not JSONL_PATH.exists():
        return []
    rows: list[dict[str, Any]] = []
    for line in JSONL_PATH.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return rows


def _next_id(rows: list[dict[str, Any]]) -> str:
    nums: list[int] = []
    for row in rows:
        fid = str(row.get("id", ""))
        if fid.startswith("F-") and fid[2:].isdigit():
            nums.append(int(fid[2:]))
    return f"F-{(max(nums) + 1) if nums else 1:04d}"


def _md_escape(value: Any) -> str:
    return str(value if value is not None else "").replace("|", "\\|").replace("\n", " ").strip()


def render_markdown(rows: list[dict[str, Any]] | None = None) -> str:
    rows = load_findings() if rows is None else rows
    lines: list[str] = []
    lines.append("# FINDINGS — найденные уязвимости и пути к флагам")
    lines.append("")
    lines.append("_Файл генерируется `python -m farm findings add ...`. Не редактируй вручную: изменения перезапишутся._")
    lines.append("")
    lines.append("Статусы: `hypothesis` — только идея; `local-proof` — синтетический флаг успешно украден локально; "
                 "`live-proof` — реальный флаг успешно снят/сдан на игре; `stale` — версия/баг больше не актуальны.")
    lines.append("")
    counts: dict[str, int] = {}
    for row in rows:
        counts[str(row.get("status", "?"))] = counts.get(str(row.get("status", "?")), 0) + 1
    lines.append("Итого: " + (", ".join(f"{k}={v}" for k, v in sorted(counts.items())) or "пока пусто"))
    lines.append("")
    if rows:
        lines.append("| ID | Service | Version | Status | Title | Where | Exploit |")
        lines.append("|---|---|---|---|---|---|---|")
        for row in rows:
            lines.append(
                "| {id} | {service} | {version} | {status} | {title} | {location} | {exploit} |".format(
                    id=_md_escape(row.get("id")),
                    service=_md_escape(row.get("service")),
                    version=_md_escape(row.get("version", "?")),
                    status=_md_escape(row.get("status")),
                    title=_md_escape(row.get("title")),
                    location=_md_escape(row.get("location")),
                    exploit=_md_escape(row.get("exploit", "")),
                )
            )
        lines.append("")
        for row in rows:
            lines.append(f"## {row.get('id')} — {row.get('title')}")
            lines.append("")
            lines.append(f"- **Service:** {row.get('service')}")
            lines.append(f"- **Version:** {row.get('version', '?')}")
            lines.append(f"- **Status:** `{row.get('status')}` ({STATUS_LABEL.get(str(row.get('status')), '')})")
            lines.append(f"- **Where:** {row.get('location', '')}")
            lines.append(f"- **Exploit:** {row.get('exploit', '')}")
            lines.append(f"- **Created:** {row.get('created_at', '')}")
            if row.get("description"):
                lines.append("")
                lines.append("**Описание / путь до флага:**")
                lines.append("")
                lines.append(str(row.get("description")))
            if row.get("proof"):
                lines.append("")
                lines.append("**Доказательство:**")
                lines.append("")
                lines.append("```text")
                lines.append(str(row.get("proof")))
                lines.append("```")
            if row.get("fix"):
                lines.append("")
                lines.append("**Что чинить (для teammate):**")
                lines.append("")
                lines.append(str(row.get("fix")))
            lines.append("")
    else:
        lines.append("_Пока ни одной записи. Когда агент подтверждает путь до флага — добавь её командой:_")
        lines.append("")
        lines.append("```powershell")
        lines.append(".venv\\Scripts\\python -m farm findings add --service notes --title \"IDOR in GET /api/notes/{id}\" --status local-proof --location \"app.py:42\" --exploit \"exploits/notes/exploit.py\" --proof \"seed_test.py -> TESTFLAG{...} returned\" --description \"...\" --fix \"...\"")
        lines.append("```")
        lines.append("")
    lines.append("---")
    lines.append("_Generated by farm.findings; JSONL source: state/findings.jsonl_")
    return "\n".join(lines) + "\n"


def rebuild_markdown() -> None:
    MD_PATH.write_text(render_markdown(), encoding="utf-8")


def add_finding(
    *,
    service: str,
    title: str,
    status: str = "hypothesis",
    version: str = "auto",
    location: str = "",
    exploit: str = "",
    proof: str = "",
    description: str = "",
    fix: str = "",
    author: str = "",
) -> dict[str, Any]:
    if status not in ALLOWED_STATUSES:
        raise ValueError(f"status must be one of {ALLOWED_STATUSES}")
    with _lock():
        rows = load_findings()
        row = {
            "id": _next_id(rows),
            "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "service": service,
            "version": version,
            "title": title,
            "status": status,
            "location": location,
            "exploit": exploit,
            "proof": proof,
            "description": description,
            "fix": fix,
            "author": author,
        }
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        with JSONL_PATH.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
        MD_PATH.write_text(render_markdown(rows + [row]), encoding="utf-8")
    return row


def update_finding(fid: str, **changes: Any) -> dict[str, Any] | None:
    with _lock():
        rows = load_findings()
        for row in rows:
            if row.get("id") == fid:
                row.update(changes)
                break
        else:
            return None
        JSONL_PATH.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n", encoding="utf-8")
        MD_PATH.write_text(render_markdown(rows), encoding="utf-8")
        return row
