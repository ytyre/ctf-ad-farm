"""Thread-safe live telemetry store for ctf-ad-farm dashboards (Web & TUI)."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import threading
import time
from collections import deque
from datetime import datetime
from pathlib import Path
from typing import Any


def mask_flag(flag: str) -> str:
    """Return a non-reversible masked identifier for a flag value."""
    return "flag#" + hashlib.sha256(flag.encode("utf-8", errors="replace")).hexdigest()[:10]


def _parse_team_id(target: str) -> tuple[str, str]:
    """Extract (team_id, host) from target label like '7@10.20.7.2'."""
    if not target:
        return "", ""
    if "@" in target:
        team_id, host = target.split("@", 1)
        return team_id.strip(), host.strip()
    return target.strip(), target.strip()


class FarmTelemetry:
    """In-memory snapshot store updated by Dispatcher and Submitter."""

    def __init__(
        self,
        *,
        mode: str = "live",
        event_name: str = "ctf-ad-farm",
        acs_kind: str = "auto",
        bucket_sec: int = 10,
        max_buckets: int = 30,
        max_events: int = 120,
        round_sec: int = 60,
    ) -> None:
        self._lock = threading.Lock()
        self.mode = mode
        self.event_name = event_name
        self.acs_kind = acs_kind
        self.bucket_sec = max(1, int(bucket_sec))
        self.max_buckets = max(6, int(max_buckets))
        self.round_sec = max(5, int(round_sec))
        self.started_at = time.time()

        self._services: dict[str, dict[str, Any]] = {}
        self._teams: dict[str, dict[str, Any]] = {}
        self._plugins: dict[str, dict[str, Any]] = {}
        self._plugin_errors: dict[str, deque[dict[str, Any]]] = {}
        # matrix[service][team_id] = cell dict
        self._matrix: dict[str, dict[str, dict[str, Any]]] = {}
        self._buckets: dict[int, dict[str, int]] = {}
        self._events: deque[dict[str, Any]] = deque(maxlen=max_events)

        self._acs_ok: bool = True
        self._acs_last_poll_ts: float = 0.0
        self._acs_last_error: str = ""
        self._acs_poll_failures: int = 0

        self._accepted_total = 0
        self._rejected_total = 0
        self._dry_run_total = 0
        self._pending = 0
        self._seen = 0
        self._requests = 0
        self._active_workers = 0
        self._total_errors = 0

    def _bucket_index(self, ts: float | None = None) -> int:
        now = time.time() if ts is None else ts
        return int(now // self.bucket_sec)

    def _ensure_bucket(self, idx: int) -> dict[str, int]:
        bucket = self._buckets.get(idx)
        if bucket is None:
            bucket = {"accepted": 0, "rejected": 0, "dry_run": 0}
            self._buckets[idx] = bucket
            cutoff = idx - self.max_buckets - 2
            for old in [k for k in self._buckets if k < cutoff]:
                self._buckets.pop(old, None)
        return bucket

    def _ensure_cell_locked(self, service: str, team_id: str, team_name: str = "", host: str = "") -> dict[str, Any]:
        if service and service not in self._services:
            self._services[service] = {"name": service, "acs_name": service}
        if team_id and team_id not in self._teams:
            self._teams[team_id] = {"id": team_id, "name": team_name or team_id, "host": host}
        elif team_id:
            if team_name and not self._teams[team_id].get("name"):
                self._teams[team_id]["name"] = team_name
            if host and not self._teams[team_id].get("host"):
                self._teams[team_id]["host"] = host

        svc_row = self._matrix.setdefault(service, {})
        cell = svc_row.get(team_id)
        if cell is None:
            cell = {
                "team_id": team_id,
                "team_name": team_name or self._teams.get(team_id, {}).get("name") or team_id,
                "host": host or self._teams.get(team_id, {}).get("host") or "",
                "status": "idle",
                "flags_accepted": 0,
                "flags_rejected": 0,
                "runs": 0,
                "errors": 0,
                "consecutive_errors": 0,
                "last_latency_ms": 0.0,
                "last_run_ts": 0.0,
                "last_error": "",
            }
            svc_row[team_id] = cell
        else:
            if team_name:
                cell["team_name"] = team_name
            if host:
                cell["host"] = host
        return cell

    def register_service(self, name: str, *, acs_name: str = "", acs_id: str = "") -> None:
        with self._lock:
            self._services[name] = {
                "name": name,
                "acs_name": acs_name or name,
                "acs_id": acs_id,
            }
            self._matrix.setdefault(name, {})

    def register_team(self, team_id: str, *, name: str = "", host: str = "") -> None:
        with self._lock:
            self._teams[str(team_id)] = {
                "id": str(team_id),
                "name": name or str(team_id),
                "host": host or "",
            }

    def register_plugin(
        self,
        name: str,
        *,
        acs_name: str = "",
        port: int | None = None,
        timeout_sec: float = 8.0,
        paused: bool = False,
        kind: str = "python",
    ) -> None:
        with self._lock:
            existing = self._plugins.get(name)
            if existing is None:
                self._plugins[name] = {
                    "name": name,
                    "acs_name": acs_name or name,
                    "port": port,
                    "timeout_sec": float(timeout_sec),
                    "paused": bool(paused),
                    "kind": kind,
                    "runs": 0,
                    "flags_accepted": 0,
                    "errors": 0,
                    "last_reload_ts": 0.0,
                }
            else:
                existing["acs_name"] = acs_name or existing["acs_name"]
                existing["port"] = port if port is not None else existing["port"]
                existing["timeout_sec"] = float(timeout_sec)
                existing["paused"] = bool(paused)
                existing["kind"] = kind

    def record_acs_poll(self, ok: bool, error: str = "", *, ts: float | None = None) -> None:
        now = time.time() if ts is None else ts
        with self._lock:
            self._acs_last_poll_ts = now
            self._acs_ok = bool(ok)
            if ok:
                self._acs_poll_failures = 0
                self._acs_last_error = ""
            else:
                self._acs_poll_failures += 1
                self._acs_last_error = str(error)[:160]

    def get_plugin_errors(self, name: str) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._plugin_errors.get(name, ()))

    def set_plugin_paused(self, name: str, paused: bool) -> None:
        with self._lock:
            plugin = self._plugins.get(name)
            if plugin is not None:
                plugin["paused"] = bool(paused)
            if name in self._matrix:
                for cell in self._matrix[name].values():
                    if paused:
                        cell["status"] = "paused"
                    elif cell["status"] == "paused":
                        cell["status"] = "idle"

    def mark_plugin_reloaded(self, name: str) -> None:
        with self._lock:
            plugin = self._plugins.get(name)
            if plugin is not None:
                plugin["last_reload_ts"] = time.time()
            if name in self._matrix:
                for cell in self._matrix[name].values():
                    cell["consecutive_errors"] = 0
                    if cell["status"] in ("error", "timeout"):
                        cell["status"] = "idle"

    def record_worker_run(
        self,
        *,
        service: str,
        team_id: str,
        team_name: str = "",
        host: str = "",
        status: str,
        latency_ms: float = 0.0,
        error: str = "",
        ts: float | None = None,
    ) -> None:
        now = time.time() if ts is None else ts
        with self._lock:
            cell = self._ensure_cell_locked(service, str(team_id), team_name=team_name, host=host)
            cell["status"] = status
            cell["last_run_ts"] = now
            if status != "paused":
                cell["runs"] += 1
                cell["last_latency_ms"] = round(float(latency_ms), 1)
            plugin = self._plugins.get(service)
            if plugin is not None and status != "paused":
                plugin["runs"] += 1
            if status in ("error", "timeout"):
                cell["errors"] += 1
                cell["consecutive_errors"] += 1
                cell["last_error"] = str(error)[:160]
                self._total_errors += 1
                if plugin is not None:
                    plugin["errors"] += 1
                err_buf = self._plugin_errors.setdefault(service, deque(maxlen=40))
                err_buf.appendleft(
                    {
                        "ts": now,
                        "time_str": datetime.fromtimestamp(now).strftime("%H:%M:%S"),
                        "target": f"{team_id}@{host}" if host else str(team_id),
                        "team_name": team_name or cell.get("team_name") or str(team_id),
                        "status": status,
                        "latency_ms": round(float(latency_ms), 1),
                        "error": str(error)[:220],
                    }
                )
            elif status == "ok":
                cell["consecutive_errors"] = 0
                cell["last_error"] = ""

    def record_submission(
        self,
        *,
        status: str,
        flag_tag: str,
        service: str = "",
        target: str = "",
        message: str = "",
        attempts: int = 0,
        ts: float | None = None,
        count_in_bucket: bool = True,
    ) -> None:
        now = time.time() if ts is None else ts
        svc = service or "unknown"
        team_id, host = _parse_team_id(target)
        with self._lock:
            if status == "accepted":
                self._accepted_total += 1
            elif status == "rejected":
                self._rejected_total += 1
            elif status == "dry-run":
                self._dry_run_total += 1

            if count_in_bucket:
                b = self._ensure_bucket(self._bucket_index(now))
                if status == "accepted":
                    b["accepted"] += 1
                elif status == "rejected":
                    b["rejected"] += 1
                elif status == "dry-run":
                    b["dry_run"] += 1

            if team_id and svc != "manual" and team_id != "ui":
                cell = self._ensure_cell_locked(svc, team_id, host=host)
                if status == "accepted":
                    cell["flags_accepted"] += 1
                    if cell["status"] == "idle":
                        cell["status"] = "ok"
                elif status == "rejected":
                    cell["flags_rejected"] += 1

            plugin = self._plugins.get(svc)
            if plugin is not None and status == "accepted":
                plugin["flags_accepted"] += 1

            time_str = datetime.fromtimestamp(now).strftime("%H:%M:%S")
            self._events.appendleft(
                {
                    "ts": now,
                    "time_str": time_str,
                    "status": status,
                    "flag_tag": flag_tag,
                    "service": svc,
                    "target": target,
                    "message": str(message or "")[:140],
                    "attempts": int(attempts),
                }
            )

    def update_submitter_stats(self, stats: dict[str, Any], *, live_workers: int | None = None) -> None:
        with self._lock:
            if "accepted" in stats:
                self._accepted_total = max(self._accepted_total, int(stats["accepted"]))
            if "rejected" in stats:
                self._rejected_total = max(self._rejected_total, int(stats["rejected"]))
            if "dry_run" in stats:
                self._dry_run_total = max(self._dry_run_total, int(stats["dry_run"]))
            self._pending = int(stats.get("pending", self._pending))
            self._seen = int(stats.get("seen", self._seen))
            self._requests = int(stats.get("requests", self._requests))
            if live_workers is not None:
                self._active_workers = int(live_workers)

    def seed_bucket(self, offset_buckets: int, *, accepted: int = 0, rejected: int = 0, dry_run: int = 0) -> None:
        """Populate a historical bucket relative to now (used by demo simulator)."""
        with self._lock:
            idx = self._bucket_index() + int(offset_buckets)
            self._buckets[idx] = {
                "accepted": int(accepted),
                "rejected": int(rejected),
                "dry_run": int(dry_run),
            }

    def load_journal_lines(self, path: Path, offset: int = 0) -> int:
        """Read new JSONL lines from a submissions journal starting at byte offset."""
        if not path.exists():
            return offset
        try:
            with path.open("r", encoding="utf-8", errors="replace") as fh:
                fh.seek(offset)
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        row = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    raw_flag = str(row.get("flag") or "")
                    flag_tag = mask_flag(raw_flag) if raw_flag else "flag#unknown"
                    self.record_submission(
                        status=str(row.get("status") or "unknown"),
                        flag_tag=flag_tag,
                        service=str(row.get("service") or "unknown"),
                        target=str(row.get("target") or ""),
                        message=str(row.get("message") or ""),
                        attempts=int(row.get("attempts") or 0),
                        ts=float(row.get("ts") or time.time()),
                    )
                return fh.tell()
        except OSError:
            return offset

    def snapshot(self) -> dict[str, Any]:
        """Return a JSON-serializable snapshot of the entire farm state."""
        now = time.time()
        with self._lock:
            uptime = max(0.0, now - self.started_at)
            cur_idx = self._bucket_index(now)
            series: list[dict[str, Any]] = []
            recent_accepted_1m = 0
            one_min_buckets = max(1, int(60 // self.bucket_sec))

            for i in range(cur_idx - self.max_buckets + 1, cur_idx + 1):
                b = self._buckets.get(i) or {"accepted": 0, "rejected": 0, "dry_run": 0}
                bts = i * self.bucket_sec
                if i > cur_idx - one_min_buckets:
                    recent_accepted_1m += b["accepted"]
                series.append(
                    {
                        "ts": bts,
                        "label": datetime.fromtimestamp(bts).strftime("%H:%M:%S"),
                        "accepted": b["accepted"],
                        "rejected": b["rejected"],
                        "dry_run": b["dry_run"],
                    }
                )

            teams = sorted(
                self._teams.values(),
                key=lambda t: (0, int(t["id"])) if str(t["id"]).isdigit() else (1, str(t["id"])),
            )
            services = sorted(self._services.keys())
            matrix_out: dict[str, dict[str, Any]] = {}
            for svc in services:
                svc_cells = self._matrix.get(svc, {})
                matrix_out[svc] = {tid: dict(cell) for tid, cell in svc_cells.items()}

            plugins = [dict(p) for p in sorted(self._plugins.values(), key=lambda x: x["name"])]
            total_decisions = self._accepted_total + self._rejected_total
            accept_rate = round((self._accepted_total / total_decisions) * 100.0, 1) if total_decisions else 100.0
            active_cells = 0
            ok_cells = 0
            for svc_cells in self._matrix.values():
                for cell in svc_cells.values():
                    if cell["status"] != "idle":
                        active_cells += 1
                        if cell["status"] == "ok":
                            ok_cells += 1
            live_targets_pct = round((ok_cells / active_cells) * 100.0, 1) if active_cells else 100.0
            round_remaining = self.round_sec - (int(now) % self.round_sec)

            return {
                "meta": {
                    "mode": self.mode,
                    "event_name": self.event_name,
                    "acs_kind": self.acs_kind,
                    "started_at": self.started_at,
                    "uptime_sec": int(uptime),
                    "now_ts": now,
                    "bucket_sec": self.bucket_sec,
                    "round_sec": self.round_sec,
                    "round_remaining_sec": round_remaining,
                },
                "acs": {
                    "ok": self._acs_ok,
                    "last_poll_ts": self._acs_last_poll_ts,
                    "last_error": self._acs_last_error,
                    "poll_failures": self._acs_poll_failures,
                },
                "kpis": {
                    "accepted": self._accepted_total,
                    "rejected": self._rejected_total,
                    "dry_run": self._dry_run_total,
                    "pending": self._pending,
                    "seen": self._seen,
                    "requests": self._requests,
                    "flags_per_min": recent_accepted_1m,
                    "accept_rate": accept_rate,
                    "live_targets_pct": live_targets_pct,
                    "active_workers": self._active_workers,
                    "total_errors": self._total_errors,
                },
                "series": series,
                "services": services,
                "teams": [dict(t) for t in teams],
                "matrix": matrix_out,
                "plugins": plugins,
                "events": list(self._events),
            }

    def export_csv(self) -> str:
        """Export the Service x Team attack matrix as CSV."""
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "service",
                "team_id",
                "team_name",
                "host",
                "status",
                "flags_accepted",
                "flags_rejected",
                "runs",
                "errors",
                "last_latency_ms",
                "last_error",
            ]
        )
        with self._lock:
            for svc in sorted(self._matrix.keys()):
                for tid in sorted(self._matrix[svc].keys()):
                    c = self._matrix[svc][tid]
                    writer.writerow(
                        [
                            svc,
                            c["team_id"],
                            c["team_name"],
                            c["host"],
                            c["status"],
                            c["flags_accepted"],
                            c["flags_rejected"],
                            c["runs"],
                            c["errors"],
                            c["last_latency_ms"],
                            c["last_error"],
                        ]
                    )
        return buf.getvalue()
