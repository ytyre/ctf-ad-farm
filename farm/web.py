"""Embedded and standalone Web Dashboard for ctf-ad-farm."""

from __future__ import annotations

import asyncio
import json
import random
import time
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, HTMLResponse, StreamingResponse
from pydantic import BaseModel

from .flags import FlagExtractor, normalize_flag
from .telemetry import FarmTelemetry, mask_flag

STATIC_DIR = Path(__file__).resolve().parent / "static"
STATIC_INDEX = STATIC_DIR / "index.html"
STATIC_EMBLEM = STATIC_DIR / "hex-emblem.jpg"


class ManualSubmitBody(BaseModel):
    flags: str


class DemoSimulator:
    """Realistic live traffic generator for `python -m farm ui --demo`."""

    SERVICES = [
        ("auth-vault", "AuthVault", 8081),
        ("chat-hub", "ChatHub", 8082),
        ("med-grpc", "MedGRPC", 50051),
        ("shop-api", "ShopAPI", 8084),
    ]
    TEAMS = [
        ("1", "RedTeam", "10.10.1.2"),
        ("2", "NullBytes", "10.10.2.2"),
        ("3", "ZeroDay", "10.10.3.2"),
        ("4", "ShellShock", "10.10.4.2"),
        ("5", "BinaryCats", "10.10.5.2"),
        ("6", "CryptoFox", "10.10.6.2"),
        ("7", "PacketStorm", "10.10.7.2"),
        ("8", "StackOver", "10.10.8.2"),
    ]

    def __init__(self, telemetry: FarmTelemetry) -> None:
        self.telemetry = telemetry
        self._paused: set[str] = set()
        self._rng = random.Random(42)
        self._requests = 0
        self._seen = 0
        self._pending = 0
        self._seed_initial_state()

    def _seed_initial_state(self) -> None:
        for svc, acs_name, port in self.SERVICES:
            self.telemetry.register_service(svc, acs_name=acs_name)
            self.telemetry.register_plugin(svc, acs_name=acs_name, port=port, timeout_sec=8.0)
        for tid, tname, host in self.TEAMS:
            self.telemetry.register_team(tid, name=tname, host=host)

        # Pre-seed 20 historical time-series buckets so charts look rich immediately
        for offset in range(-20, 0):
            acc = self._rng.randint(4, 18)
            rej = self._rng.randint(0, 3)
            self.telemetry.seed_bucket(offset, accepted=acc, rejected=rej)

        # Seed matrix cells and a handful of realistic initial events
        now = time.time()
        for svc, _, _ in self.SERVICES:
            for tid, tname, host in self.TEAMS:
                runs = self._rng.randint(6, 22)
                for _ in range(runs):
                    roll = self._rng.random()
                    if svc == "med-grpc" and tid == "5" and roll < 0.45:
                        status, lat, err = "timeout", 8002.0, "timeout after 8.0s"
                    elif svc == "shop-api" and tid == "7" and roll < 0.35:
                        status, lat, err = "error", 214.0, "HTTP 502 Bad Gateway"
                    else:
                        status, lat, err = "ok", round(self._rng.uniform(18.0, 290.0), 1), ""
                    self.telemetry.record_worker_run(
                        service=svc,
                        team_id=tid,
                        team_name=tname,
                        host=host,
                        status=status,
                        latency_ms=lat,
                        error=err,
                        ts=now - self._rng.uniform(5, 180),
                    )
                acc_count = self._rng.randint(2, 12)
                if svc == "med-grpc" and tid == "5":
                    acc_count = 0
                for k in range(acc_count):
                    fake_flag = f"{svc}-{tid}-{k}-{self._rng.randint(1000, 9999)}"
                    self.telemetry.record_submission(
                        status="accepted",
                        flag_tag=mask_flag(fake_flag),
                        service=svc,
                        target=f"{tid}@{host}",
                        message="accepted",
                        attempts=1,
                        ts=now - self._rng.uniform(2, 150),
                        count_in_bucket=False,
                    )
                    self._seen += 1
                    self._requests += 1
                if self._rng.random() < 0.35:
                    fake_rej = f"rej-{svc}-{tid}-{self._rng.randint(1000, 9999)}"
                    self.telemetry.record_submission(
                        status="rejected",
                        flag_tag=mask_flag(fake_rej),
                        service=svc,
                        target=f"{tid}@{host}",
                        message=self._rng.choice(["already submitted", "flag expired"]),
                        attempts=1,
                        ts=now - self._rng.uniform(2, 150),
                        count_in_bucket=False,
                    )
                    self._seen += 1
                    self._requests += 1

        self.telemetry.update_submitter_stats(
            {"pending": 0, "seen": self._seen, "requests": self._requests},
            live_workers=len(self.SERVICES) * len(self.TEAMS),
        )

    def toggle_plugin(self, name: str) -> tuple[bool, bool]:
        known = {s[0] for s in self.SERVICES}
        if name not in known:
            return False, False
        if name in self._paused:
            self._paused.discard(name)
            paused = False
        else:
            self._paused.add(name)
            paused = True
        self.telemetry.set_plugin_paused(name, paused)
        return True, paused

    def reload_plugin(self, name: str) -> tuple[bool, str]:
        known = {s[0] for s in self.SERVICES}
        if name not in known:
            return False, f"plugin {name!r} not found"
        self.telemetry.mark_plugin_reloaded(name)
        return True, f"reloaded {name} (demo)"

    def manual_submit(self, raw_flags: list[str]) -> list[str]:
        tags: list[str] = []
        for raw in raw_flags:
            tag = mask_flag(raw)
            tags.append(tag)
            self._seen += 1
            self._requests += 1
            self.telemetry.record_submission(
                status="accepted",
                flag_tag=tag,
                service="manual",
                target="ui@manual",
                message="accepted (demo)",
                attempts=1,
            )
        self.telemetry.update_submitter_stats({"pending": self._pending, "seen": self._seen, "requests": self._requests})
        return tags

    async def run(self, stop_event: asyncio.Event) -> None:
        while not stop_event.is_set():
            active = (len(self.SERVICES) - len(self._paused)) * len(self.TEAMS)
            for _ in range(self._rng.randint(2, 4)):
                svc, _, _ = self._rng.choice(self.SERVICES)
                if svc in self._paused:
                    continue
                tid, tname, host = self._rng.choice(self.TEAMS)
                roll = self._rng.random()
                if svc == "med-grpc" and tid == "5" and roll < 0.45:
                    self.telemetry.record_worker_run(
                        service=svc,
                        team_id=tid,
                        team_name=tname,
                        host=host,
                        status="timeout",
                        latency_ms=8000.0,
                        error="timeout after 8.0s",
                    )
                    continue
                if svc == "shop-api" and tid == "7" and roll < 0.3:
                    self.telemetry.record_worker_run(
                        service=svc,
                        team_id=tid,
                        team_name=tname,
                        host=host,
                        status="error",
                        latency_ms=round(self._rng.uniform(80, 320), 1),
                        error="HTTP 502 Bad Gateway",
                    )
                    continue

                lat = round(self._rng.uniform(22.0, 260.0), 1)
                self.telemetry.record_worker_run(
                    service=svc,
                    team_id=tid,
                    team_name=tname,
                    host=host,
                    status="ok",
                    latency_ms=lat,
                )
                if roll < 0.72:
                    raw = f"DEMO-{svc}-{tid}-{time.time_ns()}"
                    status = "accepted" if self._rng.random() < 0.87 else "rejected"
                    msg = "accepted" if status == "accepted" else self._rng.choice(["already submitted", "flag expired"])
                    self._seen += 1
                    self._requests += 1
                    self.telemetry.record_submission(
                        status=status,
                        flag_tag=mask_flag(raw),
                        service=svc,
                        target=f"{tid}@{host}",
                        message=msg,
                        attempts=1,
                    )
            self._pending = self._rng.randint(0, 3) if active > 0 else 0
            self.telemetry.update_submitter_stats(
                {"pending": self._pending, "seen": self._seen, "requests": self._requests},
                live_workers=active,
            )
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=0.9)
            except asyncio.TimeoutError:
                pass


async def tail_journal(telemetry: FarmTelemetry, path: Path, stop_event: asyncio.Event, *, interval: float = 1.0) -> None:
    """Continuously tail a JSONL submissions journal into telemetry."""
    offset = 0
    while not stop_event.is_set():
        offset = telemetry.load_journal_lines(path, offset)
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=interval)
        except asyncio.TimeoutError:
            pass


def create_app(
    telemetry: FarmTelemetry,
    *,
    dispatcher: Any = None,
    submitter: Any = None,
    demo_sim: DemoSimulator | None = None,
    extractor: FlagExtractor | None = None,
) -> FastAPI:
    app = FastAPI(title="ctf-ad-farm dashboard", docs_url=None, redoc_url=None)
    flag_extractor = extractor or FlagExtractor.from_config({})

    @app.get("/", response_class=HTMLResponse)
    async def index() -> HTMLResponse:
        if not STATIC_INDEX.exists():
            return HTMLResponse("<h1>index.html missing</h1>", status_code=500)
        return HTMLResponse(STATIC_INDEX.read_text(encoding="utf-8"))

    @app.get("/static/hex-emblem.jpg")
    async def hex_emblem() -> FileResponse:
        if not STATIC_EMBLEM.exists():
            raise HTTPException(status_code=404, detail="hex-emblem.jpg not found")
        return FileResponse(STATIC_EMBLEM, media_type="image/jpeg")

    @app.get("/api/state")
    async def api_state() -> dict[str, Any]:
        return telemetry.snapshot()

    @app.get("/api/events")
    async def api_events() -> StreamingResponse:
        async def stream() -> Any:
            while True:
                payload = json.dumps(telemetry.snapshot(), ensure_ascii=False)
                yield f"data: {payload}\n\n"
                await asyncio.sleep(1.0)

        return StreamingResponse(
            stream(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    @app.post("/api/plugins/{name}/toggle")
    async def api_toggle_plugin(name: str) -> dict[str, Any]:
        if dispatcher is not None:
            if name not in dispatcher.plugins:
                raise HTTPException(status_code=404, detail=f"plugin {name!r} not found")
            new_paused = not dispatcher.is_plugin_paused(name)
            dispatcher.set_plugin_paused(name, new_paused)
            return {"ok": True, "plugin": name, "paused": new_paused, "state": telemetry.snapshot()}
        if demo_sim is not None:
            ok, new_paused = demo_sim.toggle_plugin(name)
            if not ok:
                raise HTTPException(status_code=404, detail=f"plugin {name!r} not found")
            return {"ok": True, "plugin": name, "paused": new_paused, "state": telemetry.snapshot()}
        raise HTTPException(status_code=400, detail="plugin runtime control unavailable in journal mode")

    @app.post("/api/plugins/{name}/reload")
    async def api_reload_plugin(name: str) -> dict[str, Any]:
        if dispatcher is not None:
            ok, msg = dispatcher.reload_plugin(name)
            if not ok and "not found" in msg:
                raise HTTPException(status_code=404, detail=msg)
            return {"ok": ok, "plugin": name, "message": msg, "state": telemetry.snapshot()}
        if demo_sim is not None:
            ok, msg = demo_sim.reload_plugin(name)
            if not ok:
                raise HTTPException(status_code=404, detail=msg)
            return {"ok": ok, "plugin": name, "message": msg, "state": telemetry.snapshot()}
        raise HTTPException(status_code=400, detail="plugin hot-reload unavailable in journal mode")

    @app.post("/api/submit")
    async def api_submit(body: ManualSubmitBody) -> dict[str, Any]:
        raw_text = (body.flags or "").strip()
        if not raw_text:
            raise HTTPException(status_code=400, detail="flags input is empty")
        extracted = flag_extractor.extract(raw_text)
        if not extracted:
            for token in raw_text.replace(",", "\n").splitlines():
                norm = normalize_flag(token)
                if norm:
                    extracted.append(norm)
        if not extracted:
            raise HTTPException(status_code=400, detail="no valid flags found in input")

        if submitter is not None:
            tags: list[str] = []
            enqueued = 0
            for flag in extracted:
                if submitter.enqueue(flag, source="web-ui", service="manual", target="ui@manual"):
                    enqueued += 1
                    tags.append(mask_flag(flag))
            return {"ok": True, "enqueued": enqueued, "tags": tags}
        if demo_sim is not None:
            tags = demo_sim.manual_submit(extracted)
            return {"ok": True, "enqueued": len(tags), "tags": tags}
        raise HTTPException(status_code=400, detail="submission unavailable in read-only journal mode")

    return app


async def run_embedded_server(
    app: FastAPI,
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    stop_event: asyncio.Event | None = None,
) -> None:
    """Run uvicorn cleanly inside an existing asyncio event loop."""
    import uvicorn

    config = uvicorn.Config(app, host=host, port=int(port), log_level="warning", access_log=False)
    server = uvicorn.Server(config)
    # Do not overwrite signal handlers owned by the caller / Dispatcher.
    server.install_signal_handlers = lambda: None  # type: ignore[method-assign]

    async def _watch_stop() -> None:
        if stop_event is None:
            return
        await stop_event.wait()
        server.should_exit = True

    watcher = asyncio.create_task(_watch_stop())
    try:
        await server.serve()
    finally:
        watcher.cancel()
        try:
            await watcher
        except asyncio.CancelledError:
            pass
