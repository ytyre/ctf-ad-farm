"""Tests for FarmTelemetry, FastAPI web dashboard, runtime plugin controls, and Rich TUI."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from rich.console import Console

from farm.acs.static import StaticAcs
from farm.config import EventConfig
from farm.dispatcher import Dispatcher
from farm.flags import FlagExtractor
from farm.plugins import LoadedPlugin, load_plugin_dir, save_plugin_files, test_plugin_once as run_plugin_test
from farm.models import PluginInfo
from farm.submitter import Submitter
from farm.telemetry import FarmTelemetry, mask_flag
from farm.tui import render_dashboard
from farm.web import DemoSimulator, create_app


def test_telemetry_snapshot_and_journal(tmp_path: Path) -> None:
    tel = FarmTelemetry(mode="live", event_name="test-event", acs_kind="forcad")
    tel.register_service("auth", acs_name="Auth")
    tel.register_team("1", name="Alpha", host="10.10.1.2")
    tel.register_plugin("auth", acs_name="Auth", port=8080)

    tel.record_worker_run(service="auth", team_id="1", team_name="Alpha", host="10.10.1.2", status="ok", latency_ms=42.5)
    tel.record_submission(status="accepted", flag_tag=mask_flag("FLAG{secret_1}"), service="auth", target="1@10.10.1.2", message="ok")
    tel.record_submission(status="rejected", flag_tag=mask_flag("FLAG{secret_2}"), service="auth", target="1@10.10.1.2", message="expired")
    tel.update_submitter_stats({"pending": 2, "seen": 2, "requests": 1}, live_workers=1)

    snap = tel.snapshot()
    assert snap["kpis"]["accepted"] == 1
    assert snap["kpis"]["rejected"] == 1
    assert snap["kpis"]["accept_rate"] == 50.0
    assert snap["kpis"]["active_workers"] == 1
    assert snap["matrix"]["auth"]["1"]["flags_accepted"] == 1
    assert len(snap["series"]) == 30
    # Ensure raw flags are never exposed in events
    assert all("FLAG{" not in ev["flag_tag"] for ev in snap["events"])

    # Journal loading test
    journal = tmp_path / "submissions.jsonl"
    journal.write_text(
        json.dumps({"ts": 1700000000.0, "status": "accepted", "flag": "FLAG{from_journal}", "service": "web", "target": "2@10.10.2.2", "message": "ok"}) + "\n",
        encoding="utf-8",
    )
    tel2 = FarmTelemetry(mode="journal")
    off = tel2.load_journal_lines(journal, 0)
    assert off > 0
    assert tel2.snapshot()["kpis"]["accepted"] == 1
    assert tel2.snapshot()["events"][0]["service"] == "web"


@pytest.mark.asyncio
async def test_dispatcher_pause_and_reload(tmp_path: Path) -> None:
    pdir = tmp_path / "demo"
    pdir.mkdir()
    (pdir / "manifest.yaml").write_text("name: demo\nacs_name: demo\nport: 8080\n", encoding="utf-8")
    (pdir / "exploit.py").write_text("async def exploit(ctx, target):\n    return None\n", encoding="utf-8")

    plugin = LoadedPlugin(
        info=PluginInfo(name="demo", directory=str(pdir), acs_name="demo", port=8080, timeout_sec=5.0, cycle_delay_sec=0.5),
        fn=lambda ctx, target: None,
        directory=pdir,
    )
    tel = FarmTelemetry(mode="dry-run")
    tel.register_plugin("demo", acs_name="demo", port=8080)
    cfg = EventConfig(raw={}, path=tmp_path / "event.yaml")
    adapter = StaticAcs([], [])
    sub = Submitter(adapter, dry_run=True)
    async with httpx.AsyncClient(trust_env=False, verify=False) as client:
        disp = Dispatcher(cfg, adapter, {"demo": plugin}, sub, client, FlagExtractor.from_config({}), dry_run=True, telemetry=tel)
        assert disp.set_plugin_paused("demo", True)
        assert disp.is_plugin_paused("demo")
        assert tel.snapshot()["plugins"][0]["paused"] is True
        assert disp.set_plugin_paused("demo", False)
        assert not disp.is_plugin_paused("demo")

        ok, msg = disp.reload_plugin("demo")
        assert ok, msg
        assert "reloaded" in msg


@pytest.mark.asyncio
async def test_web_dashboard_api() -> None:
    tel = FarmTelemetry(mode="demo", event_name="demo-event", acs_kind="forcad")
    sim = DemoSimulator(tel)
    app = create_app(tel, demo_sim=sim)

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        r_html = await client.get("/")
        assert r_html.status_code == 200
        assert "AD Flag Farm" in r_html.text

        r_img = await client.get("/static/hex-emblem.jpg")
        assert r_img.status_code == 200
        assert r_img.headers["content-type"].startswith("image/jpeg")

        r_state = await client.get("/api/state")
        assert r_state.status_code == 200
        data = r_state.json()
        assert data["meta"]["mode"] == "demo"
        assert len(data["services"]) == 4
        assert len(data["teams"]) == 8

        r_toggle = await client.post("/api/plugins/auth-vault/toggle")
        assert r_toggle.status_code == 200
        assert r_toggle.json()["paused"] is True

        r_reload = await client.post("/api/plugins/auth-vault/reload")
        assert r_reload.status_code == 200
        assert r_reload.json()["ok"] is True

        r_submit = await client.post("/api/submit", json={"flags": "FLAG{manual_test_flag_123}"})
        assert r_submit.status_code == 200
        assert r_submit.json()["enqueued"] == 1

        r_404 = await client.post("/api/plugins/does-not-exist/toggle")
        assert r_404.status_code == 404

        # Script Studio: get source, create new, reject syntax error, test run
        r_src = await client.get("/api/plugins/auth-vault/source")
        assert r_src.status_code == 200
        assert r_src.json()["kind"] == "python"

        r_bad = await client.post(
            "/api/plugins",
            json={"name": "broken", "kind": "python", "code": "def bad(:\n    pass"},
        )
        assert r_bad.status_code == 400
        assert "SyntaxError" in r_bad.json()["detail"]

        r_new = await client.post(
            "/api/plugins",
            json={
                "name": "custom-bash",
                "acs_name": "Custom",
                "port": 9090,
                "kind": "script",
                "filename": "run.py",
                "code": "print('FLAG{custom_123456}')\n",
            },
        )
        assert r_new.status_code == 200
        assert r_new.json()["name"] == "custom-bash"

        r_test = await client.post("/api/plugins/custom-bash/test", json={"host": "10.10.1.2"})
        assert r_test.status_code == 200
        assert r_test.json()["ok"] is True
        assert r_test.json()["flags_count"] == 1

        # Error log & Exports
        r_errs = await client.get("/api/plugins/med-grpc/errors")
        assert r_errs.status_code == 200
        assert "errors" in r_errs.json()

        r_json = await client.get("/api/export?format=json")
        assert r_json.status_code == 200
        assert "application/json" in r_json.headers["content-type"]

        r_csv = await client.get("/api/export?format=csv")
        assert r_csv.status_code == 200
        assert "service,team_id,team_name" in r_csv.text


@pytest.mark.asyncio
async def test_external_script_runner_and_telemetry_health(tmp_path: Path) -> None:
    slug, pdir = save_plugin_files(
        tmp_path,
        name="ext-demo",
        acs_name="ExtDemo",
        port=9009,
        kind="script",
        filename="run.py",
        code=(
            "import os, sys\n"
            "print('host=' + sys.argv[1] + ' port=' + sys.argv[2])\n"
            "print('FLAG{script_runner_verified_123}')\n"
        ),
    )
    assert slug == "ext-demo"
    plugin = load_plugin_dir(pdir)
    assert plugin.kind == "script"

    res = await run_plugin_test(plugin, host="10.9.9.9", port=9009, timeout_sec=5.0)
    assert res["ok"] is True, res
    assert res["flags_count"] == 1
    assert "host=10.9.9.9 port=9009" in res["stdout"]

    tel = FarmTelemetry(mode="live", round_sec=60)
    tel.record_acs_poll(False, "HTTP 503")
    snap = tel.snapshot()
    assert snap["acs"]["ok"] is False
    assert snap["acs"]["poll_failures"] == 1
    assert 1 <= snap["meta"]["round_remaining_sec"] <= 60
    tel.record_acs_poll(True)
    assert tel.snapshot()["acs"]["ok"] is True
    tel.record_worker_run(service="ext-demo", team_id="1", status="timeout", latency_ms=8000.0, error="timeout")
    assert len(tel.get_plugin_errors("ext-demo")) == 1
    assert "ext-demo" in tel.export_csv()


def test_tui_render_dashboard() -> None:
    tel = FarmTelemetry(mode="demo")
    DemoSimulator(tel)
    console = Console(record=True, width=120)
    console.print(render_dashboard(tel.snapshot()))
    output = console.export_text()
    assert "ctf-ad-farm" in output
    assert "Services Summary" in output
    assert "Recent Submissions" in output
