"""Core unit tests for ctf-ad-farm."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from farm import scaffold as scaffold_mod
from farm.acs.static import StaticAcs
from farm.config import EXAMPLE_CONFIG_PATH, load_config
from farm.flags import FlagExtractor, decode_volga_capsule, normalize_flag
from farm.plugins import load_plugins
from farm.submitter import Submitter


def test_flag_extractor_formats() -> None:
    extractor = FlagExtractor.from_config({})
    forcad_flag = "A" + "B123456789" * 3 + "="
    sample = f"noise {forcad_flag} and FLAG{{hello_world_123}} and &quot;CTF{{escaped_flag}}&quot;"
    found = extractor.extract(sample)
    assert forcad_flag in found
    assert "FLAG{hello_world_123}" in found
    assert "CTF{escaped_flag}" in found


def test_normalize_flag_and_volga_capsule() -> None:
    assert normalize_flag('&quot;FLAG{abc123}&quot;') == "FLAG{abc123}"
    assert normalize_flag("   ") is None

    header = base64.urlsafe_b64encode(b'{"alg":"ES256"}').rstrip(b"=").decode("ascii")
    payload = base64.urlsafe_b64encode(json.dumps({"flag": "VOLGA_INNER_FLAG="}).encode("utf-8")).rstrip(b"=").decode("ascii")
    capsule = f"VolgaCTF{{{header}.{payload}.sig}}"
    assert decode_volga_capsule(capsule) == "VOLGA_INNER_FLAG="
    assert normalize_flag(capsule) == "VOLGA_INNER_FLAG="


def test_load_example_config() -> None:
    cfg = load_config(EXAMPLE_CONFIG_PATH, use_env=False)
    assert cfg.name == "my-ad-ctf"
    assert cfg.acs["kind"] == "auto"
    assert cfg.is_own("REPLACE_TEAM_ID")
    assert not cfg.is_own("999", "10.10.9.9")


def test_load_plugins_skips_template() -> None:
    result = load_plugins(ignore_errors=False)
    assert result.errors == []
    assert "_template" not in result.plugins


def test_scaffold_service(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(scaffold_mod, "WORKSPACE", tmp_path)
    status = scaffold_mod.scaffold_service("Demo Service", acs_name="demo", port=9001)
    assert status["manifest"] == "written"
    assert status["exploit.py"] == "written"
    assert status["seed_test.py"] == "written"

    plugin_dir = tmp_path / "exploits" / "demo-service"
    assert (plugin_dir / "manifest.yaml").exists()
    assert (plugin_dir / "exploit.py").exists()
    assert (plugin_dir / "seed_test.py").exists()
    manifest_text = (plugin_dir / "manifest.yaml").read_text(encoding="utf-8")
    assert "acs_name: demo" in manifest_text
    assert "port: 9001" in manifest_text


@pytest.mark.asyncio
async def test_submitter_dedup_dry_run(tmp_path: Path) -> None:
    adapter = StaticAcs([], [])
    submitter = Submitter(
        adapter,
        rate_limit_rps=100.0,
        max_batch_size=8,
        submit_concurrency=2,
        dry_run=True,
        journal_path=tmp_path / "submissions.jsonl",
    )
    await submitter.start()
    try:
        assert submitter.enqueue("FLAG{one_two_three}", service="svc", target="t1@10.10.1.2")
        assert not submitter.enqueue("FLAG{one_two_three}", service="svc", target="t2@10.10.2.2")
        await submitter.flush(timeout=5.0)
        stats = submitter.stats()
        assert stats["seen"] == 1
        assert stats["pending"] == 0
        assert stats["dry_run"] == 1
    finally:
        await submitter.stop(drain=True)
