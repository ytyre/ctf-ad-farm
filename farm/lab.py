"""Local proof harness: seed a synthetic flag and verify the exploit returns it.

A finding counts as proven only when an exploit returns a synthetic test flag
planted in a local copy of the service.  The seed script lives next to the
plugin (``seed_test.py``) and gets:

    python seed_test.py --flag TESTFLAG{...} --host 127.0.0.1 --port 8080

It should plant the flag using the same code path/data location the checker
would use, then print a JSON object as its last stdout line:

    {"locators": [...]}

If it does not print locators, the harness falls back to ``lab.locators`` from
the plugin manifest (usually empty, for enumeration exploits).
"""

from __future__ import annotations

import asyncio
import inspect
import json
import logging
import sys
import time
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import httpx

from .config import WORKSPACE, EventConfig
from .context import ExploitContext
from .flags import FlagExtractor
from .models import Target
from .plugins import LoadedPlugin

log = logging.getLogger("farm.lab")


@dataclass(slots=True)
class ProofResult:
    service: str
    success: bool
    test_flag: str
    captured: list[str]
    host: str
    port: int
    message: str = ""
    seed_output: str = ""
    locators: list[Any] | None = None


class CaptureSink:
    """Collector that looks like Submitter.enqueue but never submits."""

    def __init__(self) -> None:
        self.values: list[str] = []
        self.records: list[dict[str, Any]] = []
        self._seen: set[str] = set()

    def enqueue(self, flag: str, *, source: str = "", service: str = "", target: str = "") -> bool:
        if flag in self._seen:
            return False
        self._seen.add(flag)
        self.values.append(flag)
        self.records.append({"flag": flag, "source": source, "service": service, "target": target})
        return True


def _parse_seed_json(stdout: str) -> list[Any] | None:
    for line in reversed(stdout.splitlines()):
        line = line.strip()
        if not (line.startswith("{") and line.endswith("}")):
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        if isinstance(obj, dict) and isinstance(obj.get("locators"), list):
            return obj["locators"]
    return None


async def _run_seed(
    plugin: LoadedPlugin,
    *,
    flag: str,
    host: str,
    port: int,
    timeout: float = 60.0,
) -> tuple[int, str, str, list[Any] | None]:
    seed_path = plugin.directory / "seed_test.py"
    if not seed_path.exists():
        raise FileNotFoundError(
            f"{plugin.directory}: seed_test.py is missing. Create it to plant a synthetic flag in a local copy "
            "of the service (interface: --flag/--host/--port, last stdout line {\"locators\": [...]})."
        )
    cmd = [sys.executable, str(seed_path), "--flag", flag, "--host", host, "--port", str(port)]
    extra = plugin.lab.get("seed_args")
    if isinstance(extra, list):
        cmd.extend(str(x) for x in extra)
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        cwd=str(plugin.directory),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        raise RuntimeError(f"seed_test.py timed out after {timeout}s")
    stdout = out_b.decode("utf-8", errors="replace")
    stderr = err_b.decode("utf-8", errors="replace")
    return int(proc.returncode or 0), stdout, stderr, _parse_seed_json(stdout)


def _append_proof_record(record: dict[str, Any], path: Path | None = None) -> None:
    target = path or (WORKSPACE / "team_state" / "proofs.jsonl")
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False) + "\n")


async def prove_plugin(
    cfg: EventConfig,
    plugin: LoadedPlugin,
    *,
    host: str | None = None,
    port: int | None = None,
    test_flag: str | None = None,
    timeout_sec: float | None = None,
    write_record: bool = True,
) -> ProofResult:
    lab = plugin.lab
    host = str(host or lab.get("host") or "127.0.0.1")
    if port is None:
        port = lab.get("port")
    if port is None:
        port = plugin.port
    if port is None:
        spec = cfg.service_spec(plugin.name)
        if spec is not None:
            port = spec.port
    if port is None:
        raise ValueError(f"local port unknown for {plugin.name}: pass --port or set manifest lab.port/port")
    port = int(port)
    test_flag = test_flag or f"TESTFLAG{{{uuid.uuid4().hex}}}"
    timeout = float(timeout_sec or lab.get("timeout_sec") or plugin.timeout_sec or 15.0)

    logging.getLogger("farm.lab").info("proving %s: seeding synthetic flag at %s:%s", plugin.name, host, port)
    rc, seed_out, seed_err, seed_locators = await _run_seed(plugin, flag=test_flag, host=host, port=port)
    if rc != 0:
        msg = f"seed_test.py failed (exit {rc}): {seed_err.strip()[-1000:]}"
        result = ProofResult(plugin.name, False, test_flag, [], host, port, msg, seed_out + seed_err)
        if write_record:
            _append_proof_record({"ts": time.time(), **asdict(result)})
        return result
    if seed_locators is None:
        locators = lab.get("locators")
        locators = list(locators) if isinstance(locators, list) else []
    else:
        locators = seed_locators

    sink = CaptureSink()
    settings = dict(plugin.settings)
    async with httpx.AsyncClient(
        timeout=httpx.Timeout(max(5.0, timeout), connect=3.0),
        headers={"User-Agent": "ctf-ad-farm/0.1 (local-proof)"},
    ) as client:
        ctx = ExploitContext(
            service=plugin.name,
            target_label=f"local@{host}",
            settings=settings,
            enqueue=sink.enqueue,
            http=client,
            cache={},
            logger=logging.getLogger(f"farm.plugin.{plugin.name}.lab"),
            extractor=FlagExtractor.from_config(cfg.flags),
            dry_run=True,
        )
        target = Target(team_id="local", host=host, port=port, service=plugin.name, locators=locators)
        error_msg = ""
        try:
            async def invoke() -> None:
                if inspect.iscoroutinefunction(plugin.fn):
                    result = await plugin.fn(ctx, target)
                else:
                    result = await asyncio.to_thread(plugin.fn, ctx, target)
                    if inspect.isawaitable(result):
                        result = await result
                if result is not None and not isinstance(result, (str, bytes, dict)):
                    try:
                        for value in result:
                            ctx.emit(value)
                    except TypeError:
                        pass
                elif isinstance(result, str):
                    ctx.emit(result)

            await asyncio.wait_for(invoke(), timeout=timeout)
        except asyncio.TimeoutError:
            error_msg = f"exploit did not finish within {timeout}s"
        except Exception as exc:
            error_msg = f"exploit raised {type(exc).__name__}: {exc}"
        # A flag emitted before a later error/timeout still proves the read.
        success = test_flag in sink.values
        if success:
            msg = "test flag returned" + (f" (warning: {error_msg})" if error_msg else "")
        else:
            msg = error_msg or "test flag was NOT returned"
    result = ProofResult(
        plugin.name,
        success,
        test_flag,
        list(sink.values),
        host,
        port,
        msg,
        seed_out[-2000:] + ("\n" + seed_err[-2000:] if seed_err.strip() else ""),
        locators,
    )
    if write_record:
        _append_proof_record({"ts": time.time(), **asdict(result)})
    return result


def minimal_config() -> EventConfig:
    """A config for source analysis/lab proof when no event.yaml exists yet."""
    return EventConfig(raw={}, path=WORKSPACE / "config" / "event.yaml")
