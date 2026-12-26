"""Exploit plugin discovery, universal script runner, saving, and single-target testing.

Plugin directory layout (one per service):

    exploits/<slug>/
        manifest.yaml
        exploit.py         # kind: python (async def exploit(ctx, target))
        # OR
        run.py / run.sh    # kind: script (prints flags to stdout)
        seed_test.py       # optional, required for automated local proof

Every Python plugin must expose ``exploit(ctx, target)`` (async recommended;
a sync function is run in a worker thread).  External standalone scripts
(``kind: script``) receive target info both via CLI args
(``<host> [port] [first_locator]``) and env vars (``CTF_HOST``, ``CTF_PORT``,
``CTF_TEAM_ID``, ``CTF_SERVICE``, ``CTF_LOCATORS_JSON``). Their stdout is
streamed line-by-line into ``ctx.emit_text``.
"""

from __future__ import annotations

import asyncio
import contextlib
import importlib.util
import inspect
import io
import json
import logging
import os
import shlex
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import httpx
import yaml

from .config import WORKSPACE, slugify
from .context import ExploitContext
from .flags import FlagExtractor
from .models import PluginInfo, Target
from .telemetry import mask_flag

log = logging.getLogger("farm.plugins")


@dataclass(slots=True)
class LoadedPlugin:
    info: PluginInfo
    fn: Callable[..., Any]
    directory: Path
    manifest: dict[str, Any] = field(default_factory=dict)
    module: Any = None
    kind: str = "python"
    script_file: str = "exploit.py"

    @property
    def name(self) -> str:
        return self.info.name

    @property
    def acs_name(self) -> str:
        return self.info.acs_name

    @property
    def port(self) -> int | None:
        return self.info.port

    @property
    def timeout_sec(self) -> float:
        return self.info.timeout_sec

    @property
    def cycle_delay_sec(self) -> float | None:
        return self.info.cycle_delay_sec

    @property
    def lab(self) -> dict[str, Any]:
        return dict(self.manifest.get("lab") or {})

    @property
    def settings(self) -> dict[str, Any]:
        return dict(self.manifest.get("options") or self.manifest.get("settings") or {})


@dataclass(slots=True)
class PluginLoadResult:
    plugins: dict[str, LoadedPlugin]
    errors: list[str]


def _resolve_script_cmd(plugin_dir: Path, manifest: dict[str, Any], target: Target) -> list[str]:
    first_loc = str(target.locators[0]) if target.locators else ""
    loc_json = json.dumps(target.locators or [], ensure_ascii=False)
    port_str = "" if target.port is None else str(target.port)

    command = manifest.get("command")
    if isinstance(command, str) and command.strip():
        parts = shlex.split(command.strip())
        return [
            p.format(
                host=target.host,
                port=port_str,
                team_id=target.team_id,
                service=target.service,
                locator=first_loc,
                locators_json=loc_json,
            )
            for p in parts
        ]
    if isinstance(command, list) and command:
        return [
            str(p).format(
                host=target.host,
                port=port_str,
                team_id=target.team_id,
                service=target.service,
                locator=first_loc,
                locators_json=loc_json,
            )
            for p in command
        ]

    script_rel = str(manifest.get("script") or "run.py").strip()
    script_path = (plugin_dir / script_rel).resolve()
    if not script_path.exists():
        raise FileNotFoundError(f"{script_path} not found")
    if script_path.suffix.lower() == ".py":
        cmd = [sys.executable, str(script_path)]
    elif script_path.suffix.lower() == ".sh":
        cmd = ["bash", str(script_path)]
    else:
        cmd = [str(script_path)]
    cmd.append(str(target.host))
    if target.port is not None:
        cmd.append(port_str)
    if first_loc:
        cmd.append(first_loc)
    return cmd


async def _run_external_script(
    plugin_dir: Path,
    manifest: dict[str, Any],
    ctx: ExploitContext,
    target: Target,
    *,
    capture_io: dict[str, list[str]] | None = None,
) -> None:
    cmd = _resolve_script_cmd(plugin_dir, manifest, target)
    env = dict(os.environ)
    env.update(
        {
            "CTF_HOST": str(target.host),
            "CTF_PORT": "" if target.port is None else str(target.port),
            "CTF_TEAM_ID": str(target.team_id),
            "CTF_SERVICE": str(target.service),
            "CTF_LOCATORS_JSON": json.dumps(target.locators or [], ensure_ascii=False),
            "PYTHONUNBUFFERED": "1",
        }
    )
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        cwd=str(plugin_dir),
        env=env,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    emitted = 0
    stdout_lines: list[str] = []
    stderr_bytes = b""
    try:
        assert proc.stdout is not None
        while True:
            raw_line = await proc.stdout.readline()
            if not raw_line:
                break
            line = raw_line.decode("utf-8", errors="replace")
            stdout_lines.append(line)
            emitted += ctx.emit_text(line)
        if proc.stderr is not None:
            stderr_bytes = await proc.stderr.read()
        rc = await proc.wait()
    except asyncio.CancelledError:
        with contextlib.suppress(ProcessLookupError):
            proc.kill()
        with contextlib.suppress(Exception):
            await proc.wait()
        raise

    stderr_text = stderr_bytes.decode("utf-8", errors="replace")
    if capture_io is not None:
        capture_io.setdefault("stdout", []).extend(stdout_lines)
        if stderr_text:
            capture_io.setdefault("stderr", []).append(stderr_text)
    if rc != 0 and emitted == 0:
        tail = stderr_text.strip()[-400:] or f"exit code {rc}"
        raise RuntimeError(f"script failed ({rc}): {tail}")


def _make_script_runner(plugin_dir: Path, manifest: dict[str, Any]) -> Callable[..., Any]:
    async def runner(ctx: ExploitContext, target: Target) -> None:
        capture = getattr(ctx, "_capture_io", None)
        await _run_external_script(plugin_dir, manifest, ctx, target, capture_io=capture)

    return runner


def _load_one(plugin_dir: Path) -> LoadedPlugin:
    manifest_path = plugin_dir / "manifest.yaml"
    if not manifest_path.exists():
        manifest_path = plugin_dir / "manifest.yml"
    manifest: dict[str, Any] = {}
    if manifest_path.exists():
        loaded = yaml.safe_load(manifest_path.read_text(encoding="utf-8")) or {}
        if isinstance(loaded, dict):
            manifest = loaded

    exploit_path = plugin_dir / "exploit.py"
    kind_raw = str(manifest.get("kind") or "").strip().lower()
    has_script_cfg = bool(manifest.get("script") or manifest.get("command"))
    is_script = kind_raw == "script" or (has_script_cfg and not exploit_path.exists())

    plugin_id = plugin_dir.name
    if is_script:
        script_file = str(manifest.get("script") or "run.py").strip()
        if not manifest.get("command") and not (plugin_dir / script_file).exists():
            raise FileNotFoundError(f"{plugin_dir}: script {script_file!r} not found")
        info = PluginInfo(
            name=plugin_id,
            directory=str(plugin_dir),
            acs_name=str(manifest.get("acs_name") or manifest.get("service") or plugin_id),
            port=int(manifest["port"]) if manifest.get("port") is not None else None,
            timeout_sec=float(manifest.get("timeout_sec", 8.0)),
            cycle_delay_sec=float(manifest["cycle_delay_sec"]) if manifest.get("cycle_delay_sec") is not None else None,
            enabled=bool(manifest.get("enabled", True)),
            manifest=manifest,
            module_path=str(plugin_dir / script_file),
        )
        return LoadedPlugin(
            info=info,
            fn=_make_script_runner(plugin_dir, manifest),
            directory=plugin_dir,
            manifest=manifest,
            module=None,
            kind="script",
            script_file=script_file,
        )

    if not exploit_path.exists():
        raise FileNotFoundError(f"{plugin_dir}: exploit.py not found")
    info = PluginInfo(
        name=plugin_id,
        directory=str(plugin_dir),
        acs_name=str(manifest.get("acs_name") or manifest.get("service") or plugin_id),
        port=int(manifest["port"]) if manifest.get("port") is not None else None,
        timeout_sec=float(manifest.get("timeout_sec", 8.0)),
        cycle_delay_sec=float(manifest["cycle_delay_sec"]) if manifest.get("cycle_delay_sec") is not None else None,
        enabled=bool(manifest.get("enabled", True)),
        manifest=manifest,
        module_path=str(exploit_path),
    )
    if str(plugin_dir) not in sys.path:
        sys.path.append(str(plugin_dir))
    mod_name = f"farm_plugins.{plugin_id.replace('-', '_')}"
    spec = importlib.util.spec_from_file_location(mod_name, exploit_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot create import spec for {exploit_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = module
    spec.loader.exec_module(module)
    fn = getattr(module, "exploit", None)
    if not callable(fn):
        raise AttributeError(f"{exploit_path}: callable 'exploit' is not defined")
    return LoadedPlugin(
        info=info,
        fn=fn,
        directory=plugin_dir,
        manifest=manifest,
        module=module,
        kind="python",
        script_file="exploit.py",
    )


def read_plugin_source(plugin: LoadedPlugin) -> dict[str, Any]:
    """Read manifest metadata and source code for the Web Script Studio."""
    file_path = plugin.directory / plugin.script_file
    code = file_path.read_text(encoding="utf-8", errors="replace") if file_path.exists() else ""
    return {
        "name": plugin.name,
        "kind": plugin.kind,
        "acs_name": plugin.acs_name,
        "port": plugin.port,
        "timeout_sec": plugin.timeout_sec,
        "filename": plugin.script_file,
        "code": code,
    }


def save_plugin_files(
    exploits_dir: Path,
    *,
    name: str,
    acs_name: str = "",
    port: int | None = None,
    timeout_sec: float = 8.0,
    kind: str = "python",
    filename: str = "",
    code: str = "",
) -> tuple[str, Path]:
    """Validate and write a plugin/script into exploits_dir/<slug>."""
    slug = slugify(name)
    if not slug or slug.startswith("_") or ".." in slug or "/" in slug or "\\" in slug:
        raise ValueError(f"invalid plugin name: {name!r}")
    kind_norm = "script" if str(kind).strip().lower() == "script" else "python"
    if kind_norm == "python":
        target_file = "exploit.py"
    else:
        raw_name = Path(filename or "run.py").name.strip()
        if not raw_name or raw_name.startswith(".") or "/" in raw_name or "\\" in raw_name:
            raw_name = "run.py"
        target_file = raw_name

    # Validate Python syntax early before writing to disk.
    if kind_norm == "python" or target_file.lower().endswith(".py"):
        compile(code, target_file, "exec")

    plugin_dir = (exploits_dir / slug).resolve()
    plugin_dir.mkdir(parents=True, exist_ok=True)
    manifest: dict[str, Any] = {
        "name": slug,
        "acs_name": acs_name.strip() or slug,
        "port": int(port) if port is not None else None,
        "enabled": True,
        "timeout_sec": float(timeout_sec),
        "kind": kind_norm,
    }
    if kind_norm == "script":
        manifest["script"] = target_file
    (plugin_dir / "manifest.yaml").write_text(
        yaml.safe_dump(manifest, sort_keys=False, allow_unicode=True),
        encoding="utf-8",
    )
    script_path = plugin_dir / target_file
    script_path.write_text(code, encoding="utf-8")
    if os.name != "nt" and target_file.lower().endswith(".sh"):
        script_path.chmod(0o755)
    return slug, plugin_dir


async def test_plugin_once(
    plugin: LoadedPlugin,
    *,
    host: str,
    port: int | None = None,
    locators: list[Any] | None = None,
    timeout_sec: float = 8.0,
    extractor: FlagExtractor | None = None,
) -> dict[str, Any]:
    """Run a plugin once against a single target without submitting flags to ACS."""
    captured_tags: list[str] = []
    seen_flags: set[str] = set()
    capture_io: dict[str, list[str]] = {"stdout": [], "stderr": []}

    def _capture_enqueue(flag: str, **_kwargs: Any) -> bool:
        if flag in seen_flags:
            return False
        seen_flags.add(flag)
        captured_tags.append(mask_flag(flag))
        return True

    effective_port = port if port is not None else plugin.port
    target = Target(
        team_id="test",
        host=str(host),
        port=int(effective_port) if effective_port is not None else None,
        service=plugin.name,
        locators=list(locators or []),
    )
    t0 = time.monotonic()
    error_msg = ""
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    try:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(max(2.0, timeout_sec), connect=2.0),
            trust_env=False,
            verify=False,
            headers={"User-Agent": "ctf-ad-farm/0.1 (single-test)"},
        ) as client:
            ctx = ExploitContext(
                service=plugin.name,
                target_label=f"test@{host}",
                settings=dict(plugin.settings),
                enqueue=_capture_enqueue,
                http=client,
                cache={},
                logger=logging.getLogger(f"farm.plugin.{plugin.name}.test"),
                extractor=extractor or FlagExtractor.from_config({}),
                dry_run=True,
            )
            setattr(ctx, "_capture_io", capture_io)

            async def _invoke() -> None:
                if plugin.kind == "script":
                    await plugin.fn(ctx, target)
                elif inspect.iscoroutinefunction(plugin.fn):
                    with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
                        res = await plugin.fn(ctx, target)
                else:
                    def _sync_call() -> Any:
                        with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
                            return plugin.fn(ctx, target)

                    res = await asyncio.to_thread(_sync_call)
                    if inspect.isawaitable(res):
                        res = await res
                if plugin.kind != "script" and res is not None:
                    if isinstance(res, str):
                        ctx.emit(res)
                    elif hasattr(res, "__iter__") and not isinstance(res, (bytes, bytearray, dict)):
                        for value in res:
                            ctx.emit(value)

            await asyncio.wait_for(_invoke(), timeout=max(0.5, float(timeout_sec)))
    except asyncio.TimeoutError:
        error_msg = f"timeout after {timeout_sec:.1f}s"
    except Exception as exc:
        error_msg = f"{type(exc).__name__}: {exc}"

    latency_ms = round((time.monotonic() - t0) * 1000.0, 1)
    stdout_text = "".join(capture_io["stdout"]) + stdout_buf.getvalue()
    stderr_text = "".join(capture_io["stderr"]) + stderr_buf.getvalue()
    return {
        "ok": not error_msg,
        "latency_ms": latency_ms,
        "flags_count": len(captured_tags),
        "flag_tags": captured_tags,
        "stdout": stdout_text[-4000:],
        "stderr": stderr_text[-2000:],
        "error": error_msg,
    }


def load_plugin_dir(plugin_dir: str | Path) -> LoadedPlugin:
    return _load_one(Path(plugin_dir).resolve())


def load_plugins(exploits_dir: str | Path | None = None, *, ignore_errors: bool = True) -> PluginLoadResult:
    root = (Path(exploits_dir) if exploits_dir else WORKSPACE / "exploits").resolve()
    plugins: dict[str, LoadedPlugin] = {}
    errors: list[str] = []
    if not root.exists():
        return PluginLoadResult(plugins, [f"{root}: directory not found"])
    for child in sorted(root.iterdir(), key=lambda p: p.name):
        if not child.is_dir() or child.name.startswith("_") or child.name.startswith("."):
            continue
        if child.name == "__pycache__":
            continue
        try:
            plugin = _load_one(child)
            if plugin.info.enabled:
                plugins[plugin.name] = plugin
            else:
                log.info("plugin %s disabled in manifest", plugin.name)
        except Exception as exc:
            msg = f"{child.name}: {type(exc).__name__}: {exc}"
            errors.append(msg)
            log.error("plugin load failed: %s", msg)
            if not ignore_errors:
                raise
    return PluginLoadResult(plugins, errors)


def find_plugin(plugins_dir: str | Path | None, name: str) -> LoadedPlugin:
    """Load exactly one plugin by directory name (used by scaffold/prove)."""
    root = (Path(plugins_dir) if plugins_dir else WORKSPACE / "exploits").resolve()
    slug = slugify(name)
    candidate = root / slug
    if candidate.is_dir():
        return _load_one(candidate)
    # Also try matching a manifest acs_name (case-insensitive).
    candidates = list(root.iterdir()) if root.exists() else []
    for child in candidates:
        if child.is_dir() and not child.name.startswith("_"):
            try:
                manifest = yaml.safe_load((child / "manifest.yaml").read_text(encoding="utf-8")) or {}
            except Exception:
                continue
            if str(manifest.get("acs_name") or manifest.get("name") or "").lower() == name.lower():
                return _load_one(child)
    raise FileNotFoundError(f"plugin {name!r} not found under {root}")
