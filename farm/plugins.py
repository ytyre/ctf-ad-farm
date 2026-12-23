"""Exploit plugin discovery and loading.

Plugin directory layout (one per service):

    exploits/<slug>/
        manifest.yaml
        exploit.py
        seed_test.py       # optional, required for automated local proof
        ... helper modules ...

Every exploit.py must expose ``exploit(ctx, target)`` (async recommended;
a sync function is run in a worker thread).  It can call ``ctx.emit(flag)`` at
any time to submit immediately.
"""

from __future__ import annotations

import importlib.util
import logging
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import yaml

from .config import WORKSPACE, slugify
from .models import PluginInfo

log = logging.getLogger("farm.plugins")


@dataclass(slots=True)
class LoadedPlugin:
    info: PluginInfo
    fn: Callable[..., Any]
    directory: Path
    manifest: dict[str, Any] = field(default_factory=dict)
    module: Any = None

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
    if not exploit_path.exists():
        raise FileNotFoundError(f"{plugin_dir}: exploit.py not found")
    plugin_id = plugin_dir.name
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
    return LoadedPlugin(info=info, fn=fn, directory=plugin_dir, manifest=manifest, module=module)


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
