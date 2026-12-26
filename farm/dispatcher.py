"""Service/plugin dispatcher.

Architecture:
  * one ACS poll loop per service (fetches flag_ids/open_data at a safe rate);
  * one lightweight worker per (service, opponent team, plugin) that keeps
    re-running the exploit with the newest locators and immediately emits any
    flag it finds;
  * workers are independent: a slow target never delays the others;
  * a shared semaphore caps concurrent plugin calls;
  * the Submitter sends flags the moment ``ctx.emit`` is called.
"""

from __future__ import annotations

import asyncio
import inspect
import logging
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

import httpx

from .acs.base import AcsAdapter
from .config import EventConfig
from .context import ExploitContext
from .flags import FlagExtractor
from .models import ServiceRecord, Target, TargetBinding, TeamRecord
from .plugins import LoadedPlugin, load_plugin_dir
from .submitter import Submitter
from .telemetry import FarmTelemetry

log = logging.getLogger("farm.dispatcher")


@dataclass
class _Runtime:
    service: ServiceRecord
    plugins: list[LoadedPlugin] = field(default_factory=list)
    spec: Any = None
    bindings: dict[str, TargetBinding] = field(default_factory=dict)
    poll_failures: int = 0


class Dispatcher:
    def __init__(
        self,
        cfg: EventConfig,
        adapter: AcsAdapter,
        plugins: dict[str, LoadedPlugin],
        submitter: Submitter,
        http: httpx.AsyncClient,
        extractor: FlagExtractor,
        *,
        dry_run: bool = False,
        once: bool = False,
        telemetry: FarmTelemetry | None = None,
    ):
        self.cfg = cfg
        self.adapter = adapter
        self.plugins = plugins
        self.submitter = submitter
        self.http = http
        self.extractor = extractor
        self.dry_run = dry_run
        self.once = once
        self.telemetry = telemetry

        self._stop_event = asyncio.Event()
        self._sem = asyncio.Semaphore(max(1, int(cfg.farm.max_inflight)))
        self._runtimes: list[_Runtime] = []
        self._workers: dict[tuple[str, str, str], asyncio.Task[Any]] = {}
        self._plugin_caches: dict[str, dict[str, Any]] = defaultdict(dict)
        self._teams: dict[str, TeamRecord] = {}
        self._tasks: list[asyncio.Task[Any]] = []
        self._missing_host_warned: set[str] = set()
        self._worker_error_counts: dict[tuple[str, str, str], int] = defaultdict(int)
        self._paused_plugins: set[str] = set()
        self._last_status = 0.0

    # --------------------------------------------------------- runtime control
    def is_plugin_paused(self, name: str) -> bool:
        return name in self._paused_plugins

    def set_plugin_paused(self, name: str, paused: bool) -> bool:
        if name not in self.plugins:
            return False
        if paused:
            self._paused_plugins.add(name)
        else:
            self._paused_plugins.discard(name)
        if self.telemetry is not None:
            self.telemetry.set_plugin_paused(name, paused)
        log.info("plugin %s %s", name, "PAUSED" if paused else "RESUMED")
        return True

    def reload_plugin(self, name: str) -> tuple[bool, str]:
        old = self.plugins.get(name)
        if old is None:
            return False, f"plugin {name!r} not found"
        try:
            updated = load_plugin_dir(old.directory)
        except Exception as exc:
            msg = f"reload failed: {type(exc).__name__}: {exc}"
            log.warning("plugin %s %s", name, msg)
            return False, msg
        self.plugins[name] = updated
        for rt in self._runtimes:
            for idx, p in enumerate(rt.plugins):
                if p.name == name:
                    rt.plugins[idx] = updated
        for key in list(self._worker_error_counts):
            if key[2] == name:
                self._worker_error_counts[key] = 0
        if self.telemetry is not None:
            self.telemetry.register_plugin(
                updated.name,
                acs_name=updated.acs_name,
                port=updated.port,
                timeout_sec=updated.timeout_sec,
                paused=self.is_plugin_paused(name),
                kind=updated.kind,
            )
            self.telemetry.mark_plugin_reloaded(name)
        log.info("plugin %s RELOADED from %s", name, updated.directory)
        return True, f"reloaded {name}"

    def add_or_reload_plugin(self, slug: str, plugin_dir: Any) -> tuple[bool, str]:
        """Load a newly created plugin or hot-reload an existing one."""
        if slug in self.plugins:
            return self.reload_plugin(slug)
        try:
            loaded = load_plugin_dir(plugin_dir)
        except Exception as exc:
            return False, f"load failed: {type(exc).__name__}: {exc}"
        self.plugins[slug] = loaded
        chosen = ServiceRecord(id=loaded.acs_name, name=loaded.acs_name)
        rt = _Runtime(service=chosen, plugins=[loaded])
        self._runtimes.append(rt)
        if self.telemetry is not None:
            self.telemetry.register_service(loaded.name, acs_name=chosen.name, acs_id=str(chosen.id))
            self.telemetry.register_plugin(
                loaded.name,
                acs_name=chosen.name,
                port=loaded.port,
                timeout_sec=loaded.timeout_sec,
                paused=False,
                kind=loaded.kind,
            )
        log.info("plugin %s ADDED from %s", slug, plugin_dir)
        return True, f"added {slug}"

    # ------------------------------------------------------------------ setup
    async def _load_teams(self) -> dict[str, TeamRecord]:
        try:
            teams = await self.adapter.list_teams()
            self._teams = {str(t.id): t for t in teams}
            if self.telemetry is not None:
                for t in teams:
                    if not self.cfg.is_own(str(t.id), t.host):
                        self.telemetry.register_team(str(t.id), name=t.name, host=t.host or "")
        except Exception as exc:
            log.warning("adapter.list_teams failed: %s", exc)
            self._teams = {}
        return self._teams

    async def _resolve_services(self) -> list[_Runtime]:
        try:
            adapter_services = await self.adapter.list_services()
        except Exception as exc:
            log.warning("adapter.list_services failed: %s", exc)
            adapter_services = []
        by_name: dict[str, ServiceRecord] = {}
        by_id: dict[str, ServiceRecord] = {}
        for svc in adapter_services:
            by_name[svc.name.strip().lower()] = svc
            by_id[str(svc.id)] = svc

        groups: dict[str, _Runtime] = {}
        for plugin_name, plugin in self.plugins.items():
            spec = self.cfg.service_spec(plugin.name)
            if spec is None:
                for candidate in self.cfg.services:
                    if candidate.plugin and candidate.plugin.lower() == plugin.name.lower():
                        spec = candidate
                        break
            chosen: ServiceRecord | None = None
            if spec is not None:
                keys = [spec.acs_id, spec.acs_name, spec.name]
                for key in keys:
                    if not key:
                        continue
                    if str(key) in by_id:
                        chosen = by_id[str(key)]
                        break
                    if str(key).strip().lower() in by_name:
                        chosen = by_name[str(key).strip().lower()]
                        break
            if chosen is None:
                for key in (plugin.acs_name, plugin.name, plugin_name):
                    if key is None:
                        continue
                    if str(key).strip().lower() in by_name:
                        chosen = by_name[str(key).strip().lower()]
                        break
                    if str(key) in by_id:
                        chosen = by_id[str(key)]
                        break
            if chosen is None:
                if adapter_services:
                    log.warning(
                        "plugin %s: no ACS service matching acs_name=%r; available: %s. "
                        "Add a service mapping in config/event.yaml or set acs_name in manifest.",
                        plugin_name,
                        plugin.acs_name,
                        ", ".join(sorted(by_name)) or str([s.id for s in adapter_services]),
                    )
                    continue
                # Static/no-ACS mode: synthesize the service from config/plugin.
                sid = (spec.acs_id if spec and spec.acs_id else None) or (spec.acs_name if spec and spec.acs_name else None) or plugin.acs_name
                sname = (spec.acs_name if spec and spec.acs_name else None) or plugin.acs_name
                chosen = ServiceRecord(id=str(sid), name=str(sname))
            runtime = groups.get(chosen.key)
            if runtime is None:
                runtime = _Runtime(service=chosen, spec=spec)
                groups[chosen.key] = runtime
            runtime.plugins.append(plugin)
            if runtime.spec is None and spec is not None:
                runtime.spec = spec
            if self.telemetry is not None:
                self.telemetry.register_service(plugin.name, acs_name=chosen.name, acs_id=str(chosen.id))
                self.telemetry.register_plugin(
                    plugin.name,
                    acs_name=chosen.name,
                    port=self._effective_port(runtime, plugin),
                    timeout_sec=plugin.timeout_sec,
                    paused=self.is_plugin_paused(plugin.name),
                    kind=plugin.kind,
                )
        self._runtimes = list(groups.values())
        return self._runtimes

    # --------------------------------------------------------------- poll loop
    @staticmethod
    def _binding_map(bindings: list[TargetBinding]) -> dict[str, TargetBinding]:
        return {str(b.team_id): b for b in bindings}

    async def _poll_once(self, runtime: _Runtime) -> bool:
        try:
            bindings = await self.adapter.fetch_bindings(runtime.service)
            runtime.bindings = self._binding_map(bindings)
            runtime.poll_failures = 0
            if self.telemetry is not None:
                self.telemetry.record_acs_poll(True)
            return True
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            runtime.poll_failures += 1
            if self.telemetry is not None:
                self.telemetry.record_acs_poll(False, f"{runtime.service.name}: {exc}")
            log.warning("poll %s failed (%sx): %s", runtime.service.name, runtime.poll_failures, exc)
            return False

    async def _poll_loop(self, runtime: _Runtime) -> None:
        backoff = 0.25
        while not self._stop_event.is_set():
            ok = await self._poll_once(runtime)
            if ok:
                backoff = 0.25
                interval = float(self.cfg.farm.poll_interval_sec)
            else:
                interval = min(5.0, backoff)
                backoff = min(10.0, backoff * 2)
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=max(0.05, interval))
            except asyncio.TimeoutError:
                pass

    # ------------------------------------------------------------------ workers
    def _effective_port(self, runtime: _Runtime, plugin: LoadedPlugin) -> int | None:
        if plugin.port is not None:
            return plugin.port
        if runtime.spec is not None and runtime.spec.port is not None:
            return runtime.spec.port
        return None

    def _target_for(self, runtime: _Runtime, plugin: LoadedPlugin, team_id: str) -> Target | None:
        binding = runtime.bindings.get(str(team_id))
        team = self._teams.get(str(team_id))
        host = (binding.host if binding else None) or (team.host if team else None)
        if not host:
            key = f"{runtime.service.key}:{team_id}"
            if key not in self._missing_host_warned:
                self._missing_host_warned.add(key)
                log.warning("no host for team %s service %s; configure teams in config/event.yaml", team_id, runtime.service.name)
            return None
        if self.cfg.is_own(str(team_id), host):
            return None
        locators = list(binding.locators) if binding else []
        return Target(
            team_id=str(team_id),
            host=str(host),
            port=self._effective_port(runtime, plugin),
            service=runtime.service.name,
            locators=locators,
            team_name=(binding.team_name if binding else "") or (team.name if team else ""),
            meta={"acs_service_id": runtime.service.id, "plugin": plugin.name},
        )

    async def _invoke_plugin(self, runtime: _Runtime, plugin: LoadedPlugin, target: Target) -> None:
        label = f"{target.team_id}@{target.host}"
        settings = {}
        if runtime.spec is not None:
            settings.update(runtime.spec.options or {})
        settings.update(plugin.settings)
        ctx = ExploitContext(
            service=plugin.name,
            target_label=label,
            settings=settings,
            enqueue=self.submitter.enqueue,
            http=self.http,
            cache=self._plugin_caches[plugin.name],
            logger=logging.getLogger(f"farm.plugin.{plugin.name}"),
            extractor=self.extractor,
            dry_run=self.dry_run,
        )
        fn = plugin.fn
        if inspect.iscoroutinefunction(fn):
            result = await fn(ctx, target)
        else:
            result = await asyncio.to_thread(fn, ctx, target)
            if inspect.isawaitable(result):
                result = await result
        if result is None:
            return
        if isinstance(result, str):
            ctx.emit(result)
        elif isinstance(result, (list, tuple, set)):
            for value in result:
                ctx.emit(value)
        elif hasattr(result, "__iter__") and not isinstance(result, (bytes, bytearray, dict)):
            for value in result:
                ctx.emit(value)

    async def _worker_loop(self, runtime: _Runtime, plugin: LoadedPlugin, team_id: str) -> None:
        key = (runtime.service.key, team_id, plugin.name)
        delay = plugin.cycle_delay_sec if plugin.cycle_delay_sec is not None else float(self.cfg.farm.cycle_delay_sec)
        delay = max(0.0, min(float(delay), 60.0))
        timeout = max(0.1, float(plugin.timeout_sec or self.cfg.farm.plugin_timeout_sec))
        while not self._stop_event.is_set():
            current_plugin = self.plugins.get(plugin.name, plugin)
            delay = current_plugin.cycle_delay_sec if current_plugin.cycle_delay_sec is not None else float(self.cfg.farm.cycle_delay_sec)
            delay = max(0.0, min(float(delay), 60.0))
            timeout = max(0.1, float(current_plugin.timeout_sec or self.cfg.farm.plugin_timeout_sec))
            target = self._target_for(runtime, current_plugin, team_id)
            if target is None:
                try:
                    await asyncio.wait_for(self._stop_event.wait(), timeout=0.5)
                except asyncio.TimeoutError:
                    pass
                continue
            if current_plugin.name in self._paused_plugins:
                if self.telemetry is not None:
                    self.telemetry.record_worker_run(
                        service=current_plugin.name,
                        team_id=target.team_id,
                        team_name=target.team_name,
                        host=target.host,
                        status="paused",
                    )
                try:
                    await asyncio.wait_for(self._stop_event.wait(), timeout=0.5)
                except asyncio.TimeoutError:
                    pass
                continue
            t0 = time.monotonic()
            try:
                async with self._sem:
                    await asyncio.wait_for(self._invoke_plugin(runtime, current_plugin, target), timeout=timeout)
                self._worker_error_counts[key] = 0
                if self.telemetry is not None:
                    self.telemetry.record_worker_run(
                        service=current_plugin.name,
                        team_id=target.team_id,
                        team_name=target.team_name,
                        host=target.host,
                        status="ok",
                        latency_ms=(time.monotonic() - t0) * 1000.0,
                    )
            except asyncio.CancelledError:
                raise
            except asyncio.TimeoutError:
                n = self._worker_error_counts[key] + 1
                self._worker_error_counts[key] = n
                if self.telemetry is not None:
                    self.telemetry.record_worker_run(
                        service=current_plugin.name,
                        team_id=target.team_id,
                        team_name=target.team_name,
                        host=target.host,
                        status="timeout",
                        latency_ms=(time.monotonic() - t0) * 1000.0,
                        error=f"timeout after {timeout:.1f}s",
                    )
                if n <= 3 or n % 20 == 0:
                    log.warning("%s %s timeout after %.1fs (%sx)", current_plugin.name, self._target_label(target), timeout, n)
            except Exception as exc:
                n = self._worker_error_counts[key] + 1
                self._worker_error_counts[key] = n
                if self.telemetry is not None:
                    self.telemetry.record_worker_run(
                        service=current_plugin.name,
                        team_id=target.team_id,
                        team_name=target.team_name,
                        host=target.host,
                        status="error",
                        latency_ms=(time.monotonic() - t0) * 1000.0,
                        error=f"{type(exc).__name__}: {exc}",
                    )
                if n <= 3 or n % 20 == 0:
                    log.warning("%s %s error: %s: %s", current_plugin.name, self._target_label(target), type(exc).__name__, exc)
                else:
                    log.debug("%s %s error: %s", current_plugin.name, self._target_label(target), exc)
            elapsed = time.monotonic() - t0
            wait = max(0.0, delay - elapsed)
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=wait)
            except asyncio.TimeoutError:
                pass

    @staticmethod
    def _target_label(target: Target) -> str:
        return f"{target.team_id}@{target.host}"

    # --------------------------------------------------------------- supervision
    async def _supervise_workers(self) -> None:
        tick = max(0.1, min(1.0, float(self.cfg.farm.poll_interval_sec)))
        while not self._stop_event.is_set():
            for runtime in self._runtimes:
                team_ids = set(self._teams) | set(runtime.bindings)
                for team_id in sorted(team_ids):
                    if self.cfg.is_own(str(team_id)):
                        continue
                    for plugin in runtime.plugins:
                        key = (runtime.service.key, str(team_id), plugin.name)
                        task = self._workers.get(key)
                        if task is not None and not task.done():
                            continue
                        if self._target_for(runtime, plugin, str(team_id)) is None:
                            continue
                        task = asyncio.create_task(
                            self._worker_loop(runtime, plugin, str(team_id)),
                            name=f"worker:{plugin.name}:{team_id}",
                        )
                        self._workers[key] = task
                        self._tasks.append(task)
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=tick)
            except asyncio.TimeoutError:
                pass

    async def _status_loop(self) -> None:
        every = float(self.cfg.farm.status_every_sec)
        if every <= 0:
            return
        while not self._stop_event.is_set():
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=every)
            except asyncio.TimeoutError:
                pass
            if self._stop_event.is_set():
                break
            s = self.submitter.stats()
            live_workers = sum(1 for t in self._workers.values() if not t.done())
            if self.telemetry is not None:
                self.telemetry.update_submitter_stats(s, live_workers=live_workers)
            log.info(
                "STATUS workers=%d accepted=%d pending=%d rejected=%d seen=%d requests=%d",
                live_workers, s["accepted"], s["pending"], s["rejected"], s["seen"], s["requests"],
            )

    # -------------------------------------------------------------------- run
    async def run(self) -> None:
        self._stop_event.clear()
        await self._load_teams()
        runtimes = await self._resolve_services()
        if not runtimes:
            raise RuntimeError(
                "No services/plugins resolved. Put code in services/<slug>/source, scaffold an exploit, "
                "and make sure manifest acs_name matches the ACS service or config service mapping."
            )
        for rt in runtimes:
            log.info(
                "service %s (id=%s) plugins=%s",
                rt.service.name,
                rt.service.id,
                ",".join(p.name for p in rt.plugins),
            )
        poll_tasks = [asyncio.create_task(self._poll_loop(rt), name=f"poll:{rt.service.key}") for rt in runtimes]
        # Do an initial poll so workers get locators quickly.
        await asyncio.gather(*(self._poll_once(rt) for rt in runtimes), return_exceptions=True)
        self._tasks.extend(poll_tasks)
        self._tasks.append(asyncio.create_task(self._supervise_workers(), name="supervisor"))
        self._tasks.append(asyncio.create_task(self._status_loop(), name="status"))
        try:
            await asyncio.gather(*self._tasks)
        except asyncio.CancelledError:
            self._stop_event.set()
            for task in self._tasks:
                task.cancel()
            await asyncio.gather(*self._tasks, return_exceptions=True)
            raise

    async def run_once(self) -> None:
        """One pass over every service/target/plugin; useful for smoke tests."""
        await self._load_teams()
        runtimes = await self._resolve_services()
        if not runtimes:
            raise RuntimeError("No services/plugins resolved (run_once)")
        async def one(runtime: _Runtime, plugin: LoadedPlugin, target: Target) -> None:
            async with self._sem:
                try:
                    await asyncio.wait_for(self._invoke_plugin(runtime, plugin, target), timeout=max(0.1, plugin.timeout_sec))
                except asyncio.TimeoutError:
                    log.warning("once: %s %s timeout", plugin.name, self._target_label(target))
                except Exception as exc:
                    log.warning("once: %s %s error: %s", plugin.name, self._target_label(target), exc)
        jobs: list[asyncio.Task[Any]] = []
        for runtime in runtimes:
            await self._poll_once(runtime)
            team_ids = set(self._teams) | set(runtime.bindings)
            if not team_ids:
                log.warning("once: no teams known for service %s", runtime.service.name)
            for team_id in team_ids:
                for plugin in runtime.plugins:
                    target = self._target_for(runtime, plugin, str(team_id))
                    if target is None:
                        continue
                    jobs.append(asyncio.create_task(one(runtime, plugin, target)))
        if jobs:
            await asyncio.gather(*jobs)

    async def stop(self) -> None:
        self._stop_event.set()
        for task in self._tasks:
            if not task.done():
                task.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()
        self._workers.clear()
