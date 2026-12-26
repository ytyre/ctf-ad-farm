"""Command-line interface for the CTF workspace (python -m farm)."""

from __future__ import annotations

import argparse
import asyncio
import importlib.util
import json
import logging
import os
import shlex
import shutil
import sys
import time
from dataclasses import asdict
from pathlib import Path
from typing import Any

from . import __version__
from .acs import create_adapter, detect_acs_kind
from .config import EXAMPLE_CONFIG_PATH, WORKSPACE, load_config
from .discovery import DEFAULT_PORTS, parse_ports, scan_hosts
from .dispatcher import Dispatcher
from .findings import ALLOWED_STATUSES, add_finding, load_findings, rebuild_markdown, update_finding
from .flags import FlagExtractor
from .lab import minimal_config, prove_plugin
from .plugins import find_plugin, load_plugins
from .scaffold import scaffold_service
from .submitter import Submitter
from .telemetry import FarmTelemetry
from . import tui
from . import vm
from . import web


def _setup_logging(level: str = "INFO") -> None:
    logging.basicConfig(
        level=getattr(logging, str(level).upper(), logging.INFO),
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
        datefmt="%H:%M:%S",
        force=True,
    )


# ----------------------------------------------------------------- commands
def cmd_doctor(args: argparse.Namespace) -> int:
    ok = True
    print(f"ctf-ad-farm {__version__}")
    print(f"workspace: {WORKSPACE}")
    print(f"python: {sys.version.split()[0]} ({sys.executable})")
    if sys.version_info < (3, 11):
        print("  FAIL: Python 3.11+ required")
        ok = False
    mods = {
        "httpx": "async HTTP / ACS",
        "aiohttp": "mock servers / HTTP toolkit",
        "yaml": "manifest/config",
        "pwn": "pwntools (binary exploitation)",
        "grpc": "gRPC",
        "cryptography": "crypto/JWT",
        "fastapi": "local mock server",
        "uvicorn": "local mock server",
    }
    for mod, purpose in mods.items():
        present = importlib.util.find_spec(mod) is not None
        print(f"  [{'ok' if present else 'MISSING'}] {mod:<12} {purpose}")
        if not present and mod in ("httpx", "yaml"):
            ok = False
    # Optional external tools
    for binary in ("git", "docker", "nmap", "rg", "7z"):
        print(f"  [{'ok' if shutil.which(binary) else '--'}] {binary}")
    # Config status
    cfg_path = Path(args.config) if args.config else (WORKSPACE / "config" / "event.yaml")
    if cfg_path.exists():
        try:
            cfg = load_config(cfg_path)
            print(f"config: {cfg_path} (team_id={cfg.team_id!r}, teams={len(cfg.teams)}, services={len(cfg.services)})")
        except Exception as exc:
            print(f"config: FAIL to load: {exc}")
            ok = False
    else:
        print(f"config: not created yet ({cfg_path})")
        print(f"  copy {EXAMPLE_CONFIG_PATH.name} -> config/event.yaml and fill in team data")
    # Plugins
    result = load_plugins(ignore_errors=True)
    print(f"plugins loaded: {len(result.plugins)}; errors: {len(result.errors)}")
    for err in result.errors:
        print(f"  plugin error: {err}")
    # Git repository
    print(f"git repo: {'yes' if (WORKSPACE / '.git').exists() else 'no'}")
    return 0 if ok else 1


async def _cmd_detect_async(args: argparse.Namespace) -> int:
    kind = await detect_acs_kind(args.url, timeout_sec=args.timeout, verify_tls=not args.insecure)
    if not kind:
        print("ACS not detected (tried VolgaCTF Final and HackerDom/checksystem APIs).")
        print("If this is a custom checksystem, collect one example curl for flag ids and submission; add an adapter.")
        return 2
    print(f"Detected ACS: {kind}")
    if args.config:
        cfg = load_config(args.config)
    else:
        cfg = minimal_config()
        cfg.acs = {"kind": kind, "base_url": args.url, "verify_tls": not args.insecure}
    cfg.acs.update({"kind": kind, "base_url": args.url, "verify_tls": not args.insecure, "timeout_sec": args.timeout})
    adapter = await create_adapter(cfg)
    try:
        services = await adapter.list_services()
        teams = await adapter.list_teams()
        print("services:")
        for svc in services:
            print(f"  {svc.id}: {svc.name}")
        print(f"teams: {len(teams)}")
        for team in teams[:30]:
            print(f"  {team.id}: {team.name} host={team.host}")
    finally:
        await adapter.close()
    return 0


def cmd_detect(args: argparse.Namespace) -> int:
    return asyncio.run(_cmd_detect_async(args))


def cmd_scan(args: argparse.Namespace) -> int:
    cfg = None
    cfg_path = args.config or (WORKSPACE / "config" / "event.yaml")
    if Path(cfg_path).exists():
        try:
            cfg = load_config(cfg_path)
        except Exception as exc:
            print(f"warning: cannot load config {cfg_path}: {exc}", file=sys.stderr)
    cidr = args.cidr or (cfg.network_cidr if cfg else None)
    if not cidr:
        print("error: pass --cidr or set network_cidr in config/event.yaml", file=sys.stderr)
        return 2
    ports = parse_ports(args.ports) if args.ports else DEFAULT_PORTS
    if cfg and not args.ports:
        d = dict(cfg.raw.get("discovery") or {})
        if d.get("ports"):
            ports = parse_ports(d["ports"])
    exclude = set(cfg.own_ips if cfg else []) | set(args.exclude or [])
    print(f"scanning {cidr}: {len(ports)} ports, timeout={args.timeout}s, concurrency={args.concurrency}, excluding={sorted(exclude)}")
    started = time.monotonic()
    results = asyncio.run(scan_hosts(cidr, ports, concurrency=args.concurrency, timeout=args.timeout, exclude_ips=exclude))
    elapsed = time.monotonic() - started
    print(f"found {len(results)} hosts in {elapsed:.1f}s")
    for row in results:
        print(f"  {row['host']:<16} ports={','.join(map(str, row['open_ports']))}")
    if args.json_out:
        out = Path(args.json_out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps({"cidr": cidr, "ports": ports, "hosts": results, "ts": time.time()}, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"written: {out}")
    return 0


def cmd_scaffold(args: argparse.Namespace) -> int:
    paths = scaffold_service(args.name, acs_name=args.acs_name, port=args.port, force=args.force)
    print(f"scaffolded {args.name}:")
    for key, value in paths.items():
        print(f"  {key}: {value}")
    print("\nNext: put service source under services/<name>/source, fill analyses/<name>.md, edit exploit.py/seed_test.py, then:")
    print(f"  .venv\\Scripts\\python -m farm prove {args.name}")
    return 0


async def _prove_async(args: argparse.Namespace) -> int:
    cfg = None
    if args.config:
        cfg = load_config(args.config)
    else:
        try:
            cfg = load_config()
        except FileNotFoundError:
            cfg = minimal_config()
    plugin = find_plugin(args.plugin_dir or (WORKSPACE / "exploits"), args.name)
    result = await prove_plugin(cfg, plugin, host=args.host, port=args.port, test_flag=args.flag, timeout_sec=args.timeout)
    print(f"[{'PASS' if result.success else 'FAIL'}] {result.service}: {result.message}")
    print(f"  test flag: {result.test_flag}")
    print(f"  captured ({len(result.captured)}): {result.captured[:20]}")
    print(f"  locators: {str(result.locators)[:500]}")
    if not result.success and result.seed_output:
        print("  seed/exploit output tail:")
        print("   " + result.seed_output.replace("\n", "\n   ")[-2000:])
    return 0 if result.success else 1


def cmd_prove(args: argparse.Namespace) -> int:
    return asyncio.run(_prove_async(args))


def cmd_findings(args: argparse.Namespace) -> int:
    action = args.findings_action
    if action == "add":
        row = add_finding(
            service=args.service,
            title=args.title,
            status=args.status,
            version=args.version,
            location=args.location or "",
            exploit=args.exploit or "",
            proof=args.proof or "",
            description=args.description or "",
            fix=args.fix or "",
            author=args.author or "",
        )
        print(f"{row['id']} added -> FINDINGS.md")
        return 0
    if action == "list":
        rows = load_findings()
        if args.service:
            rows = [r for r in rows if r.get("service") == args.service]
        if args.json:
            print(json.dumps(rows, ensure_ascii=False, indent=2))
        else:
            for r in rows:
                print(f"{r.get('id')} [{r.get('status')}] {r.get('service')} — {r.get('title')} ({r.get('location', '')})")
            if not rows:
                print("no findings yet")
        return 0
    if action == "update":
        changes: dict[str, Any] = {}
        for k in ("status", "version", "title", "location", "exploit", "proof", "description", "fix"):
            v = getattr(args, k, None)
            if v is not None:
                changes[k] = v
        if args.status is not None and args.status not in ALLOWED_STATUSES:
            print(f"error: status must be one of {ALLOWED_STATUSES}", file=sys.stderr)
            return 2
        row = update_finding(args.id, **changes)
        if row is None:
            print(f"error: finding {args.id} not found", file=sys.stderr)
            return 2
        print(f"{args.id} updated -> FINDINGS.md")
        return 0
    if action == "rebuild":
        rebuild_markdown()
        print("FINDINGS.md rebuilt")
        return 0
    return 2


async def _submit_async(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    adapter = await create_adapter(cfg)
    submitter = Submitter(
        adapter,
        rate_limit_rps=cfg.farm.submit_rate_limit_rps,
        max_batch_size=cfg.farm.submit_batch_size,
        submit_concurrency=cfg.farm.submit_concurrency,
        retry_max=0 if args.no_retry else cfg.farm.retry_max,
        retry_base_sec=cfg.farm.retry_base_sec,
        dry_run=args.dry_run,
        journal_path=WORKSPACE / "team_state" / "submissions.jsonl",
        logger=logging.getLogger("farm.submitter.manual"),
    )
    await submitter.start()
    for f in args.flags:
        submitter.enqueue(f, source="manual", service="manual")
    await submitter.flush(timeout=args.timeout)
    print("stats:", submitter.stats())
    await submitter.stop()
    await adapter.close()
    return 0


def cmd_submit(args: argparse.Namespace) -> int:
    return asyncio.run(_submit_async(args))


def _make_http_client() -> Any:
    import os
    import httpx

    return httpx.AsyncClient(
        timeout=httpx.Timeout(8.0, connect=2.0),
        headers={"User-Agent": "ctf-ad-farm/0.1"},
        limits=httpx.Limits(max_connections=128, max_keepalive_connections=64),
        proxy=os.environ.get("CTF_PROXY") or None,
    )


async def _farm_async(cfg: Any, args: argparse.Namespace) -> int:
    if not args.dry_run:
        # Refuse an accidental live run before the event identity is configured:
        # without a real team_id the dispatcher could attack our own team, and
        # without a token every submission fails. Dry-run stays available.
        tid = str(cfg.team_id or "").strip()
        if not tid or tid.upper().startswith("REPLACE"):
            print("error: live run refused: team_id is not configured from ACS (config/event.yaml)", file=sys.stderr)
            return 2
        if not str(cfg.acs.get("token") or "").strip():
            print("error: live run refused: ACS_TOKEN is empty (.env); wait for the organizers' token", file=sys.stderr)
            return 2
    adapter = await create_adapter(cfg)
    plugins_result = load_plugins(args.plugins_dir)
    if plugins_result.errors:
        for err in plugins_result.errors:
            logging.getLogger("farm.cli").error("plugin error: %s", err)
    if not plugins_result.plugins:
        print("error: no plugins loaded. Use `python -m farm scaffold <service>` and put exploit.py with exploit(ctx, target).", file=sys.stderr)
        await adapter.close()
        return 2
    effective_dry = bool(args.dry_run) or not bool(getattr(adapter, "supports_submission", True))
    if effective_dry and not args.dry_run:
        logging.getLogger("farm.cli").warning("adapter %s has no submission API; running in dry-run mode", adapter.kind)
    extractor = FlagExtractor.from_config(cfg.flags)
    http = _make_http_client()
    mode = "dry-run" if effective_dry else "live"
    telemetry = FarmTelemetry(
        mode=mode,
        event_name=str(cfg.name or "ctf-ad-farm"),
        acs_kind=str(getattr(adapter, "kind", "auto")),
        round_sec=int(getattr(cfg.farm, "round_sec", 60)),
    )

    def _on_submit_event(ev: dict[str, Any]) -> None:
        telemetry.record_submission(
            status=str(ev.get("status") or "unknown"),
            flag_tag=str(ev.get("flag_tag") or ""),
            service=str(ev.get("service") or ""),
            target=str(ev.get("target") or ""),
            message=str(ev.get("message") or ""),
            attempts=int(ev.get("attempts") or 0),
            ts=float(ev.get("ts") or time.time()),
        )

    submitter = Submitter(
        adapter,
        rate_limit_rps=cfg.farm.submit_rate_limit_rps,
        max_batch_size=cfg.farm.submit_batch_size,
        submit_concurrency=cfg.farm.submit_concurrency,
        retry_max=cfg.farm.retry_max,
        retry_base_sec=cfg.farm.retry_base_sec,
        dry_run=effective_dry,
        journal_path=WORKSPACE / "team_state" / "submissions.jsonl",
        logger=logging.getLogger("farm.submitter"),
        on_event=_on_submit_event,
    )
    dispatcher = Dispatcher(
        cfg,
        adapter,
        plugins_result.plugins,
        submitter,
        http,
        extractor,
        dry_run=effective_dry,
        once=args.once,
        telemetry=telemetry,
    )
    ui_stop = asyncio.Event()
    ui_task: asyncio.Task[Any] | None = None
    if getattr(args, "ui", False):
        app = web.create_app(telemetry, dispatcher=dispatcher, submitter=submitter, extractor=extractor)
        ui_host = str(args.ui_host)
        ui_port = int(args.ui_port)
        logging.getLogger("farm.cli").info("Web Dashboard: http://%s:%d", ui_host, ui_port)
        ui_task = asyncio.create_task(web.run_embedded_server(app, host=ui_host, port=ui_port, stop_event=ui_stop))
    await submitter.start()
    rc = 0
    try:
        if args.once:
            await dispatcher.run_once()
            await submitter.flush(timeout=args.flush_timeout)
            print("stats:", submitter.stats())
        else:
            await dispatcher.run()
    except asyncio.CancelledError:
        await dispatcher.stop()
    finally:
        ui_stop.set()
        if ui_task is not None:
            try:
                await asyncio.wait_for(ui_task, timeout=3.0)
            except Exception:
                ui_task.cancel()
        try:
            await submitter.stop(drain=True)
        except Exception as exc:
            logging.getLogger("farm.cli").warning("submitter stop: %s", exc)
        await http.aclose()
        await adapter.close()
    return rc


async def _cmd_ui_async(args: argparse.Namespace) -> int:
    stop_event = asyncio.Event()
    bg_task: asyncio.Task[Any] | None = None
    demo_sim: web.DemoSimulator | None = None
    if args.demo:
        telemetry = FarmTelemetry(mode="demo", event_name="ctf-ad-farm (demo)", acs_kind="forcad")
        demo_sim = web.DemoSimulator(telemetry)
        bg_task = asyncio.create_task(demo_sim.run(stop_event))
    else:
        journal = Path(args.journal)
        telemetry = FarmTelemetry(mode="journal", event_name=journal.name, acs_kind="log")
        bg_task = asyncio.create_task(web.tail_journal(telemetry, journal, stop_event))

    app = web.create_app(telemetry, demo_sim=demo_sim)
    print(f"Dashboard running at http://{args.host}:{args.port} (mode={'demo' if args.demo else 'journal'})")
    try:
        await web.run_embedded_server(app, host=args.host, port=int(args.port), stop_event=stop_event)
    finally:
        stop_event.set()
        if bg_task is not None:
            bg_task.cancel()
            await asyncio.gather(bg_task, return_exceptions=True)
    return 0


def cmd_ui(args: argparse.Namespace) -> int:
    try:
        return asyncio.run(_cmd_ui_async(args))
    except KeyboardInterrupt:
        return 0


def cmd_watch(args: argparse.Namespace) -> int:
    return tui.run_watch(Path(args.journal), once=args.once, refresh_sec=args.refresh)


def cmd_farm(args: argparse.Namespace) -> int:
    _setup_logging(args.log_level or "INFO")
    cfg = load_config(args.config)
    try:
        return asyncio.run(_farm_async(cfg, args))
    except KeyboardInterrupt:
        print("\ninterrupted")
        return 130


# ----------------------------------------------------------------- VirtualBox
def _default_vm_name() -> str | None:
    env = os.environ.get("CTF_VM_NAME")
    if env:
        return env
    try:
        vms = vm.list_vms()
    except Exception:
        return None
    candidates = [v.name for v in vms if any(tok in v.name.lower() for tok in ("ctf", "vuln", "volgactf", "nsk"))]
    if len(candidates) == 1:
        return candidates[0]
    return None


def _print_diff(lines: list[str], dry_run: bool) -> None:
    prefix = "DRY-RUN" if dry_run else "RUN"
    for cmd in lines:
        print(f"[{prefix}] VBoxManage " + " ".join(shlex.quote(x) for x in cmd))


def cmd_vm(args: argparse.Namespace) -> int:
    action = args.vm_action
    if action == "list":
        try:
            vms = vm.list_vms()
        except vm.VBoxError as exc:
            print(f"VBoxManage error: {exc}", file=sys.stderr)
            return 2
        for v in vms:
            print(f"{v.name} | {v.uuid} | {v.state}")
        return 0

    if action == "ssh-wait":
        print(f"waiting for SSH banner on {args.host}:{args.port} (timeout {args.timeout}s)...")
        started = time.monotonic()
        ok, detail = vm.wait_for_ssh(args.host, args.port, args.timeout)
        elapsed = time.monotonic() - started
        print(f"{'SSH READY' if ok else 'SSH NOT READY'} after {elapsed:.1f}s: {detail}")
        return 0 if ok else 1

    name = args.name or _default_vm_name()
    if not name:
        print("error: VM name not specified and could not be guessed; pass --name (or set CTF_VM_NAME)", file=sys.stderr)
        return 2

    if action == "doctor":
        exe = vm.find_vboxmanage()
        if not exe:
            print("VBoxManage not found")
            return 2
        rc, out, err = vm._run(["--version"])
        print(f"VBoxManage: {exe} version={out.strip() or err.strip()}")
        print("\nHost adapters:")
        adapters = vm.get_host_adapters()
        for a in adapters:
            print(f"  {'UP  ' if a['isup'] else 'DOWN'} {a['name']:<42} ipv4={','.join(a['ipv4']) or '-'}")
        try:
            info = vm.show_vm_info(name)
        except vm.VBoxError as exc:
            print(f"VM error: {exc}", file=sys.stderr)
            return 2
        print(f"\nVM: {info.name} state={info.state} os={info.os_type} memory={info.memory_mb}MB cpus={info.cpus}")
        for idx, n in info.nics.items():
            extra = ""
            if n["type"] == "bridged":
                extra = f" bridge={n['bridge']} cable={n['cable']}"
                h = vm.host_adapter_by_name(n["bridge"])
                if h is None:
                    print(f"  WARNING: bridged adapter {n['bridge']!r} not found among host adapters")
                elif not h["isup"]:
                    print(f"  WARNING: bridged adapter {n['bridge']!r} is DOWN on host -> VM has no game network")
            elif n["type"] == "hostonly":
                extra = f" hostonly={n['hostonly']}"
            print(f"  NIC{idx}: {n['type']}{extra} mac={n['mac']}")
        if info.vrde:
            print(f"  VRDE: {info.vrde} port={info.vrde_port}")
        snaps = vm.get_snapshots(name)
        print(f"  Snapshots: {'; '.join(s.strip() for s in snaps[:8] if s.strip()) or 'none'}")
        print(f"  Disk: {info.vdi_paths[0] if info.vdi_paths else '-'}")
        return 0

    if action == "show":
        try:
            info = vm.show_vm_info(name)
        except vm.VBoxError as exc:
            print(f"VM error: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(asdict(info), ensure_ascii=False, indent=2))
        else:
            print(f"name={info.name}\nstate={info.state}\nos={info.os_type}\nmemory_mb={info.memory_mb}\ncpus={info.cpus}")
            for idx, n in info.nics.items():
                print(f"NIC{idx}: {n}")
            print("snapshots:")
            for s in vm.get_snapshots(name):
                print("  " + s)
        return 0

    if action == "start":
        rc, out, err = vm._run(["startvm", name, "--type", args.type])
        print((out + err).strip())
        return rc

    if action == "stop":
        rc, out, err = vm._run(["controlvm", name, args.mode])
        print((out + err).strip())
        return rc

    if action == "snapshot":
        chosen = [k for k in ("list", "take", "restore", "delete") if getattr(args, k)]
        if len(chosen) != 1:
            print("error: choose exactly one of --list/--take/--restore/--delete", file=sys.stderr)
            return 2
        act = chosen[0]
        label = getattr(args, act) if act != "list" else ""
        if act != "list" and not label:
            print(f"error: --{act} needs a value", file=sys.stderr)
            return 2
        rc, out, err = vm.snapshot_cmd(name, "take" if act == "take" else act, label or "")
        print((out + err).strip())
        return rc

    if action == "set":
        try:
            info = vm.show_vm_info(name)
        except vm.VBoxError as exc:
            print(f"VM error: {exc}", file=sys.stderr)
            return 2
        if info.state not in ("poweroff", "powered off"):
            print(f"error: VM must be powered off (state={info.state}); stop it first", file=sys.stderr)
            return 2
        mods: list[str] = []
        if args.memory is not None:
            if args.memory < 512 or args.memory % 4:
                print("error: memory must be >=512 MB and divisible by 4", file=sys.stderr)
                return 2
            mods += ["--memory", str(args.memory)]
        if args.cpus is not None:
            if args.cpus < 1:
                print("error: cpus must be >=1", file=sys.stderr)
                return 2
            mods += ["--cpus", str(args.cpus)]
        if not mods:
            print("nothing to change (use --memory/--cpus)")
            return 0
        cmds = [["modifyvm", name, *mods]]
        _print_diff(cmds, args.dry_run)
        if not args.dry_run:
            for c in cmds:
                rc, out, err = vm._run(c)
                if rc:
                    print((out + err).strip(), file=sys.stderr)
                    return rc
        return 0

    if action == "net":
        try:
            info = vm.show_vm_info(name)
        except vm.VBoxError as exc:
            print(f"VM error: {exc}", file=sys.stderr)
            return 2
        if info.state not in ("poweroff", "powered off"):
            print(f"error: VM must be powered off to change NIC settings (state={info.state}); stop it first", file=sys.stderr)
            return 2
        idx = int(args.adapter)
        if idx < 1 or idx > 8:
            print("error: adapter must be 1..8", file=sys.stderr)
            return 2
        mode = args.mode
        cmd = ["modifyvm", name, f"--nic{idx}", mode]
        warning = ""
        if mode == "bridged":
            iface = args.bridge_if
            if not iface:
                print("error: --bridge-if is required for bridged mode; available:", *vm.get_bridgedifs(), sep="\n  ", file=sys.stderr)
                return 2
            cmd += [f"--bridgeadapter{idx}", iface]
            h = vm.host_adapter_by_name(iface)
            if h is None:
                warning = f"WARNING: host adapter {iface!r} not found among current adapters"
            elif not h["isup"]:
                warning = f"WARNING: host adapter {iface!r} is currently DOWN"
        elif mode == "hostonly":
            iface = args.hostonly_if
            if not iface:
                hosts = vm.get_hostonlyifs()
                if len(hosts) == 1:
                    iface = hosts[0]
                else:
                    print("error: --hostonly-if required; available:", *hosts, sep="\n  ", file=sys.stderr)
                    return 2
            cmd += [f"--hostonlyadapter{idx}", iface]
        elif mode == "none":
            pass
        if args.mac:
            cmd += [f"--macaddress{idx}", args.mac]
        if args.cable:
            cmd += [f"--cableconnected{idx}", args.cable]
        if args.nictype:
            cmd += [f"--nictype{idx}", args.nictype]
        if warning:
            print(warning, file=sys.stderr)
        _print_diff([cmd], args.dry_run)
        if not args.dry_run:
            rc, out, err = vm._run(cmd)
            if rc:
                print((out + err).strip(), file=sys.stderr)
                return rc
            print("network adapter updated")
        return 0

    if action == "portfwd":
        try:
            info = vm.show_vm_info(name)
        except vm.VBoxError as exc:
            print(f"VM error: {exc}", file=sys.stderr)
            return 2
        if info.state not in ("poweroff", "powered off"):
            print(f"error: VM must be powered off (state={info.state})", file=sys.stderr)
            return 2
        idx = int(args.adapter)
        if args.delete:
            rule = args.rule_name or ""
            if not rule:
                print("error: --rule is required with --delete", file=sys.stderr)
                return 2
            cmd = ["modifyvm", name, f"--natpf{idx}", "delete", rule]
        else:
            for label, value in (("host-port", args.host_port), ("guest-port", args.guest_port)):
                if value is None or not (1 <= int(value) <= 65535):
                    print(f"error: {label} must be 1..65535", file=sys.stderr)
                    return 2
            rule_name = args.rule_name or "rule"
            spec = f"{rule_name},{args.proto},{args.host_ip or ''},{args.host_port},{args.guest_ip or ''},{args.guest_port}"
            cmd = ["modifyvm", name, f"--natpf{idx}", spec]
        if idx not in info.nics or info.nics[idx].get("type") != "nat":
            print(f"WARNING: NIC{idx} is not NAT; port forwarding for it will not be used", file=sys.stderr)
        _print_diff([cmd], args.dry_run)
        if not args.dry_run:
            rc, out, err = vm._run(cmd)
            if rc:
                print((out + err).strip(), file=sys.stderr)
                return rc
            print("port-forward updated")
        return 0

    if action == "screenshot":
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        rc, stdout, err = vm._run(["controlvm", name, "screenshotpng", str(out.resolve())])
        if rc:
            print((stdout + err).strip(), file=sys.stderr)
            return rc
        print(f"screenshot written: {out.resolve()}")
        return 0

    if action == "guestprops":
        rc, out, err = vm._run(["guestproperty", "enumerate", name])
        lines = (out + err).splitlines()
        if args.filter:
            lines = [ln for ln in lines if args.filter.lower() in ln.lower()]
        print("\n".join(lines[:300]))
        return rc

    print(f"unknown vm action {action}", file=sys.stderr)
    return 2


# -------------------------------------------------------------------- parser
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="python -m farm", description="Fast Attack-Defence flag farm toolkit")
    p.add_argument("--version", action="version", version=f"ctf-ad-farm {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    d = sub.add_parser("doctor", help="check dependencies/config/plugins")
    d.add_argument("--config")
    d.set_defaults(func=cmd_doctor)

    d = sub.add_parser("detect", help="auto-detect the ACS API at a URL")
    d.add_argument("--url", required=True)
    d.add_argument("--timeout", type=float, default=4.0)
    d.add_argument("--insecure", action="store_true")
    d.add_argument("--config")
    d.set_defaults(func=cmd_detect)

    s = sub.add_parser("scan", help="scan the local team network for open ports")
    s.add_argument("--cidr")
    s.add_argument("--ports")
    s.add_argument("--exclude", action="append", default=[])
    s.add_argument("--config")
    s.add_argument("--timeout", type=float, default=0.25)
    s.add_argument("--concurrency", type=int, default=512)
    s.add_argument("--json-out")
    s.set_defaults(func=cmd_scan)

    s = sub.add_parser("scaffold", help="create analysis + exploit plugin from templates")
    s.add_argument("name")
    s.add_argument("--acs-name")
    s.add_argument("--port", type=int)
    s.add_argument("--force", action="store_true")
    s.set_defaults(func=cmd_scaffold)

    s = sub.add_parser("prove", help="plant a synthetic flag locally and verify the exploit")
    s.add_argument("name")
    s.add_argument("--plugin-dir")
    s.add_argument("--config")
    s.add_argument("--host")
    s.add_argument("--port", type=int)
    s.add_argument("--flag")
    s.add_argument("--timeout", type=float)
    s.set_defaults(func=cmd_prove)

    s = sub.add_parser("submit", help="manually submit one or more flags via configured ACS")
    s.add_argument("flags", nargs="+")
    s.add_argument("--config", default=str(WORKSPACE / "config" / "event.yaml"))
    s.add_argument("--dry-run", action="store_true")
    s.add_argument("--no-retry", action="store_true")
    s.add_argument("--timeout", type=float, default=60.0)
    s.set_defaults(func=cmd_submit)

    f = sub.add_parser("findings", help="shared vulnerability register")
    fsub = f.add_subparsers(dest="findings_action", required=True)
    fa = fsub.add_parser("add")
    fa.add_argument("--service", required=True)
    fa.add_argument("--title", required=True)
    fa.add_argument("--status", choices=list(ALLOWED_STATUSES), default="hypothesis")
    fa.add_argument("--version", default="auto")
    fa.add_argument("--location", default="")
    fa.add_argument("--exploit", default="")
    fa.add_argument("--proof", default="")
    fa.add_argument("--description", default="")
    fa.add_argument("--fix", default="")
    fa.add_argument("--author", default="")
    fa.set_defaults(func=cmd_findings)
    fl = fsub.add_parser("list")
    fl.add_argument("--service")
    fl.add_argument("--json", action="store_true")
    fl.set_defaults(func=cmd_findings)
    fu = fsub.add_parser("update")
    fu.add_argument("id")
    fu.add_argument("--status", choices=list(ALLOWED_STATUSES))
    fu.add_argument("--version")
    fu.add_argument("--title")
    fu.add_argument("--location")
    fu.add_argument("--exploit")
    fu.add_argument("--proof")
    fu.add_argument("--description")
    fu.add_argument("--fix")
    fu.set_defaults(func=cmd_findings)
    fr = fsub.add_parser("rebuild")
    fr.set_defaults(func=cmd_findings)

    fr = sub.add_parser("farm", help="run the continuous flag farm (or --once)")
    fr.add_argument("--config", default=str(WORKSPACE / "config" / "event.yaml"))
    fr.add_argument("--once", action="store_true")
    fr.add_argument("--dry-run", action="store_true")
    fr.add_argument("--log-level")
    fr.add_argument("--plugins-dir")
    fr.add_argument("--flush-timeout", type=float, default=30.0)
    fr.add_argument("--ui", action="store_true", help="start embedded web dashboard")
    fr.add_argument("--ui-host", default="127.0.0.1")
    fr.add_argument("--ui-port", type=int, default=8765)
    fr.set_defaults(func=cmd_farm)

    ui = sub.add_parser("ui", help="start standalone web dashboard (journal tail or --demo)")
    ui.add_argument("--host", default="127.0.0.1")
    ui.add_argument("--port", type=int, default=8765)
    ui.add_argument("--demo", action="store_true", help="run with live simulated traffic")
    ui.add_argument("--journal", default=str(WORKSPACE / "team_state" / "submissions.jsonl"))
    ui.set_defaults(func=cmd_ui)

    wt = sub.add_parser("watch", help="cross-platform Rich terminal monitor for submissions.jsonl")
    wt.add_argument("--journal", default=str(WORKSPACE / "team_state" / "submissions.jsonl"))
    wt.add_argument("--once", action="store_true")
    wt.add_argument("--refresh", type=float, default=1.5)
    wt.set_defaults(func=cmd_watch)

    # --------------------------------------------------------------- VirtualBox
    vm_root = sub.add_parser("vm", help="VirtualBox VM / network / SSH helpers (VBoxManage)")
    vsub = vm_root.add_subparsers(dest="vm_action", required=True)

    vp = vsub.add_parser("list", help="list VirtualBox VMs")
    vp.set_defaults(func=cmd_vm)

    vp = vsub.add_parser("doctor", help="show host adapters + VM NIC/bridge/snapshot state")
    vp.add_argument("--name")
    vp.set_defaults(func=cmd_vm)

    vp = vsub.add_parser("show", help="show parsed VM info")
    vp.add_argument("--name")
    vp.add_argument("--json", action="store_true")
    vp.set_defaults(func=cmd_vm)

    vp = vsub.add_parser("start", help="start VM")
    vp.add_argument("--name")
    vp.add_argument("--type", choices=("headless", "gui"), default="headless")
    vp.set_defaults(func=cmd_vm)

    vp = vsub.add_parser("stop", help="stop VM via controlvm")
    vp.add_argument("--name")
    vp.add_argument("--mode", choices=("acpipowerbutton", "savestate", "poweroff"), default="acpipowerbutton")
    vp.set_defaults(func=cmd_vm)

    vp = vsub.add_parser("snapshot", help="list/take/restore/delete VM snapshots")
    vp.add_argument("--name")
    sg = vp.add_mutually_exclusive_group(required=True)
    sg.add_argument("--list", action="store_true")
    sg.add_argument("--take", metavar="LABEL")
    sg.add_argument("--restore", metavar="LABEL")
    sg.add_argument("--delete", metavar="LABEL")
    vp.set_defaults(func=cmd_vm)

    vp = vsub.add_parser("set", help="change VM memory/CPU count (powered off)")
    vp.add_argument("--name")
    vp.add_argument("--memory", type=int, help="RAM in MB (divisible by 4)")
    vp.add_argument("--cpus", type=int)
    vp.add_argument("--dry-run", action="store_true")
    vp.set_defaults(func=cmd_vm)

    vp = vsub.add_parser("net", help="switch a VM NIC (bridged/hostonly/nat/none)")
    vp.add_argument("--name")
    vp.add_argument("--adapter", type=int, default=1)
    vp.add_argument("--mode", choices=("bridged", "hostonly", "nat", "none"), required=True)
    vp.add_argument("--bridge-if", dest="bridge_if")
    vp.add_argument("--hostonly-if", dest="hostonly_if")
    vp.add_argument("--mac", help="'auto' or 12 hex digits")
    vp.add_argument("--cable", choices=("on", "off"))
    vp.add_argument("--nictype")
    vp.add_argument("--dry-run", action="store_true")
    vp.set_defaults(func=cmd_vm)

    vp = vsub.add_parser("portfwd", help="manage VirtualBox NAT port-forward rule")
    vp.add_argument("--name")
    vp.add_argument("--adapter", type=int, default=1)
    vp.add_argument("--rule", dest="rule_name", default="ssh")
    vp.add_argument("--proto", choices=("tcp", "udp"), default="tcp")
    vp.add_argument("--host-ip", dest="host_ip", default="127.0.0.1")
    vp.add_argument("--host-port", dest="host_port", type=int)
    vp.add_argument("--guest-ip", dest="guest_ip", default="")
    vp.add_argument("--guest-port", dest="guest_port", type=int)
    vp.add_argument("--delete", action="store_true")
    vp.add_argument("--dry-run", action="store_true")
    vp.set_defaults(func=cmd_vm)

    vp = vsub.add_parser("screenshot", help="capture running VM console to PNG")
    vp.add_argument("--name")
    vp.add_argument("--out", required=True)
    vp.set_defaults(func=cmd_vm)

    vp = vsub.add_parser("guestprops", help="print VirtualBox guest properties (IP if Guest Additions work)")
    vp.add_argument("--name")
    vp.add_argument("--filter")
    vp.set_defaults(func=cmd_vm)

    vp = vsub.add_parser("ssh-wait", help="wait for TCP connect + SSH banner (no auth)")
    vp.add_argument("--host", required=True)
    vp.add_argument("--port", type=int, default=22)
    vp.add_argument("--timeout", type=float, default=90.0)
    vp.set_defaults(func=cmd_vm)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args) or 0)


if __name__ == "__main__":
    raise SystemExit(main())
