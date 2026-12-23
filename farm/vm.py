"""VirtualBox helpers for the CTF VM / network-preparation workflow.

Uses VBoxManage (no pyvbox dependency).  All modifying commands support
``--dry-run`` at the CLI layer; nothing here touches a VM unless invoked.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import psutil

VBOX_CANDIDATES = [
    os.environ.get("VBOXMANAGE", ""),
    r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe",
    r"C:\Program Files (x86)\Oracle\VirtualBox\VBoxManage.exe",
    "/usr/bin/VBoxManage",
    "/usr/local/bin/VBoxManage",
    "/Applications/VirtualBox.app/Contents/MacOS/VBoxManage",
]


class VBoxError(RuntimeError):
    pass


def find_vboxmanage() -> str | None:
    if os.environ.get("VBOXMANAGE") and Path(os.environ["VBOXMANAGE"]).exists():
        return os.environ["VBOXMANAGE"]
    found = shutil.which("VBoxManage")
    if found:
        return found
    for candidate in VBOX_CANDIDATES:
        if candidate and Path(candidate).exists():
            return candidate
    return None


def _run(args: list[str], timeout: float = 30.0) -> tuple[int, str, str]:
    exe = find_vboxmanage()
    if not exe:
        raise VBoxError("VBoxManage not found (set VBOXMANAGE or install VirtualBox)")
    try:
        proc = subprocess.run(
            [exe, *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except subprocess.TimeoutExpired as exc:
        return 124, (exc.stdout or "") if isinstance(exc.stdout, str) else "", f"timed out after {timeout}s"


def vboxmanage_path() -> str | None:
    return find_vboxmanage()


@dataclass(slots=True)
class VmSummary:
    name: str
    uuid: str
    state: str = ""


@dataclass(slots=True)
class VmInfo:
    name: str
    uuid: str = ""
    state: str = ""
    os_type: str = ""
    cpus: int | None = None
    memory_mb: int | None = None
    nics: dict[int, dict[str, Any]] = field(default_factory=dict)
    bridged_if: str = ""
    mac_addresses: dict[int, str] = field(default_factory=dict)
    vrde: str = ""
    vrde_port: str = ""
    vdi_paths: list[str] = field(default_factory=list)
    raw: dict[str, str] = field(default_factory=dict)


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] == '"':
        value = value[1:-1]
        value = value.replace('\\"', '"').replace("\\\\", "\\")
    return value


def list_vms() -> list[VmSummary]:
    rc, out, err = _run(["list", "vms"])
    if rc != 0:
        raise VBoxError(err.strip() or out.strip())
    running_rc, running_out, _ = _run(["list", "runningvms"])
    running = {m.group(1) for m in re.finditer(r'^"(.+?)"\s+\{[0-9a-fA-F-]+\}', running_out, re.MULTILINE)} if running_rc == 0 else set()
    result: list[VmSummary] = []
    for line in out.splitlines():
        m = re.match(r'^"(.+?)"\s+\{([0-9a-fA-F-]+)\}', line.strip())
        if m:
            name, uuid = m.group(1), m.group(2)
            result.append(VmSummary(name=name, uuid=uuid, state="running" if name in running else "powered off"))
    return result


def show_vm_info(name: str) -> VmInfo:
    rc, out, err = _run(["showvminfo", name, "--machinereadable"])
    if rc != 0:
        raise VBoxError(err.strip() or out.strip())
    raw: dict[str, str] = {}
    for line in out.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            raw[k.strip().strip('"')] = _unquote(v)
    info = VmInfo(name=raw.get("name", name), uuid=raw.get("UUID", ""), state=raw.get("VMState", ""), os_type=raw.get("ostype", ""), raw=raw)
    if raw.get("memory"):
        try:
            info.memory_mb = int(raw["memory"])
        except ValueError:
            pass
    if raw.get("cpus"):
        try:
            info.cpus = int(raw["cpus"])
        except ValueError:
            pass
    for i in range(1, 9):
        nic = raw.get(f"nic{i}", "none")
        if nic and nic != "none":
            info.nics[i] = {
                "type": nic,
                "bridge": raw.get(f"bridgeadapter{i}", ""),
                "hostonly": raw.get(f"hostonlyadapter{i}", ""),
                "mac": raw.get(f"macaddress{i}", ""),
                "cable": raw.get(f"cableconnected{i}", ""),
            }
            if nic == "bridged":
                info.bridged_if = raw.get(f"bridgeadapter{i}", "")
            if raw.get(f"macaddress{i}"):
                info.mac_addresses[i] = raw.get(f"macaddress{i}", "")
    if raw.get("vrde"):
        info.vrde = raw.get("vrde", "")
        info.vrde_port = raw.get("vrdeports", raw.get("vrdeport", ""))
    for _k, v in raw.items():
        if v and v.lower().endswith((".vdi", ".vmdk", ".vhd")):
            info.vdi_paths.append(v)
    return info


def get_snapshots(name: str) -> list[str]:
    rc, out, _ = _run(["snapshot", name, "list"])
    return out.splitlines() if rc == 0 else []


def _windows_adapter_descriptions() -> dict[str, dict[str, str]]:
    """Map friendly Name -> {description, status} via Windows PowerShell.

    VBoxManage's bridged adapter string is the device description (e.g.
    "Realtek PCIe GbE Family Controller #2"), whereas psutil exposes the
    friendly Windows name ("Ethernet 2").  We need both to be useful.
    """
    if os.name != "nt":
        return {}
    cmd = [
        "powershell", "-NoProfile", "-NonInteractive", "-Command",
        "Get-NetAdapter | Select-Object Name,InterfaceDescription,Status,MacAddress | ConvertTo-Json -Compress",
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15)
        data = json.loads(proc.stdout or "[]")
        if isinstance(data, dict):
            data = [data]
        out: dict[str, dict[str, str]] = {}
        for item in data or []:
            name = str(item.get("Name", ""))
            if name:
                out[name] = {
                    "description": str(item.get("InterfaceDescription", "")),
                    "status": str(item.get("Status", "")),
                    "mac": str(item.get("MacAddress", "")),
                }
        return out
    except Exception:
        return {}


def get_host_adapters() -> list[dict[str, Any]]:
    """Host network adapters: name, description, isup, IPv4, speed."""
    stats = psutil.net_if_stats()
    addrs = psutil.net_if_addrs()
    win_desc = _windows_adapter_descriptions()
    out: list[dict[str, Any]] = []
    for name in sorted(stats, key=str.lower):
        st = stats[name]
        ips: list[str] = []
        macs: list[str] = []
        for a in addrs.get(name, []):
            if a.family == socket.AF_INET:
                ips.append(f"{a.address}/{a.netmask if isinstance(a.netmask, str) else a.netmask}")
            elif getattr(socket, "AF_LINK", None) is not None and a.family == getattr(socket, "AF_LINK"):
                macs.append(a.address)
        wd = win_desc.get(name, {})
        out.append({
            "name": name,
            "description": wd.get("description", ""),
            "status_text": wd.get("status", ""),
            "isup": bool(st.isup),
            "speed_mbps": int(st.speed) if getattr(st, "speed", None) else None,
            "ipv4": ips,
            "mac": macs[0] if macs else wd.get("mac", ""),
        })
    return out


def host_adapter_by_name(name: str) -> dict[str, Any] | None:
    lname = name.strip().lower()
    for a in get_host_adapters():
        if a["name"].strip().lower() == lname or a.get("description", "").strip().lower() == lname:
            return a
    return None


def get_hostonlyifs() -> list[str]:
    rc, out, _ = _run(["list", "hostonlyifs"])
    if rc != 0:
        return []
    return [m.group(1).strip() for m in re.finditer(r"^Name:\s+(.+)$", out, re.MULTILINE)]


def get_bridgedifs() -> list[str]:
    rc, out, _ = _run(["list", "bridgedifs"])
    if rc != 0:
        return []
    return [m.group(1).strip() for m in re.finditer(r"^Name:\s+(.+)$", out, re.MULTILINE)]


def wait_for_ssh(host: str, port: int = 22, timeout: float = 90.0, interval: float = 0.5) -> tuple[bool, str]:
    """Wait until a TCP connect + SSH banner is seen. Does not authenticate."""
    deadline = time.monotonic() + timeout
    last = ""
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=1.5) as sock:
                sock.settimeout(2.0)
                banner = sock.recv(256).decode("utf-8", errors="replace").strip()
                if banner.startswith("SSH-"):
                    return True, banner
                last = f"port open, unexpected banner: {banner[:100]}"
        except OSError as exc:
            last = str(exc)
        time.sleep(interval)
    return False, last or "timeout"


def snapshot_cmd(name: str, action: str, label: str = "") -> tuple[int, str, str]:
    if action == "list":
        return _run(["snapshot", name, "list"])
    if action == "take":
        if not label:
            raise ValueError("snapshot take needs a label")
        return _run(["snapshot", name, "take", label], timeout=120)
    if action == "restore":
        if not label:
            raise ValueError("snapshot restore needs a label")
        return _run(["snapshot", name, "restore", label], timeout=120)
    if action == "delete":
        if not label:
            raise ValueError("snapshot delete needs a label")
        return _run(["snapshot", name, "delete", label], timeout=120)
    raise ValueError(f"unknown snapshot action {action}")
