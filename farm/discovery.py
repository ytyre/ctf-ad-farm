"""LAN target discovery for the flat 13-team network.

Pure Python asyncio connect-scan; no nmap dependency.  Works on Windows/Linux.
Use it only inside the competition network and only on ports/teams allowed by
the rules.  The default port list is deliberately small; expand explicitly when
needed.
"""

from __future__ import annotations

import asyncio
import ipaddress
from typing import Iterable

DEFAULT_PORTS: tuple[int, ...] = (
    22, 80, 443, 3000, 5000, 8000, 8001, 8080, 8081, 8082, 8083, 8088, 8888, 9000, 9090, 3388,
)


def parse_ports(spec: str | Iterable[int] | None) -> list[int]:
    if spec is None:
        return list(DEFAULT_PORTS)
    if not isinstance(spec, str):
        return [int(p) for p in spec]
    ports: set[int] = set()
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            a, b = chunk.split("-", 1)
            start, end = int(a), int(b)
            if start > end:
                start, end = end, start
            if end - start > 65535:
                raise ValueError("port range too large")
            ports.update(range(start, end + 1))
        else:
            ports.add(int(chunk))
    if any(p < 1 or p > 65535 for p in ports):
        raise ValueError("ports must be 1..65535")
    return sorted(ports)


def iter_hosts(cidr: str) -> list[str]:
    net = ipaddress.ip_network(cidr, strict=False)
    if net.version != 4:
        raise ValueError("only IPv4 networks are supported by the scanner")
    return [str(h) for h in net.hosts()]


async def _probe_port(host: str, port: int, timeout: float) -> bool:
    writer = None
    try:
        fut = asyncio.open_connection(host, port)
        reader, writer = await asyncio.wait_for(fut, timeout=timeout)
        return True
    except (asyncio.TimeoutError, OSError, ConnectionRefusedError):
        return False
    finally:
        if writer is not None:
            try:
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), timeout=0.2)
            except Exception:
                pass


async def scan_hosts(
    cidr: str,
    ports: Iterable[int],
    *,
    concurrency: int = 512,
    timeout: float = 0.25,
    exclude_ips: Iterable[str] = (),
) -> list[dict]:
    hosts = [h for h in iter_hosts(cidr) if h not in set(exclude_ips)]
    port_list = list(ports)
    sem = asyncio.Semaphore(max(1, concurrency))
    tasks: dict[str, list[asyncio.Task[bool]]] = {}

    async def runner(host: str, port: int) -> tuple[int, bool]:
        async with sem:
            ok = await _probe_port(host, port, timeout)
            return port, ok

    all_tasks: list[asyncio.Task] = []
    for host in hosts:
        host_tasks = [asyncio.create_task(runner(host, port)) for port in port_list]
        tasks[host] = host_tasks
        all_tasks.extend(host_tasks)
    # Consume results as they finish; tasks hold their own (port, ok) result.
    results: list[dict] = []
    done_count = 0
    for host in hosts:
        host_tasks = tasks[host]
        open_ports: list[int] = []
        for fut in asyncio.as_completed(host_tasks):
            try:
                port, ok = await fut
            except Exception:
                continue
            done_count += 1
            if ok:
                open_ports.append(port)
        if open_ports:
            results.append({"host": host, "open_ports": sorted(open_ports)})
    results.sort(key=lambda item: ipaddress.ip_address(item["host"]))
    return results

async def _main_async(cidr: str, ports: Iterable[int], concurrency: int, timeout: float, exclude: Iterable[str]) -> list[dict]:
    return await scan_hosts(cidr, ports, concurrency=concurrency, timeout=timeout, exclude_ips=exclude)


def scan_sync(
    cidr: str,
    ports: Iterable[int] | None = None,
    *,
    concurrency: int = 512,
    timeout: float = 0.25,
    exclude_ips: Iterable[str] = (),
) -> list[dict]:
    return asyncio.run(_main_async(cidr, ports or DEFAULT_PORTS, concurrency, timeout, exclude_ips))
