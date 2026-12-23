"""ACS adapter registry, auto-detection and factory."""

from __future__ import annotations

import logging
import os
from typing import Any

import httpx

from ..models import ServiceRecord, TeamRecord
from .base import AcsAdapter
from .forcad import ForcADAdapter
from .hackerdom import HackerDomAcs
from .static import StaticAcs
from .volga import VolgaAcs, decode_open_data

log = logging.getLogger("farm.acs")

__all__ = [
    "AcsAdapter",
    "ForcADAdapter",
    "HackerDomAcs",
    "VolgaAcs",
    "StaticAcs",
    "decode_open_data",
    "detect_acs_kind",
    "create_adapter",
]


async def detect_acs_kind(base_url: str, *, timeout_sec: float = 3.0, verify_tls: bool = True) -> str | None:
    """Probe a base URL for a known ACS API. Returns 'volga', 'forcad', 'hackerdom' or None."""
    if not base_url:
        return None
    url = base_url.rstrip("/") + "/"
    try:
        proxy = os.environ.get("CTF_PROXY") or None
        async with httpx.AsyncClient(
            base_url=url,
            timeout=httpx.Timeout(timeout_sec, connect=min(timeout_sec, 2.0)),
            verify=verify_tls,
            trust_env=False,
            proxy=proxy,
            headers={"User-Agent": "ctf-ad-farm/0.1"},
        ) as client:
            # VolgaCTF final API.
            try:
                r = await client.get("api/service/v1/list")
                if r.status_code == 200:
                    data = r.json()
                    if isinstance(data, list) and (not data or (isinstance(data[0], dict) and {"id", "name"} <= set(data[0]))):
                        return "volga"
            except Exception:
                pass
            # ForcAD participant API (different from HackerDom checksystem).
            try:
                r = await client.get("api/client/tasks/")
                if r.status_code == 200:
                    data = r.json()
                    if isinstance(data, list) and all(
                        isinstance(item, dict) and "id" in item and "name" in item for item in data[:3]
                    ):
                        rteams = await client.get("api/client/teams/")
                        if rteams.status_code == 200 and isinstance(rteams.json(), list):
                            return "forcad"
            except Exception:
                pass
            # HackerDom/checksystem API.
            try:
                r = await client.get("api/info")
                if r.status_code == 200:
                    data = r.json()
                    if isinstance(data, dict) and "teams" in data and "services" in data:
                        return "hackerdom"
            except Exception:
                pass
            # A Volga-like server without the optional service list.
            try:
                r = await client.get("api/open_data/v1")
                if r.status_code == 200 and isinstance(r.json(), list):
                    return "volga"
            except Exception:
                pass
    except Exception as exc:
        log.debug("ACS probe %s failed: %s", url, exc)
    return None


def _team_records_from_config(cfg: Any) -> list[TeamRecord]:
    return [
        TeamRecord(id=str(t.id), name=t.name, host=t.host, network=t.network, is_own=bool(t.is_own))
        for t in cfg.teams
    ]


async def create_adapter(cfg: Any) -> AcsAdapter:
    acs_cfg = dict(cfg.acs or {})
    kind = str(acs_cfg.get("kind") or "auto").strip().lower()
    base_url = str(acs_cfg.get("base_url") or "").strip()
    token = acs_cfg.get("token")
    verify_tls = bool(acs_cfg.get("verify_tls", True))
    timeout = float(acs_cfg.get("timeout_sec", 5.0))

    if kind in ("auto", ""):
        if not base_url:
            kind = "static"
        else:
            detected = await detect_acs_kind(base_url, timeout_sec=min(timeout, 5.0), verify_tls=verify_tls)
            if not detected:
                raise RuntimeError(
                    f"Could not auto-detect ACS at {base_url}. Set acs.kind explicitly to forcad/hackerdom/volga/static "
                    "or provide the platform's API contract."
                )
            kind = detected
            log.info("ACS auto-detected as %s at %s", kind, base_url)

    if kind in ("static", "none"):
        teams = _team_records_from_config(cfg)
        services = [ServiceRecord(id=s.acs_id or s.acs_name or s.name, name=s.acs_name or s.name) for s in cfg.services if s.enabled]
        return StaticAcs(teams, services)

    if kind == "hackerdom":
        if not base_url:
            raise RuntimeError("acs.base_url is required for HackerDom checksystem")
        return HackerDomAcs(
            base_url,
            token,
            timeout_sec=timeout,
            verify_tls=verify_tls,
            batch_size=int(getattr(cfg.farm, "submit_batch_size", 32)),
        )

    if kind == "forcad":
        if not base_url:
            raise RuntimeError("acs.base_url is required for ForcAD")
        return ForcADAdapter(
            base_url,
            token,
            timeout_sec=timeout,
            verify_tls=verify_tls,
            batch_size=int(getattr(cfg.farm, "submit_batch_size", 32)),
        )

    if kind == "volga":
        if not base_url:
            raise RuntimeError("acs.base_url is required for VolgaCTF Final")
        teams = _team_records_from_config(cfg)
        return VolgaAcs(
            base_url,
            teams,
            token,
            timeout_sec=timeout,
            verify_tls=verify_tls,
            open_data_max_age_sec=float(acs_cfg.get("open_data_max_age_sec", 0.75)),
        )

    raise RuntimeError(f"Unknown ACS kind {kind!r}. Supported: auto, volga, forcad, hackerdom, static")
