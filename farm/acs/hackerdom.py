"""Adapter for HackerDom/checksystem (used by the Russian CTF Cup series).

Relevant server source (read locally in research/repos/HackerDom-checksystem):
  * GET /api/info            -> {teams: {id: {...}}, services: {id: name}, ...}
  * GET /flag_ids?service_id=<id>  [X-Team-Token] -> {flag_ids: {team_id: {host, flag_ids}}}
  * PUT /flags  [X-Team-Token] JSON array -> [{flag, status, msg}, ...]

The team token is read from config (acs.token) or ACS_TOKEN, and is never logged.
"""

from __future__ import annotations

import logging
import time
from typing import Any

import httpx

from ..models import ServiceRecord, SubmitOutcome, TargetBinding, TeamRecord
from .base import AcsAdapter

log = logging.getLogger("farm.acs.hackerdom")


class HackerDomAcs(AcsAdapter):
    kind = "hackerdom"
    submit_mode = "batch"
    max_batch_size = 32
    supports_flag_ids = True

    def __init__(
        self,
        base_url: str,
        token: str | None,
        *,
        timeout_sec: float = 5.0,
        verify_tls: bool = True,
        info_max_age_sec: float = 5.0,
        batch_size: int = 32,
    ):
        self.base_url = base_url.rstrip("/") + "/"
        self.token = (token or "").strip()
        self.info_max_age_sec = info_max_age_sec
        self.max_batch_size = max(1, min(int(batch_size), 64))
        self._client = httpx.AsyncClient(
            base_url=self.base_url,
            timeout=httpx.Timeout(timeout_sec, connect=min(timeout_sec, 2.0)),
            verify=verify_tls,
            headers={"User-Agent": "ctf-ad-farm/0.1"},
            limits=httpx.Limits(max_connections=32, max_keepalive_connections=16),
        )
        self._info: dict[str, Any] | None = None
        self._info_at = 0.0
        self._teams_cache: dict[str, TeamRecord] = {}

    # --------------------------------------------------------------- lifecycle
    async def close(self) -> None:
        await self._client.aclose()

    # ------------------------------------------------------------------ helpers
    def _auth_headers(self) -> dict[str, str]:
        if not self.token:
            raise RuntimeError("HackerDom ACS token is not configured (set ACS_TOKEN or acs.token)")
        return {"X-Team-Token": self.token}

    async def _get_info(self, *, force: bool = False) -> dict[str, Any]:
        now = time.monotonic()
        if self._info is not None and not force and now - self._info_at < self.info_max_age_sec:
            return self._info
        resp = await self._client.get("api/info")
        resp.raise_for_status()
        data = resp.json()
        if not isinstance(data, dict) or "teams" not in data or "services" not in data:
            raise RuntimeError(f"Unexpected /api/info shape: {str(data)[:300]}")
        self._info = data
        self._info_at = now
        return data

    def _remember_teams(self, data: dict[str, Any]) -> dict[str, TeamRecord]:
        teams = data.get("teams") or {}
        out: dict[str, TeamRecord] = {}
        if isinstance(teams, dict):
            for key, item in teams.items():
                if not isinstance(item, dict):
                    continue
                tid = str(item.get("id", key))
                out[tid] = TeamRecord(
                    id=tid,
                    name=str(item.get("name", "")),
                    host=item.get("host"),
                    network=item.get("network"),
                )
        elif isinstance(teams, list):
            for item in teams:
                if isinstance(item, dict):
                    tid = str(item.get("id", ""))
                    out[tid] = TeamRecord(
                        id=tid,
                        name=str(item.get("name", "")),
                        host=item.get("host"),
                        network=item.get("network"),
                    )
        self._teams_cache = out
        return out

    # ------------------------------------------------------------------- API
    async def list_teams(self) -> list[TeamRecord]:
        data = await self._get_info()
        teams = self._remember_teams(data)
        return list(teams.values())

    async def list_services(self) -> list[ServiceRecord]:
        data = await self._get_info()
        services = data.get("services") or {}
        result: list[ServiceRecord] = []
        if isinstance(services, dict):
            for sid, name in services.items():
                result.append(ServiceRecord(id=str(sid), name=str(name), meta={}))
        elif isinstance(services, list):
            for item in services:
                if isinstance(item, dict):
                    result.append(ServiceRecord(id=str(item.get("id", item.get("name"))), name=str(item.get("name", ""))))
        def _sort_key(s: ServiceRecord) -> tuple[int, str]:
            try:
                return (0, f"{int(s.id):010d}")
            except ValueError:
                return (1, s.id)
        result.sort(key=_sort_key)
        return result

    async def fetch_bindings(self, service: ServiceRecord) -> list[TargetBinding]:
        params = {"service_id": str(service.id)}
        resp = await self._client.get("flag_ids", params=params, headers=self._auth_headers())
        if resp.status_code != 200:
            raise RuntimeError(f"GET /flag_ids for {service.name!r} failed: HTTP {resp.status_code}: {resp.text[:300]}")
        data = resp.json()
        flag_ids = data.get("flag_ids") or {}
        if not isinstance(flag_ids, dict):
            raise RuntimeError(f"Unexpected /flag_ids shape: {str(data)[:300]}")
        if not self._teams_cache:
            try:
                self._remember_teams(await self._get_info())
            except Exception:
                pass
        bindings: list[TargetBinding] = []
        for tid, item in flag_ids.items():
            if not isinstance(item, dict):
                continue
            team_id = str(tid)
            team = self._teams_cache.get(team_id)
            host = item.get("host") or (team.host if team else None)
            raw_locators = item.get("flag_ids")
            locators = list(raw_locators) if isinstance(raw_locators, (list, tuple)) else ([] if raw_locators is None else [raw_locators])
            bindings.append(
                TargetBinding(
                    team_id=team_id,
                    host=host,
                    team_name=team.name if team else "",
                    locators=locators,
                    meta={"round": data.get("round"), "source": "hackerdom.flag_ids"},
                )
            )
        return bindings

    async def submit_flags(self, flags: list[str]) -> list[SubmitOutcome]:
        if not flags:
            return []
        try:
            resp = await self._client.put(
                "flags",
                headers={**self._auth_headers(), "Content-Type": "application/json"},
                json=flags,
            )
        except Exception as exc:
            log.warning("PUT /flags exception: %s", exc)
            return [SubmitOutcome(flag=f, accepted=False, message=f"network error: {exc}", retryable=True) for f in flags]

        if resp.status_code >= 500 or resp.status_code == 429:
            msg = f"HTTP {resp.status_code}: {resp.text[:200]}"
            return [SubmitOutcome(flag=f, accepted=False, message=msg, retryable=True) for f in flags]
        try:
            data = resp.json()
        except Exception:
            data = None
        if resp.status_code != 200 or not isinstance(data, list):
            msg = f"HTTP {resp.status_code}: {str(data if data is not None else resp.text)[:300]}"
            return [SubmitOutcome(flag=f, accepted=False, message=msg, retryable=False) for f in flags]
        outcomes: list[SubmitOutcome] = []
        for i, flag in enumerate(flags):
            item = data[i] if i < len(data) and isinstance(data[i], dict) else {}
            accepted = bool(item.get("status"))
            msg = str(item.get("msg") or item.get("message") or "")
            outcomes.append(SubmitOutcome(flag=flag, accepted=accepted, message=msg, retryable=False))
        return outcomes
