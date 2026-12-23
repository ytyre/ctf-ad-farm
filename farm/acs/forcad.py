"""Adapter for the participant side of ForcAD (HackerDom's A/D platform).

Reference: the upstream ForcAD source is cloned for reading under
``research/repos/ForcAD``. The participant API used here is:

  * GET  /api/client/teams/         -> [{id, name, ip, highlighted}, ...]
  * GET  /api/client/tasks/         -> [{id, name}, ...]
  * GET  /api/client/attack_data/   -> {task_name: {team_ip: [public_flag_data]}}
  * PUT  /flags  [X-Team-Token]     -> [{"flag": ..., "msg": ...}, ...]

``attack_data`` contains public checker data (only for tasks whose checker
returns it), not flag values. A plugin must use the locators to read the live
flag from the target service and emit it with ``ctx.emit``. The deployed game
may run a fork of ForcAD, so submit response parsing accepts both the upstream
``msg`` form and an explicit boolean ``status`` field.
"""

from __future__ import annotations

import logging
import os
import time
from typing import Any

import httpx

from ..models import ServiceRecord, SubmitOutcome, TargetBinding, TeamRecord
from .base import AcsAdapter

log = logging.getLogger("farm.acs.forcad")


class ForcADAdapter(AcsAdapter):
    kind = "forcad"
    submit_mode = "batch"
    max_batch_size = 100  # upstream ForcAD limit
    supports_flag_ids = False

    def __init__(
        self,
        base_url: str,
        token: str | None = None,
        *,
        timeout_sec: float = 5.0,
        verify_tls: bool = True,
        info_max_age_sec: float = 5.0,
        attack_data_max_age_sec: float = 0.4,
        batch_size: int = 100,
    ) -> None:
        self.base_url = base_url.rstrip("/") + "/"
        self.token = (token or "").strip()
        self.info_max_age_sec = float(info_max_age_sec)
        self.attack_data_max_age_sec = max(0.0, float(attack_data_max_age_sec))
        self.max_batch_size = max(1, min(int(batch_size), 100))
        proxy = os.environ.get("CTF_PROXY") or None
        self._client = httpx.AsyncClient(
            base_url=self.base_url,
            timeout=httpx.Timeout(timeout_sec, connect=min(timeout_sec, 2.0)),
            verify=verify_tls,
            trust_env=False,
            proxy=proxy,
            headers={"User-Agent": "ctf-ad-farm/0.1-forcad"},
            limits=httpx.Limits(max_connections=16, max_keepalive_connections=8),
        )
        self._teams: list[TeamRecord] | None = None
        self._teams_at = 0.0
        self._services: list[ServiceRecord] | None = None
        self._services_at = 0.0
        self._attack_data: Any = None
        self._attack_at = -1e9

    async def close(self) -> None:
        await self._client.aclose()

    async def _get(self, path: str) -> Any:
        resp = await self._client.get(path)
        resp.raise_for_status()
        return resp.json()

    async def list_teams(self) -> list[TeamRecord]:
        now = time.monotonic()
        if self._teams is not None and now - self._teams_at < self.info_max_age_sec:
            return self._teams
        data = await self._get("api/client/teams/")
        if not isinstance(data, list):
            raise RuntimeError(f"Unexpected ForcAD /api/client/teams/ shape: {str(data)[:300]}")
        out: list[TeamRecord] = []
        for item in data:
            if not isinstance(item, dict):
                continue
            tid = item.get("id")
            if tid is None:
                continue
            out.append(
                TeamRecord(
                    id=str(tid),
                    name=str(item.get("name") or ""),
                    host=str(item.get("ip")) if item.get("ip") else None,
                )
            )
        self._teams = out
        self._teams_at = now
        return out

    async def list_services(self) -> list[ServiceRecord]:
        now = time.monotonic()
        if self._services is not None and now - self._services_at < self.info_max_age_sec:
            return self._services
        data = await self._get("api/client/tasks/")
        if not isinstance(data, list):
            raise RuntimeError(f"Unexpected ForcAD /api/client/tasks/ shape: {str(data)[:300]}")
        out: list[ServiceRecord] = []
        for item in data:
            if not isinstance(item, dict) or item.get("id") is None or not item.get("name"):
                continue
            out.append(ServiceRecord(id=str(item["id"]), name=str(item["name"]), meta={"raw": item}))
        out.sort(key=lambda s: (0, int(s.id)) if s.id.isdigit() else (1, s.id))
        self._services = out
        self._services_at = now
        return out

    async def _get_attack_data(self) -> Any:
        now = time.monotonic()
        if now - self._attack_at < self.attack_data_max_age_sec:
            return self._attack_data
        self._attack_data = await self._get("api/client/attack_data/")
        self._attack_at = now
        return self._attack_data

    async def fetch_bindings(self, service: ServiceRecord) -> list[TargetBinding]:
        """Return hosts + public locators for one task.

        Upstream ForcAD publishes ``attack_data`` only for tasks with a checker
        that supplies public flag data (``pfr``); other tasks are absent. In
        that case return no bindings, but the dispatcher still gets every team
        host from :meth:`list_teams` and can run enumeration-based plugins.
        """
        data = await self._get_attack_data()
        if not isinstance(data, dict):
            return []
        per_team = data.get(service.name)
        if per_team is None:
            per_team = data.get(str(service.id))
        if not isinstance(per_team, dict):
            return []
        teams = await self.list_teams()
        by_host = {t.host: t for t in teams if t.host}
        bindings: list[TargetBinding] = []
        for host, raw in per_team.items():
            raw_host = str(host)
            team = by_host.get(raw_host)
            if raw is None:
                locators: list[Any] = []
            elif isinstance(raw, (list, tuple)):
                locators = list(raw)
            elif isinstance(raw, (str, int, float, bool, dict)):
                locators = [raw]
            else:
                locators = [str(raw)]
            # Upstream keys are team IPs. If a future fork omits a team or
            # uses another host string, still expose the target for that host.
            tid = team.id if team else raw_host
            bindings.append(
                TargetBinding(
                    team_id=tid,
                    host=raw_host,
                    team_name=team.name if team else "",
                    locators=locators,
                    meta={"source": "forcad.attack_data"},
                )
            )
        return bindings

    async def submit_flags(self, flags: list[str]) -> list[SubmitOutcome]:
        if not flags:
            return []
        if not self.token:
            msg = "ForcAD team token is not configured (set ACS_TOKEN in .env)"
            return [SubmitOutcome(flag=f, accepted=False, message=msg, retryable=False) for f in flags]
        try:
            resp = await self._client.put(
                "flags",
                headers={"X-Team-Token": self.token, "Content-Type": "application/json"},
                json=flags,
            )
        except Exception as exc:
            msg = f"network error: {type(exc).__name__}: {exc}"
            return [SubmitOutcome(flag=f, accepted=False, message=msg, retryable=True) for f in flags]

        if resp.status_code == 429 or resp.status_code >= 500:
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
            item = data[i] if i < len(data) and isinstance(data[i], dict) else None
            retryable = False
            if item is None:
                accepted = False
                msg = "unexpected response item"
            elif "status" in item:
                # Some ForcAD forks return a boolean status (like checksystem).
                accepted = bool(item.get("status"))
                msg = str(item.get("msg") or item.get("message") or "")
            else:
                # Upstream ForcAD: {"flag": "...", "msg": "[flag] Flag accepted! ..."}
                msg = str(item.get("msg") or item.get("message") or "")
                low = msg.lower()
                accepted = ("flag accepted" in low) or low in ("accepted", "ok", "success")
                if "game is not available" in low:
                    retryable = True
            # Upstream prefixes the human message with "[<the real flag>] ".
            # Keep the verdict but never propagate the flag into logs/messages.
            prefix = f"[{flag}] "
            if msg.startswith(prefix):
                msg = msg[len(prefix):]
            outcomes.append(SubmitOutcome(flag=flag, accepted=accepted, message=msg, retryable=retryable))
        return outcomes
