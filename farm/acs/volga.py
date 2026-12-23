"""Adapter for VolgaCTF Final's public API.

Docs: https://github.com/VolgaCTF/volgactf-final-api
  * GET  /api/service/v1/list
  * GET  /api/open_data/v1        (2 rps, only live flags)
  * POST /api/flag/v1/submit      text/plain body, one flag per request (10 rps)
  * GET  /api/flag/v1/info/{flag}
  * GET  /api/capsule/v1/public_key

The server does not publish a team->host map in the API; targets come from
config.teams (id/name/host) and open-data records carry the team/service ids.
Locators handed to exploits are decoded open_data payloads (dict/list when
possible, otherwise the raw string).
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import time
from typing import Any

import httpx

from ..models import ServiceRecord, SubmitOutcome, TargetBinding, TeamRecord
from .base import AcsAdapter

log = logging.getLogger("farm.acs.volga")


def decode_open_data(raw: Any) -> Any:
    """Decode a VolgaCTF open_data value: JSON, base64(JSON), or raw text."""
    if raw is None or isinstance(raw, (dict, list, int, float, bool)):
        return raw
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", errors="replace")
    if not isinstance(raw, str):
        return raw
    text = raw.strip()
    if not text:
        return text
    try:
        return json.loads(text)
    except Exception:
        pass
    try:
        raw_bytes = base64.b64decode(text, validate=True)
        decoded = raw_bytes.decode("utf-8")
        return json.loads(decoded)
    except Exception:
        pass
    return raw


class VolgaAcs(AcsAdapter):
    kind = "volga"
    submit_mode = "per_flag"
    max_batch_size = 1
    supports_flag_ids = True

    def __init__(
        self,
        base_url: str,
        teams: list[TeamRecord],
        token: str | None = None,
        *,
        timeout_sec: float = 5.0,
        verify_tls: bool = True,
        open_data_max_age_sec: float = 0.75,
    ):
        self.base_url = base_url.rstrip("/") + "/"
        self._teams = list(teams)
        self.token = (token or "").strip() or None
        self.open_data_max_age_sec = max(0.5, float(open_data_max_age_sec))  # <= 2 rps
        self._client = httpx.AsyncClient(
            base_url=self.base_url,
            timeout=httpx.Timeout(timeout_sec, connect=min(timeout_sec, 2.0)),
            verify=verify_tls,
            headers={"User-Agent": "ctf-ad-farm/0.1"},
            limits=httpx.Limits(max_connections=32, max_keepalive_connections=16),
        )
        self._teams_by_id = {t.id: t for t in self._teams}
        self._open_data_cache: list[dict[str, Any]] | None = None
        self._open_data_at = 0.0
        self._open_data_lock = asyncio.Lock()
        self._unknown_team_warned: set[str] = set()
        self._services_cache: list[ServiceRecord] | None = None

    async def close(self) -> None:
        await self._client.aclose()

    async def list_teams(self) -> list[TeamRecord]:
        return list(self._teams)

    async def list_services(self) -> list[ServiceRecord]:
        if self._services_cache is not None:
            return list(self._services_cache)
        resp = await self._client.get("api/service/v1/list")
        resp.raise_for_status()
        data = resp.json()
        if not isinstance(data, list):
            raise RuntimeError(f"Unexpected Volga service list shape: {str(data)[:300]}")
        out = [ServiceRecord(id=str(item.get("id")), name=str(item.get("name", "")), meta=dict(item)) for item in data if isinstance(item, dict)]
        self._services_cache = out
        return list(out)

    async def _get_open_data(self) -> list[dict[str, Any]]:
        now = time.monotonic()
        if self._open_data_cache is not None and now - self._open_data_at < self.open_data_max_age_sec:
            return self._open_data_cache
        async with self._open_data_lock:
            now = time.monotonic()
            if self._open_data_cache is not None and now - self._open_data_at < self.open_data_max_age_sec:
                return self._open_data_cache
            resp = await self._client.get("api/open_data/v1")
            resp.raise_for_status()
            data = resp.json()
            if not isinstance(data, list):
                raise RuntimeError(f"Unexpected Volga open_data shape: {str(data)[:300]}")
            self._open_data_cache = [x for x in data if isinstance(x, dict)]
            self._open_data_at = time.monotonic()
            return self._open_data_cache

    async def fetch_bindings(self, service: ServiceRecord) -> list[TargetBinding]:
        records = await self._get_open_data()
        by_team: dict[str, list[Any]] = {}
        for rec in records:
            if str(rec.get("service_id")) != str(service.id):
                continue
            tid = str(rec.get("team_id"))
            if "open_data" not in rec:
                continue
            by_team.setdefault(tid, []).append(decode_open_data(rec.get("open_data")))
        for tid in by_team:
            if tid not in self._teams_by_id and tid not in self._unknown_team_warned:
                self._unknown_team_warned.add(tid)
                log.warning("Volga open_data has team_id=%s but config.teams has no host for it", tid)
        bindings: list[TargetBinding] = []
        for team in self._teams:
            bindings.append(
                TargetBinding(
                    team_id=team.id,
                    host=team.host,
                    team_name=team.name,
                    locators=by_team.get(team.id, []),
                    meta={"source": "volga.open_data"},
                )
            )
        return bindings

    async def submit_flags(self, flags: list[str]) -> list[SubmitOutcome]:
        outcomes: list[SubmitOutcome] = []
        for flag in flags:
            try:
                resp = await self._client.post(
                    "api/flag/v1/submit",
                    headers={"Content-Type": "text/plain"},
                    content=flag.encode("utf-8"),
                )
            except Exception as exc:
                log.warning("Volga submit exception: %s", exc)
                outcomes.append(SubmitOutcome(flag=flag, accepted=False, message=f"network error: {exc}", retryable=True))
                continue
            body = resp.text.strip()
            if resp.status_code == 200 and body.upper() == "SUCCESS":
                outcomes.append(SubmitOutcome(flag=flag, accepted=True, message="SUCCESS"))
            else:
                retryable = resp.status_code == 429 or resp.status_code >= 500
                outcomes.append(
                    SubmitOutcome(
                        flag=flag,
                        accepted=False,
                        message=f"HTTP {resp.status_code}: {body[:300]}",
                        retryable=retryable,
                    )
                )
        return outcomes
