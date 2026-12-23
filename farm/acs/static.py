"""No-ACS/static target mode for local dry-runs."""

from __future__ import annotations

from ..models import ServiceRecord, SubmitOutcome, TargetBinding, TeamRecord
from .base import AcsAdapter


class StaticAcs(AcsAdapter):
    kind = "static"
    supports_submission = False
    supports_flag_ids = False

    def __init__(self, teams: list[TeamRecord] | None = None, services: list[ServiceRecord] | None = None):
        self._teams = list(teams or [])
        self._services = list(services or [])

    async def list_teams(self) -> list[TeamRecord]:
        return list(self._teams)

    async def list_services(self) -> list[ServiceRecord]:
        return list(self._services)

    async def fetch_bindings(self, service: ServiceRecord) -> list[TargetBinding]:
        return [
            TargetBinding(team_id=t.id, host=t.host, team_name=t.name, locators=[], meta={"source": "static"})
            for t in self._teams
        ]

    async def submit_flags(self, flags: list[str]) -> list[SubmitOutcome]:
        return [
            SubmitOutcome(flag=f, accepted=False, message="static ACS has no submission endpoint", retryable=False)
            for f in flags
        ]
