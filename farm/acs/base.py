"""ACS adapter interface."""

from __future__ import annotations

from abc import ABC, abstractmethod

from ..models import ServiceRecord, SubmitOutcome, TargetBinding, TeamRecord


class AcsAdapter(ABC):
    kind = "base"
    # "batch": submit_flags may receive several flags in one request (max_batch_size).
    # "per_flag": Submitter gives one flag per call to respect a per-flag rate limit.
    submit_mode = "per_flag"
    max_batch_size = 1
    supports_flag_ids = False
    supports_submission = True

    async def start(self) -> None:
        return None

    async def close(self) -> None:
        return None

    @abstractmethod
    async def list_teams(self) -> list[TeamRecord]:
        raise NotImplementedError

    @abstractmethod
    async def list_services(self) -> list[ServiceRecord]:
        raise NotImplementedError

    @abstractmethod
    async def fetch_bindings(self, service: ServiceRecord) -> list[TargetBinding]:
        """Return per-team hosts and public locators for one service."""
        raise NotImplementedError

    @abstractmethod
    async def submit_flags(self, flags: list[str]) -> list[SubmitOutcome]:
        raise NotImplementedError
