"""Shared data models for the farm."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(slots=True)
class TeamRecord:
    id: str
    name: str = ""
    host: str | None = None
    network: str | None = None
    is_own: bool = False


@dataclass(slots=True)
class ServiceRecord:
    id: str
    name: str
    meta: dict[str, Any] = field(default_factory=dict)

    @property
    def key(self) -> str:
        return f"{self.id}:{self.name}"


@dataclass(slots=True)
class TargetBinding:
    """What the ACS knows about one team for one service."""

    team_id: str
    host: str | None = None
    team_name: str = ""
    locators: list[Any] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class Target:
    """Argument passed to an exploit plugin for one opponent and one run."""

    team_id: str
    host: str
    port: int | None = None
    service: str = ""
    locators: list[Any] = field(default_factory=list)
    team_name: str = ""
    meta: dict[str, Any] = field(default_factory=dict)

    @property
    def base_url(self) -> str:
        if self.port is None:
            return f"http://{self.host}"
        return f"http://{self.host}:{self.port}"


@dataclass(slots=True)
class SubmitOutcome:
    flag: str
    accepted: bool
    message: str = ""
    retryable: bool = False


@dataclass(slots=True)
class SubmitItem:
    flag: str
    source: str = ""
    service: str = ""
    target: str = ""
    attempts: int = 0
    first_seen: float = 0.0


@dataclass(slots=True)
class PluginInfo:
    name: str
    directory: str
    acs_name: str
    port: int | None
    timeout_sec: float
    cycle_delay_sec: float | None
    enabled: bool = True
    manifest: dict[str, Any] = field(default_factory=dict)
    module_path: str = ""
