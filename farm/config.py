"""Event configuration loading (YAML + environment overrides)."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

WORKSPACE = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG_PATH = WORKSPACE / "config" / "event.yaml"
EXAMPLE_CONFIG_PATH = WORKSPACE / "config" / "event.example.yaml"
DEFAULT_ENV_PATH = WORKSPACE / ".env"


def slugify(value: str) -> str:
    """Lower-case slug used for plugin directories and analysis file names."""
    value = value.strip().lower()
    value = re.sub(r"[^a-z0-9._-]+", "-", value)
    value = re.sub(r"-+", "-", value).strip("-.")
    return value or "service"


def _load_dotenv(path: Path) -> None:
    """Minimal .env loader; does not overwrite already exported variables."""
    if not path.exists():
        return
    try:
        from dotenv import load_dotenv

        load_dotenv(path, override=False)
        return
    except Exception:
        pass
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def _expand_env(value: Any) -> Any:
    if isinstance(value, str):
        # Expand only ${NAME}; leave regex braces and literal $ untouched.
        def repl(match: re.Match[str]) -> str:
            name = match.group(1)
            # Resolve unset placeholders to empty string rather than passing a
            # literal "${TOKEN}" to an ACS as if it were a valid credential.
            return os.environ.get(name, "")

        return re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}", repl, value)
    if isinstance(value, list):
        return [_expand_env(v) for v in value]
    if isinstance(value, dict):
        return {k: _expand_env(v) for k, v in value.items()}
    return value


@dataclass(slots=True)
class TeamSpec:
    id: str
    name: str = ""
    host: str | None = None
    network: str | None = None
    is_own: bool = False


@dataclass(slots=True)
class ServiceSpec:
    name: str
    acs_name: str | None = None
    acs_id: str | None = None
    plugin: str | None = None
    port: int | None = None
    enabled: bool = True
    options: dict[str, Any] = field(default_factory=dict)

    @property
    def query_name(self) -> str:
        return self.acs_name or self.name


@dataclass(slots=True)
class FarmTuning:
    cycle_delay_sec: float = 0.5
    poll_interval_sec: float = 0.75
    max_inflight: int = 96
    plugin_timeout_sec: float = 8.0
    submit_rate_limit_rps: float = 8.0
    submit_concurrency: int = 8
    submit_batch_size: int = 32
    retry_max: int = 8
    retry_base_sec: float = 0.25
    log_level: str = "INFO"
    status_every_sec: float = 15.0
    round_sec: int = 60


@dataclass(slots=True)
class EventConfig:
    raw: dict[str, Any]
    path: Path
    name: str = "local-ad-ctf"
    team_id: str | None = None
    team_name: str = ""
    own_ips: list[str] = field(default_factory=list)
    network_cidr: str | None = None
    teams: list[TeamSpec] = field(default_factory=list)
    services: list[ServiceSpec] = field(default_factory=list)
    acs: dict[str, Any] = field(default_factory=dict)
    farm: FarmTuning = field(default_factory=FarmTuning)
    flags: dict[str, Any] = field(default_factory=dict)

    def is_own(self, team_id: str | None, host: str | None = None) -> bool:
        tid = None if team_id is None else str(team_id)
        if self.team_id is not None and tid == str(self.team_id):
            return True
        if host and host in self.own_ips:
            return True
        for team in self.teams:
            if team.is_own and tid is not None and str(team.id) == tid:
                return True
        return False

    def team_spec(self, team_id: str) -> TeamSpec | None:
        for team in self.teams:
            if str(team.id) == str(team_id):
                return team
        return None

    def service_spec(self, name: str) -> ServiceSpec | None:
        wanted = name.strip().lower()
        for spec in self.services:
            if spec.name.lower() == wanted or (spec.acs_name or "").lower() == wanted or slugify(spec.name) == wanted:
                return spec
        return None


def _team_from_dict(item: dict[str, Any]) -> TeamSpec:
    return TeamSpec(
        id=str(item.get("id", item.get("team_id", ""))),
        name=str(item.get("name", "")),
        host=item.get("host"),
        network=item.get("network"),
        is_own=bool(item.get("is_own", False)),
    )


def _service_from_dict(item: Any) -> ServiceSpec:
    if isinstance(item, str):
        return ServiceSpec(name=item)
    return ServiceSpec(
        name=str(item.get("name", item.get("acs_name", item.get("plugin", "")))),
        acs_name=item.get("acs_name"),
        acs_id=None if item.get("acs_id") is None else str(item.get("acs_id")),
        plugin=item.get("plugin"),
        port=int(item["port"]) if item.get("port") is not None else None,
        enabled=bool(item.get("enabled", True)),
        options=dict(item.get("options") or {}),
    )


def load_config(path: str | os.PathLike[str] | None = None, *, use_env: bool = True) -> EventConfig:
    """Load event.yaml. Raises FileNotFoundError with a useful message if missing."""
    if use_env:
        _load_dotenv(DEFAULT_ENV_PATH)
    cfg_path = Path(path or os.environ.get("CTF_CONFIG") or DEFAULT_CONFIG_PATH)
    if not cfg_path.exists():
        raise FileNotFoundError(
            f"Event config not found: {cfg_path}. Copy config/event.example.yaml to config/event.yaml "
            "and fill it in (or pass --config)."
        )
    raw = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) or {}
    if not isinstance(raw, dict):
        raise ValueError(f"{cfg_path}: top-level YAML object expected")
    raw = _expand_env(raw)

    team_id = raw.get("team_id")
    if isinstance(team_id, int):
        team_id = str(team_id)
    if team_id is None:
        team_id = os.environ.get("CTF_TEAM_ID")
    if team_id is not None:
        team_id = str(team_id)

    own_ips = raw.get("own_ips") or []
    if isinstance(own_ips, str):
        own_ips = [own_ips]
    env_own = os.environ.get("CTF_OWN_IPS")
    if env_own:
        own_ips = [x.strip() for x in env_own.split(",") if x.strip()]

    network_cidr = raw.get("network_cidr") or os.environ.get("CTF_NETWORK_CIDR")
    teams = [_team_from_dict(t) for t in (raw.get("teams") or []) if isinstance(t, dict)]

    services: list[ServiceSpec] = []
    for item in raw.get("services") or []:
        spec = _service_from_dict(item)
        if spec.name:
            services.append(spec)

    acs = dict(raw.get("acs") or {})
    # convenient env overrides
    if os.environ.get("ACS_BASE_URL"):
        acs["base_url"] = os.environ["ACS_BASE_URL"]
    if os.environ.get("ACS_TOKEN"):
        acs["token"] = os.environ["ACS_TOKEN"]
    if os.environ.get("ACS_KIND"):
        acs["kind"] = os.environ["ACS_KIND"]

    ft_raw = dict(raw.get("farm") or {})
    tuning = FarmTuning(
        cycle_delay_sec=float(ft_raw.get("cycle_delay_sec", 0.5)),
        poll_interval_sec=float(ft_raw.get("poll_interval_sec", 0.75)),
        max_inflight=int(ft_raw.get("max_inflight", 96)),
        plugin_timeout_sec=float(ft_raw.get("plugin_timeout_sec", 8.0)),
        submit_rate_limit_rps=float(ft_raw.get("submit_rate_limit_rps", 8.0)),
        submit_concurrency=int(ft_raw.get("submit_concurrency", 8)),
        submit_batch_size=int(ft_raw.get("submit_batch_size", 32)),
        retry_max=int(ft_raw.get("retry_max", 8)),
        retry_base_sec=float(ft_raw.get("retry_base_sec", 0.25)),
        log_level=str(ft_raw.get("log_level", "INFO")),
        status_every_sec=float(ft_raw.get("status_every_sec", 15.0)),
        round_sec=max(5, int(ft_raw.get("round_sec", 60))),
    )

    return EventConfig(
        raw=raw,
        path=cfg_path,
        name=str(raw.get("name", "local-ad-ctf")),
        team_id=team_id,
        team_name=str(raw.get("team_name", "")),
        own_ips=[str(x) for x in own_ips],
        network_cidr=str(network_cidr) if network_cidr else None,
        teams=teams,
        services=services,
        acs=acs,
        farm=tuning,
        flags=dict(raw.get("flags") or {}),
    )
