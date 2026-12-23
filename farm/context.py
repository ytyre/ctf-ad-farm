"""Context object passed to every exploit plugin invocation."""

from __future__ import annotations

import logging
from typing import Any, Callable

import httpx

from .flags import FlagExtractor, looks_like_flag, normalize_flag


class ExploitContext:
    """Per-invocation plugin context.

    ``emit`` is synchronous and safe to call from async or sync plugins: it
    normalizes a candidate and immediately queues it in the Submitter.  The
    plugin does not need to await submission and must not sleep after a flag is
    found.

    Caution: ``http`` is one process-wide AsyncClient with one cookie jar shared
    by every target/plugin invocation.  If the service authenticates via Set-Cookie
    sessions, do NOT rely on that shared jar: send an Authorization header / token
    stored in ``cache`` explicitly, or create and cache a separate AsyncClient per
    host/team.  Bearer-token APIs are unaffected.
    """

    def __init__(
        self,
        *,
        service: str,
        target_label: str = "",
        settings: dict[str, Any] | None = None,
        enqueue: Callable[..., bool] | None = None,
        http: httpx.AsyncClient | None = None,
        cache: dict[str, Any] | None = None,
        logger: logging.Logger | None = None,
        extractor: FlagExtractor | None = None,
        dry_run: bool = False,
    ):
        self.service = service
        self.target_label = target_label
        self.settings = settings or {}
        self._enqueue = enqueue
        self.http = http
        self.cache = cache if cache is not None else {}
        self.log = logger or logging.getLogger(f"farm.plugin.{service}")
        self.extractor = extractor or FlagExtractor.from_config({})
        self.dry_run = dry_run

    def emit(self, raw: Any, *, source: str = "") -> bool:
        flag = normalize_flag(raw)
        if not flag:
            return False
        if not looks_like_flag(flag):
            self.log.warning("emit ignored: value does not look like a flag (%r...)", str(raw)[:60])
            return False
        if self._enqueue is None:
            self.log.warning("emit without enqueue callback: %s", flag)
            return False
        try:
            return bool(
                self._enqueue(
                    flag,
                    source=source or self.target_label,
                    service=self.service,
                    target=self.target_label,
                )
            )
        except TypeError:
            # Capture-style callback (tests/lab) may accept only the flag.
            return bool(self._enqueue(flag))

    def emit_text(self, text: Any, *, source: str | None = None) -> int:
        """Extract all flag-like values from arbitrary text and emit each."""
        count = 0
        for flag in self.extractor.extract(text):
            if self.emit(flag, source=source or self.target_label):
                count += 1
        return count

    def endpoint(self, target: Any, scheme: str = "http") -> str:
        """Build a base URL for the current Target."""
        port = getattr(target, "port", None)
        host = getattr(target, "host", "")
        return f"{scheme}://{host}" if port is None else f"{scheme}://{host}:{port}"
