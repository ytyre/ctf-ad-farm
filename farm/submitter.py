"""Immediate flag submission queue.

Key design points:
  * ``enqueue`` is synchronous and non-blocking: an exploit can call it the
    instant it parses a flag.
  * a background task drains the queue; a leaky-bucket limiter protects the
    ACS rate limit.
  * batch-capable ACS adapters (HackerDom checksystem) receive short batches of
    flags that are already ready; per-flag adapters (VolgaCTF) send each flag
    as its own request.
  * every transition is appended to a JSONL journal for the after-action log.
"""

from __future__ import annotations

import hashlib

import asyncio
import json
import logging
import threading
import time
from pathlib import Path
from typing import Any

from .flags import normalize_flag
from .models import SubmitItem, SubmitOutcome
from .ratelimit import LeakyBucket

_STOP = object()


class Submitter:
    def __init__(
        self,
        adapter: Any,
        *,
        rate_limit_rps: float = 8.0,
        max_batch_size: int = 32,
        submit_concurrency: int = 8,
        retry_max: int = 8,
        retry_base_sec: float = 0.25,
        dry_run: bool = False,
        journal_path: str | Path | None = None,
        logger: logging.Logger | None = None,
        on_event: Any = None,
    ):
        self.adapter = adapter
        self.rate_limit_rps = rate_limit_rps
        self.max_batch_size = max(1, max_batch_size)
        self.submit_concurrency = max(1, int(submit_concurrency))
        self._submit_sem: asyncio.Semaphore | None = None
        self._inflight: set[asyncio.Task[Any]] = set()
        self.retry_max = retry_max
        self.retry_base_sec = retry_base_sec
        self.dry_run = dry_run
        self.log = logger or logging.getLogger("farm.submitter")
        self.journal_path = Path(journal_path) if journal_path else None
        self.on_event = on_event

        self.queue: asyncio.Queue[Any] = asyncio.Queue()
        self._seen: set[str] = set()
        self._pending: set[str] = set()
        self._accepted: set[str] = set()
        self._rejected: dict[str, str] = {}
        self._dry: set[str] = set()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._loop_thread: int | None = None
        self._runner_task: asyncio.Task[Any] | None = None
        self._closing = False
        self._limiter = LeakyBucket(rate_limit_rps)
        self._retry_tasks: set[asyncio.Task[Any]] = set()
        self._journal_lock = threading.Lock()
        self._started_at = 0.0
        self._submitted_requests = 0

        if self.journal_path:
            self.journal_path.parent.mkdir(parents=True, exist_ok=True)
            self._restore_terminal_journal()

    def _restore_terminal_journal(self) -> None:
        """Make restart safe: do not resubmit flags already accepted/rejected.

        The journal remains the only place with real flag values; values are
        loaded into memory and never logged here.
        """
        try:
            with self.journal_path.open("r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    try:
                        row = json.loads(line)
                    except Exception:
                        continue
                    flag = row.get("flag")
                    if not isinstance(flag, str) or not flag:
                        continue
                    status = row.get("status")
                    if status == "accepted":
                        self._seen.add(flag)
                        self._accepted.add(flag)
                    elif status == "rejected":
                        # Terminal rejections remain seen; transient 429/5xx are
                        # never journaled as rejected by ForcADAdapter.
                        self._seen.add(flag)
                        self._rejected[flag] = str(row.get("message") or "rejected")
        except FileNotFoundError:
            return
        except Exception as exc:
            self.log.warning("journal restore failed: %s", type(exc).__name__)

    # ------------------------------------------------------------------ setup
    async def start(self) -> None:
        if self._runner_task is not None:
            return
        self._loop = asyncio.get_running_loop()
        self._loop_thread = threading.get_ident()
        self._started_at = time.monotonic()
        self._submit_sem = asyncio.Semaphore(self.submit_concurrency)
        self._runner_task = asyncio.create_task(self._run(), name="flag-submitter")

    # ------------------------------------------------------------- public API
    def enqueue(self, raw: Any, *, source: str = "", service: str = "", target: str = "") -> bool:
        """Queue a candidate flag without blocking the caller.

        May be called from a worker thread (sync plugins); the actual mutation is
        marshalled onto the event loop thread.
        """
        flag = normalize_flag(raw)
        if not flag:
            return False
        item = SubmitItem(
            flag=flag,
            source=source,
            service=service,
            target=target,
            first_seen=time.time(),
        )
        if self._loop is None or self._loop_thread is None:
            # Called before start(): keep it synchronous and let queue hold it.
            return self._enqueue_local(item)
        if threading.get_ident() == self._loop_thread:
            return self._enqueue_local(item)
        self._loop.call_soon_threadsafe(self._enqueue_local, item)
        return True

    def _enqueue_local(self, item: SubmitItem) -> bool:
        if item.flag in self._seen:
            return False
        self._seen.add(item.flag)
        self._pending.add(item.flag)
        self.queue.put_nowait(item)
        return True

    def stats(self) -> dict[str, Any]:
        pending = len(self._pending)
        accepted = len(self._accepted)
        rejected = len(self._rejected)
        return {
            "seen": len(self._seen),
            "pending": pending,
            "accepted": accepted,
            "rejected": rejected,
            "dry_run": len(self._dry),
            "queue": self.queue.qsize(),
            "requests": self._submitted_requests,
        }

    async def flush(self, timeout: float | None = None) -> bool:
        """Wait until every queued flag has reached a terminal/dry state."""
        deadline = None if timeout is None else time.monotonic() + timeout
        while True:
            if not self._pending and self.queue.empty():
                # Allow callbacks already scheduled via call_soon_threadsafe to run.
                await asyncio.sleep(0)
                if not self._pending and self.queue.empty():
                    return True
            if deadline is not None and time.monotonic() >= deadline:
                return False
            await asyncio.sleep(0.005)

    async def stop(self, *, drain: bool = True) -> None:
        if self._runner_task is None:
            return
        # Keep retry tasks alive while flushing; stop accepting new work only after
        # every pending flag has reached a terminal state.
        if drain:
            await self.flush()
        self._closing = True
        self.queue.put_nowait(_STOP)
        try:
            await self._runner_task
        except asyncio.CancelledError:
            pass
        self._runner_task = None
        self._closing = False
        for task in list(self._retry_tasks):
            task.cancel()
        if self._retry_tasks:
            await asyncio.gather(*self._retry_tasks, return_exceptions=True)
            self._retry_tasks.clear()

    # --------------------------------------------------------------- internals
    async def _run(self) -> None:
        try:
            while True:
                first = await self.queue.get()
                if first is _STOP:
                    break
                batch: list[SubmitItem] = [first]
                if str(getattr(self.adapter, "submit_mode", "per_flag")) == "batch":
                    limit = min(self.max_batch_size, int(getattr(self.adapter, "max_batch_size", self.max_batch_size)))
                    while len(batch) < limit:
                        try:
                            nxt = self.queue.get_nowait()
                        except asyncio.QueueEmpty:
                            break
                        if nxt is _STOP:
                            # Put the stop back behind what is currently queued.
                            self.queue.put_nowait(_STOP)
                            break
                        batch.append(nxt)
                # Dispatch every ready batch/per-flag item concurrently; the
                # semaphore bounds in-flight HTTP requests and the leaky bucket
                # bounds their start rate.  A slow ACS response no longer blocks
                # ingestion of later flags.
                task = asyncio.create_task(self._submit_bounded(batch))
                self._inflight.add(task)
                task.add_done_callback(self._inflight.discard)
            if self._inflight:
                await asyncio.gather(*list(self._inflight), return_exceptions=True)
        finally:
            for task in list(self._inflight):
                task.cancel()
            if self._inflight:
                await asyncio.gather(*list(self._inflight), return_exceptions=True)
                self._inflight.clear()

    async def _submit_bounded(self, batch: list[SubmitItem]) -> None:
        assert self._submit_sem is not None
        async with self._submit_sem:
            await self._process_batch(batch)

    async def _process_batch(self, batch: list[SubmitItem]) -> None:
        if not batch:
            return
        if self.dry_run:
            for item in batch:
                self._pending.discard(item.flag)
                self._dry.add(item.flag)
                self._record(item, status="dry-run", message="not submitted (dry-run)", accepted=None)
            return
        try:
            await self._limiter.acquire()
            outcomes: list[SubmitOutcome] = await self.adapter.submit_flags([item.flag for item in batch])
            self._submitted_requests += 1
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # network error, timeout, etc.
            self.log.warning("submit exception: %s", exc)
            outcomes = [
                SubmitOutcome(flag=item.flag, accepted=False, message=f"submit exception: {exc}", retryable=True)
                for item in batch
            ]
        if len(outcomes) < len(batch):
            outcomes = list(outcomes) + [
                SubmitOutcome(flag=item.flag, accepted=False, message="adapter returned no outcome", retryable=True)
                for item in batch[len(outcomes) :]
            ]
        for item, outcome in zip(batch, outcomes):
            if outcome.accepted:
                self._pending.discard(item.flag)
                self._accepted.add(item.flag)
                self.log.info("ACCEPTED %s [%s%s]", self._log_tag(item.flag), item.service, f"/{item.target}" if item.target else "")
                self._record(item, status="accepted", message=outcome.message, accepted=True)
            elif outcome.retryable and item.attempts < self.retry_max:
                item.attempts += 1
                delay = self.retry_base_sec * (2 ** (item.attempts - 1))
                delay = min(delay, 5.0)
                self.log.warning("retry %s in %.2fs: %s", self._log_tag(item.flag), delay, outcome.message)
                task = asyncio.create_task(self._requeue_later(item, delay))
                self._retry_tasks.add(task)
                task.add_done_callback(self._retry_tasks.discard)
            else:
                self._pending.discard(item.flag)
                self._rejected[item.flag] = outcome.message or "rejected"
                self.log.warning("REJECTED %s [%s]: %s", self._log_tag(item.flag), item.service, outcome.message)
                self._record(item, status="rejected", message=outcome.message, accepted=False)

    async def _requeue_later(self, item: SubmitItem, delay: float) -> None:
        try:
            await asyncio.sleep(delay)
            if not self._closing:
                self.queue.put_nowait(item)
        except asyncio.CancelledError:
            pass

    def _record(self, item: SubmitItem, *, status: str, message: str, accepted: bool | None) -> None:
        now = time.time()
        if self.on_event is not None:
            try:
                self.on_event(
                    {
                        "ts": now,
                        "status": status,
                        "accepted": accepted,
                        "flag_tag": self._log_tag(item.flag),
                        "service": item.service,
                        "target": item.target,
                        "source": item.source,
                        "attempts": item.attempts,
                        "message": message,
                    }
                )
            except Exception as exc:
                self.log.debug("on_event callback failed: %s", exc)
        if not self.journal_path:
            return
        row = {
            "ts": now,
            "status": status,
            "accepted": accepted,
            "flag": item.flag,
            "service": item.service,
            "target": item.target,
            "source": item.source,
            "attempts": item.attempts,
            "message": message,
        }
        line = json.dumps(row, ensure_ascii=False)
        try:
            with self._journal_lock:
                with self.journal_path.open("a", encoding="utf-8") as fh:
                    fh.write(line + "\n")
        except OSError as exc:
            self.log.warning("journal write failed: %s", exc)

    @staticmethod
    def _log_tag(flag: str) -> str:
        """Stable non-reversible tag for logs; never log a real flag value."""
        return "flag#" + hashlib.sha256(flag.encode("utf-8", errors="replace")).hexdigest()[:10]
