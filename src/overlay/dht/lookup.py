from __future__ import annotations

import asyncio
import logging
import secrets
import time
from dataclasses import dataclass, field
from typing import Awaitable, Callable

from overlay.dht.contact import Contact
from overlay.dht.xor import xor_distance_int

log = logging.getLogger(__name__)

FindNodeFn = Callable[[Contact, bytes], Awaitable[list[Contact]]]


@dataclass
class LookupStats:
    lookup_id: str
    target: bytes
    iterations: int = 0
    rpc_count: int = 0
    timeouts: int = 0
    errors: int = 0
    duration: float = 0.0
    candidates_seen: int = 0
    queried_by_iteration: list[list[str]] = field(default_factory=list)
    result: list[Contact] = field(default_factory=list)


@dataclass
class _Entry:
    contact: Contact
    queried: bool = False
    failed: bool = False


class IterativeLookup:
    def __init__(
        self,
        self_id: bytes,
        find_node_fn: FindNodeFn,
        initial_candidates: list[Contact],
        *,
        alpha: int = 3,
        k: int = 4,
    ) -> None:
        if alpha <= 0:
            raise ValueError("alpha должен быть > 0")
        if k <= 0:
            raise ValueError("k должен быть > 0")
        self._self_id = self_id
        self._find_node_fn = find_node_fn
        self._alpha = alpha
        self._k = k
        self._pool: dict[bytes, _Entry] = {}
        for c in initial_candidates:
            if c.node_id == self_id:
                continue
            self._pool[c.node_id] = _Entry(c, queried=False)

    async def run(self, target: bytes) -> tuple[list[Contact], LookupStats]:
        stats = LookupStats(
            lookup_id=secrets.token_hex(8),
            target=target,
        )
        start = time.monotonic()

        while True:
            unqueried = [e for e in self._pool.values() if not e.queried]
            if not unqueried:
                break

            unqueried.sort(
                key=lambda e: xor_distance_int(e.contact.node_id, target)
            )
            batch = unqueried[: self._alpha]

            for e in batch:
                e.queried = True

            results = await asyncio.gather(
                *(self._find_node_fn(e.contact, target) for e in batch),
                return_exceptions=True,
            )

            stats.iterations += 1
            stats.queried_by_iteration.append([e.contact.node_id_hex for e in batch])

            for entry, r in zip(batch, results):
                stats.rpc_count += 1
                if isinstance(r, BaseException):
                    entry.failed = True
                    if isinstance(r, asyncio.TimeoutError):
                        stats.timeouts += 1
                    else:
                        stats.errors += 1
                    continue
                for c in r:
                    if c.node_id == self._self_id:
                        continue
                    if c.node_id in self._pool:
                        self._pool[c.node_id].contact = c
                    else:
                        self._pool[c.node_id] = _Entry(c, queried=False)

            stats.candidates_seen = len(self._pool)

            sorted_pool = sorted(
                (e for e in self._pool.values() if not e.failed),
                key=lambda e: xor_distance_int(e.contact.node_id, target),
            )
            closest_k = sorted_pool[: self._k]
            if closest_k and all(e.queried for e in closest_k):
                break

        sorted_pool = sorted(
            (e for e in self._pool.values() if e.queried and not e.failed),
            key=lambda e: xor_distance_int(e.contact.node_id, target),
        )
        result = [e.contact for e in sorted_pool[: self._k]]
        stats.result = result
        stats.duration = time.monotonic() - start

        log.info(
            "lookup %s target=%s iterations=%d rpc=%d timeouts=%d errors=%d "
            "candidates=%d duration=%.3fs result=%d",
            stats.lookup_id,
            target.hex()[:12],
            stats.iterations,
            stats.rpc_count,
            stats.timeouts,
            stats.errors,
            stats.candidates_seen,
            stats.duration,
            len(result),
        )
        return result, stats