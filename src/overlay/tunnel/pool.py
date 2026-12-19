"""Pool of independently authenticated, prepared tunnels for one destination."""
from __future__ import annotations

import asyncio
import logging
import secrets
import time
from collections import Counter
from typing import TYPE_CHECKING

from overlay.tunnel.secure import SecureTunnel, SecureTunnelError
from overlay.tunnel.state import TunnelState

if TYPE_CHECKING:
    from overlay.dht.contact import Contact
    from overlay.node import Node

log = logging.getLogger(__name__)


class SecureTunnelPool:
    def __init__(
        self, node: Node, destination: Contact, size: int, relay_count: int,
    ) -> None:
        if size < 1:
            raise ValueError("Размер пула должен быть положительным")
        self._node = node
        self.destination = destination
        self.size = size
        self.relay_count = relay_count
        self._tunnels: list[SecureTunnel] = []
        self._lock = asyncio.Lock()
        self._closed = False
        self._maintenance: asyncio.Task | None = None
        self.last_delivery: dict = {}

    @property
    def tunnel_ids(self) -> list[bytes]:
        return [tunnel.tunnel_id for tunnel in self._tunnels if self._usable(tunnel)]

    @property
    def tunnel_id(self) -> bytes:
        ids = self.tunnel_ids
        if not ids:
            raise SecureTunnelError("Нет готового туннеля")
        return ids[0]

    def _usable(self, tunnel: SecureTunnel) -> bool:
        route = self._node._tunnel_routes.get(tunnel.tunnel_id)
        return bool(
            route is not None
            and route.state == TunnelState.ACTIVE
            and not route.is_expired()
        )

    def snapshot(self) -> dict:
        routes = []
        for tunnel in self._tunnels:
            route = self._node._tunnel_routes.get(tunnel.tunnel_id)
            if route is not None:
                routes.append(route.describe())
        ids = self.tunnel_ids
        return {
            "target_size": self.size,
            "ready_count": len(ids),
            "primary": ids[0].hex() if ids else None,
            "routes": routes,
        }

    async def _build_one(self) -> SecureTunnel | None:
        # Candidate selection remains limited to the node's own DHT contacts.
        contacts = self._node._select_relays(
            self.destination,
            len(self._node.routing.routing),
        )
        results = await asyncio.gather(
            *(self._node.ping(c) for c in contacts),
            return_exceptions=True,
        )
        live = [c for c, result in zip(contacts, results) if result is True]
        if len(live) < self.relay_count:
            return None

        existing: set[frozenset[bytes]] = set()
        usage: Counter[bytes] = Counter()
        for tunnel in self._tunnels:
            route = self._node._tunnel_routes.get(tunnel.tunnel_id)
            if route is not None:
                ids = frozenset(c.node_id for c in route.relays)
                existing.add(ids)
                usage.update(ids)
        # Prefer reusing fewer relays; ties retain the configured ranking.
        live.sort(key=lambda c: usage[c.node_id])

        # Bound route trials by the number of known live candidates.
        # Distinct relay sets are required; if impossible report reduced capacity.
        for start in range(len(live)):
            ordered = live[start:] + live[:start]
            selected = ordered[:self.relay_count]
            signature = frozenset(c.node_id for c in selected)
            if signature in existing:
                continue
            try:
                return await self._node.open_secure_tunnel(
                    self.destination,
                    relay_count=self.relay_count,
                    _selected_relays=selected,
                )
            except Exception as exc:
                log.warning("Не удалось подготовить резерв: %s", type(exc).__name__)
        return None

    async def _retire(self, tunnel: SecureTunnel) -> None:
        if tunnel in self._tunnels:
            self._tunnels.remove(tunnel)
        try:
            await self._node.close_secure_tunnel(tunnel)
        except Exception:
            log.exception("Ошибка закрытия туннеля пула")

    async def _fill(self) -> None:
        for tunnel in list(self._tunnels):
            if not self._usable(tunnel):
                await self._retire(tunnel)
        while not self._closed and len(self._tunnels) < self.size:
            tunnel = await self._build_one()
            if tunnel is None:
                break
            self._tunnels.append(tunnel)

    async def start(self) -> None:
        try:
            async with self._lock:
                await self._fill()
                if len(self.tunnel_ids) < self.size:
                    raise SecureTunnelError(
                        f"Подготовлено {len(self.tunnel_ids)}/{self.size} туннелей"
                    )
            self._maintenance = asyncio.create_task(self._maintain_loop())
        except BaseException:
            await self.close()
            raise

    async def _check_health(self) -> None:
        contacts = {}
        for tunnel in self._tunnels:
            route = self._node._tunnel_routes.get(tunnel.tunnel_id)
            if route is not None:
                contacts.update({c.node_id: c for c in route.relays})
        ids = list(contacts)
        responses = await asyncio.gather(
            *(self._node.ping(contacts[nid]) for nid in ids),
            return_exceptions=True,
        )
        failed = {nid for nid, result in zip(ids, responses) if result is not True}
        if failed:
            self._node.mark_relays_failed(list(failed))
            for nid in failed:
                self._node.relay_profiles.record_failure(nid)
            await self._retire_failed_routes(failed)

    async def _retire_failed_routes(self, failed: set[bytes]) -> None:
        for tunnel in list(self._tunnels):
            route = self._node._tunnel_routes.get(tunnel.tunnel_id)
            if route is not None and failed.intersection(c.node_id for c in route.relays):
                self._node.mark_tunnel_degraded(tunnel.tunnel_id)
                await self._retire(tunnel)

    async def _maintain_loop(self) -> None:
        interval = min(5.0, max(0.5, self._node._config.tunnel.ttl / 4))
        while True:
            await asyncio.sleep(interval)
            try:
                async with self._lock:
                    if self._closed:
                        return
                    await self._check_health()
                    await self._fill()
            except Exception:
                log.exception("Ошибка обслуживания пула туннелей")

    async def send_message(self, payload: bytes) -> bytes:
        async with self._lock:
            if self._closed:
                raise SecureTunnelError("Пул закрыт")

            message_id = secrets.token_bytes(16)
            self.last_delivery = {}
            started = time.monotonic()
            prepared = set(self.tunnel_ids)
            previous = next(iter(self.tunnel_ids), None)
            detected = None
            retired: list[SecureTunnel] = []
            selected: SecureTunnel | None = None
            status = "failed"
            used_prepared = False

            async def attempt_ready() -> bytes | None:
                nonlocal detected, selected, status, used_prepared
                for tunnel in list(self._tunnels):
                    if not self._usable(tunnel):
                        retired.append(tunnel)
                        self._tunnels.remove(tunnel)
                        continue
                    try:
                        result = await tunnel._attempt(message_id, payload)
                    except Exception:
                        if detected is None:
                            detected = time.monotonic()
                        self._node.mark_tunnel_degraded(tunnel.tunnel_id)
                        retired.append(tunnel)
                        self._tunnels.remove(tunnel)
                        continue
                    selected = tunnel
                    status = "delivered"
                    used_prepared = (
                        detected is not None and tunnel.tunnel_id in prepared
                    )
                    return result
                return None

            try:
                response = await attempt_ready()
                if response is None:
                    # No prepared route succeeded. Try rebuilding once,
                    # still exclusively using the tunnel transport.
                    await self._fill()
                    response = await attempt_ready()
                if response is None or selected is None:
                    raise SecureTunnelError("Нет действующего туннеля для доставки")

                delivered = time.monotonic()
                self._tunnels.remove(selected)
                self._tunnels.insert(0, selected)
                self.last_delivery = {
                    "message_id": message_id.hex(),
                    "old_tunnel_id": previous.hex() if previous else None,
                    "new_tunnel_id": selected.tunnel_id.hex(),
                    "used_prepared": used_prepared,
                    "failure_detection_duration": (
                        detected - started if detected is not None else None
                    ),
                    "switch_duration": (
                        delivered - detected if detected is not None else None
                    ),
                    "delivery_duration": delivered - started,
                    "status": status,
                }
                return response
            finally:
                # The ACK has already been verified before repair; separate
                # repair time from delivery/switch measurements.
                repair_started = time.monotonic()
                try:
                    failed_ids: set[bytes] = set()
                    for tunnel in retired:
                        failed_ids.update(
                            await self._node.detect_failed_relays(tunnel.tunnel_id)
                        )
                        await self._retire(tunnel)
                    if failed_ids:
                        self._node.mark_relays_failed(list(failed_ids))
                        for nid in failed_ids:
                            self._node.relay_profiles.record_failure(nid)
                        await self._retire_failed_routes(failed_ids)
                    await self._fill()
                except Exception:
                    log.exception("Ошибка пополнения пула после доставки")
                if status == "delivered":
                    self.last_delivery["refill_duration"] = time.monotonic() - repair_started
                    self.last_delivery["ready_after"] = len(self.tunnel_ids)
                tid = selected.tunnel_id if selected else previous
                if tid is not None:
                    self._node.record_message_event(
                        "sent", message_id, self.destination.node_id,
                        tid, status, len(payload),
                    )

    async def send_file(self, path, *, remote_name: str | None = None):
        from overlay.app.file import FileSender
        return await FileSender(self, self._node._config.files).send_file(
            path, remote_name=remote_name
        )

    async def close(self) -> None:
        self._closed = True
        task, self._maintenance = self._maintenance, None
        if task is not None and task is not asyncio.current_task():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        async with self._lock:
            for tunnel in list(self._tunnels):
                await self._retire(tunnel)
        self._node._tunnel_pools.discard(self)