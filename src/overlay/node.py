from __future__ import annotations

import logging
import hashlib
import json
from collections import OrderedDict, deque
import time
import secrets
import asyncio
from pathlib import Path
from overlay.config import Config
from overlay.dht.contact import Contact
from overlay.dht.lookup import IterativeLookup, LookupStats
from overlay.dht.manager import ContactManager
from overlay.dht.wire import (
    WireError,
    decode_find_node_request,
    decode_find_node_response,
    encode_find_node_request,
    encode_find_node_response,
)
from overlay.tunnel.relay_profile import RelayProfileStore
from overlay.transport.secure import SecureConnection, SecureConnectionError
from overlay.transport.types import TransportLike
from overlay.identity import Identity, IdentityStore
from overlay.transport.connection import (
    Connection,
    ConnectionClosed,
    ConnectionTimeout,
)
from overlay.transport.frame import (
    Frame,
    FrameError,
    FrameFlags,
    MessageType,
)
from overlay.transport.rpc import (
    RpcClient,
    RpcError,
)
from overlay.transport.server import Server

from overlay.dht.record import (
    NodeRecord,
    RecordError,
    record_key_for_alias,
    record_key_for_node,
)
from overlay.crypto.handshake import (
    InitiatorHandshake,
    ResponderHandshake,
    SecureSession,
)
from overlay.dht.store import RecordConflict, RecordStore
from overlay.dht.wire import (
    WireError,
    decode_find_node_request,
    decode_find_node_response,
    decode_find_value_request,
    decode_find_value_response,
    decode_store_request,
    decode_store_response,
    encode_find_node_request,
    encode_find_node_response,
    encode_find_value_request,
    encode_find_value_response,
    encode_store_request,
    encode_store_response,
)
from overlay.tunnel import (
    SecureTunnelPool,
    RelayState,
    SecureTunnel,
    SecureTunnelError,
    TunnelRoute,
    TunnelState,
    TunnelWireError,
    decode_tunnel_ack,
    decode_tunnel_build,
    decode_tunnel_build_fail,
    decode_tunnel_build_ok,
    decode_tunnel_close,
    decode_tunnel_data,
    encode_tunnel_ack,
    encode_tunnel_build,
    encode_tunnel_build_fail,
    encode_tunnel_build_ok,
    encode_tunnel_close,
    encode_tunnel_data,
)
log = logging.getLogger(__name__)


class Node:
    def __init__(self, config: Config) -> None:
        self._config = config
        self._e2e_sessions: dict[bytes, SecureSession] = {}
        # Bounded application deduplication survives tunnel/session replacement.
        self._app_receipts: OrderedDict[
            tuple[bytes, bytes], tuple[float, bytes, bytes]
        ] = OrderedDict()
        self._message_lock = asyncio.Lock()
        self._inbox: deque[dict] = deque(maxlen=200)
        self._publication_lock = asyncio.Lock()
        self._failed_relays: dict[bytes, float] = {}
        self._e2e_pending: dict[bytes, ResponderHandshake] = {}
        self._tunnel_routes: dict[bytes, TunnelRoute] = {}
        self._tunnel_pools: set[SecureTunnelPool] = set()
        self._relay_states: dict[bytes, RelayState] = {}
        self._identity_store = IdentityStore(config.node.state_dir)
        self._identity = self._identity_store.load_or_create()
        self._relay_profiles = RelayProfileStore(config.tunnel.failure_threshold)
        self._maintenance_task: asyncio.Task | None = None
        self._routing = ContactManager(
            self_id=self._identity.node_id,
            k=config.dht.k,
            connect_timeout=config.transport.connect_timeout,
            ping_timeout=config.transport.rpc_timeout,
            ping_fn=self.ping,
        )


        self._server = Server(
            host=config.node.host,
            port=config.node.port,
            handler=self._handle_connection,
            protocol=config.protocol,
            read_timeout=config.transport.read_timeout,
            write_timeout=config.transport.write_timeout,
        )

        self._store = RecordStore(
            max_record_size=config.ttl.max_record_size,
            default_ttl=config.ttl.record_ttl,
        )
        # Own published records are kept for republishing, independently
        # of whether this node is selected as one of the DHT holders.
        self._owned_records = RecordStore(
            max_record_size=config.ttl.max_record_size,
            default_ttl=config.ttl.record_ttl,
        )
        from overlay.app.file import FileReceiver
        self._file_receiver = FileReceiver(
            Path(config.node.state_dir) / "received", config.files
        )

    @property
    def identity(self) -> Identity:
        return self._identity

    @property
    def node_id(self) -> bytes:
        return self._identity.node_id

    @property
    def store(self) -> RecordStore:
        return self._store
    
    @property
    def host(self) -> str:
        return self._server.host

    @property
    def port(self) -> int:
        return self._server.port

    @property
    def routing(self) -> ContactManager:
        return self._routing
    
    @property
    def relay_profiles(self) -> RelayProfileStore:
        return self._relay_profiles

    def self_contact(self) -> Contact:
        return Contact(
            node_id=self._identity.node_id,
            host=self._server.host,
            port=self._server.port,
        )

    async def start(self) -> None:
        await self._server.start()
        self._maintenance_task = asyncio.create_task(self._maintenance_loop())
        log.info(
            "Node %s слушает %s:%d",
            self._identity.node_id_hex[:12],
            self._server.host,
            self._server.port,
        )

    async def stop(self) -> None:
        if self._maintenance_task is not None:
            self._maintenance_task.cancel()
            try:
                await self._maintenance_task
            except (asyncio.CancelledError, Exception):
                pass
            self._maintenance_task = None
        for pool in list(self._tunnel_pools):
            await pool.close()
        await self._server.stop()
        self._e2e_sessions.clear()
        self._e2e_pending.clear()
        self._relay_states.clear()
        for route in self._tunnel_routes.values():
            self._transition_tunnel(route, TunnelState.DEAD)
        self._tunnel_routes.clear()

    async def _connect(self, contact: Contact) -> SecureConnection:
        transport = self._config.transport
        secure = await SecureConnection.initiate(
            contact.host, contact.port, self._identity,
            protocol=self._config.protocol,
            connect_timeout=transport.connect_timeout,
            read_timeout=transport.read_timeout,
            write_timeout=transport.write_timeout,
            handshake_timeout=transport.handshake_timeout,
        )
        if secure.session.peer_node_id != contact.node_id:
            secure.close()
            await secure.wait_closed()
            raise SecureConnectionError("NodeID пира не совпадает с контактом")
        return secure

    async def find_node(self, target: bytes, contact: Contact) -> list[Contact]:
        secure = await self._connect(contact)
        try:
            rpc = RpcClient(
                secure,
                default_timeout=self._config.transport.rpc_timeout,
            )
            await rpc.start()
            try:
                response = await rpc.request(
                    MessageType.FIND_NODE_REQUEST,
                    payload=encode_find_node_request(
                        target, self.self_contact()
                    ),
                    expected_response_types={
                        MessageType.FIND_NODE_RESPONSE
                    },
                )
                return decode_find_node_response(response.payload)
            finally:
                await rpc.stop()
        finally:
            secure.close()
            await secure.wait_closed()
    async def _find_node_rpc(
        self, contact: Contact, target: bytes
    ) -> list[Contact]:
        return await self.find_node(target, contact)

    async def lookup_node(
        self, target: bytes
    ) -> tuple[list[Contact], LookupStats]:
        initial = self._routing.routing.closest(target, self._config.dht.k)
        lookup = IterativeLookup(
            self_id=self._identity.node_id,
            find_node_fn=self._find_node_rpc,
            initial_candidates=initial,
            alpha=self._config.dht.alpha,
            k=self._config.dht.k,
        )
        result, stats = await lookup.run(target)
        for c in result:
            if c.node_id == self._identity.node_id:
                continue
            try:
                await self._routing.add_contact(c)
            except ValueError:
                pass
        return result, stats

    async def bootstrap(self, seeds: list[Contact]) -> list[Contact]:
        for seed in seeds:
            if seed.node_id == self._identity.node_id:
                continue
            alive = await self.ping(seed)
            if not alive:
                log.info(
                    "Bootstrap seed %s недоступен",
                    seed.node_id_hex[:12],
                )
                continue
            try:
                await self._routing.add_contact(seed)
            except ValueError:
                continue
        result, _ = await self.lookup_node(self._identity.node_id)
        return result
    async def ping(self, contact: Contact) -> bool:
        try:
            secure = await self._connect(contact)
        except (
            ConnectionTimeout,
            ConnectionClosed,
            SecureConnectionError,
            OSError,
        ):
            return False
        try:
            rpc = RpcClient(
                secure,
                default_timeout=self._config.transport.rpc_timeout,
            )
            await rpc.start()
            try:
                response = await rpc.request(
                    MessageType.PING,
                    expected_response_types={MessageType.PONG},
                )
                return response.msg_type == MessageType.PONG
            except RpcError:
                return False
            finally:
                await rpc.stop()
        finally:
            secure.close()
            await secure.wait_closed()


    async def _handle_connection(self, conn: Connection) -> None:
        try:
            secure = await SecureConnection.accept(
                conn, self._identity,
                handshake_timeout=self._config.transport.handshake_timeout,
            )
        except Exception as e:
            log.warning(
                "Handshake failed from %s:%d: %s",
                conn.peer_host,
                conn.peer_port,
                e,
            )
            raise
        try:
            while True:
                try:
                    frame = await secure.recv()
                except ConnectionClosed:
                    raise
                except FrameError as e:
                    log.warning(
                        "Кадрирование от %s: %s", conn.connection_id, e
                    )
                    raise
                await self._dispatch(secure, frame)
        finally:
            secure.close()
            await secure.wait_closed()

    async def _dispatch(
        self, conn: SecureConnection, frame: Frame
    ) -> None:
        handler = {
            MessageType.PING: self._on_ping,
            MessageType.FIND_NODE_REQUEST: self._on_find_node,
            MessageType.STORE_REQUEST: self._on_store,
            MessageType.FIND_VALUE_REQUEST: self._on_find_value,
            MessageType.TUNNEL_BUILD: self._on_tunnel_build,
            MessageType.TUNNEL_DATA: self._on_tunnel_data,
            MessageType.TUNNEL_CLOSE: self._on_tunnel_close,
        }.get(MessageType(frame.msg_type))
        if handler is None:
            await self._send_error(
                conn, frame, f"unsupported type: {int(frame.msg_type)}"
            )
            return

        try:
            await handler(conn, frame)
        except WireError as e:
            log.warning(
                "Wire error from %s: %s", conn.connection_id, e
            )
            await self._send_error(conn, frame, str(e))
    async def _on_ping(
        self, conn: TransportLike, frame: Frame
    ) -> None:
        await conn.send(
            Frame(
                msg_type=MessageType.PONG,
                request_id=frame.request_id,
                payload=frame.payload,
                flags=FrameFlags.IS_RESPONSE,
            )
        )

    async def _on_find_node(
        self, conn: SecureConnection, frame: Frame
    ) -> None:
        target, sender = decode_find_node_request(frame.payload)
        if sender.node_id != conn.session.peer_node_id:
            raise WireError("NodeID отправителя не совпадает с NodeID сессии")
        if sender.node_id != self._identity.node_id:
            try:
                await self._routing.add_contact(sender)
            except ValueError:
                pass
        contacts = self._routing.routing.closest(target, self._routing.k)
        await conn.send(
            Frame(
                msg_type=MessageType.FIND_NODE_RESPONSE,
                request_id=frame.request_id,
                payload=encode_find_node_response(contacts),
                flags=FrameFlags.IS_RESPONSE,
            )
        )
    async def _on_store(
        self, conn: TransportLike, frame: Frame
    ) -> None:
        try:
            key, record_json = decode_store_request(frame.payload)
            record = NodeRecord._from_dict(record_json)
            self._store.put(key, record)
        except (WireError, RecordError, RecordConflict) as e:
            await conn.send(
                Frame(
                    msg_type=MessageType.STORE_RESPONSE,
                    request_id=frame.request_id,
                    payload=encode_store_response(False, str(e)),
                    flags=FrameFlags.IS_RESPONSE,
                )
            )
            return
        await conn.send(
            Frame(
                msg_type=MessageType.STORE_RESPONSE,
                request_id=frame.request_id,
                payload=encode_store_response(True),
                flags=FrameFlags.IS_RESPONSE,
            )
        )

    async def _on_find_value(
        self, conn: TransportLike, frame: Frame
    ) -> None:
        try:
            key = decode_find_value_request(frame.payload)
        except WireError as e:
            await self._send_error(conn, frame, str(e))
            return
        record = self._store.get(key)
        contacts = self._routing.routing.closest(key, self._routing.k)
        await conn.send(
            Frame(
                msg_type=MessageType.FIND_VALUE_RESPONSE,
                request_id=frame.request_id,
                payload=encode_find_value_response(
                    record.to_dict() if record is not None else None,
                    contacts,
                ),
                flags=FrameFlags.IS_RESPONSE,
            )
        )

    async def _store_rpc(
        self, contact: Contact, key: bytes, record: NodeRecord
    ) -> bool:
        secure = await self._connect(contact)
        try:
            rpc = RpcClient(
                secure,
                default_timeout=self._config.transport.rpc_timeout,
            )
            await rpc.start()
            try:
                response = await rpc.request(
                    MessageType.STORE_REQUEST,
                    payload=encode_store_request(key, record.to_dict()),
                    expected_response_types={MessageType.STORE_RESPONSE},
                )
                stored, _ = decode_store_response(response.payload)
                return stored
            finally:
                await rpc.stop()
        finally:
            secure.close()
            await secure.wait_closed()

    async def _find_value_rpc(
        self, contact: Contact, key: bytes
    ) -> tuple[NodeRecord | None, list[Contact]]:
        secure = await self._connect(contact)
        try:
            rpc = RpcClient(
                secure,
                default_timeout=self._config.transport.rpc_timeout,
            )
            await rpc.start()
            try:
                response = await rpc.request(
                    MessageType.FIND_VALUE_REQUEST,
                    payload=encode_find_value_request(key),
                    expected_response_types={
                        MessageType.FIND_VALUE_RESPONSE
                    },
                )
                record_json, contacts = decode_find_value_response(
                    response.payload
                )
                record = (
                    NodeRecord._from_dict(record_json)
                    if record_json is not None
                    else None
                )
                return record, contacts
            finally:
                await rpc.stop()
        finally:
            secure.close()
            await secure.wait_closed()

    def _publication_sequences(self) -> dict[str, int]:
        path = Path(self._config.node.state_dir) / "publication_sequences.json"
        if not path.exists():
            return {}
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or any(
            type(value) is not int or value < 0 for value in data.values()
        ):
            raise ValueError("Некорректный файл номеров публикаций")
        return data

    def _remember_publication_sequence(self, key: bytes, seq: int) -> None:
        path = Path(self._config.node.state_dir) / "publication_sequences.json"
        data = self._publication_sequences()
        if seq <= data.get(key.hex(), 0):
            return
        data[key.hex()] = seq
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix(".tmp")
        temporary.write_text(json.dumps(data), encoding="utf-8")
        temporary.replace(path)

    async def publish_self(self, alias: str | None = None) -> tuple[NodeRecord, int]:
        from overlay.dht.record import build_record

        async with self._publication_lock:
            key = record_key_for_alias(alias) if alias is not None else record_key_for_node(self.node_id)
            last = self._publication_sequences().get(key.hex(), 0)
            seq = max(last + 1, time.time_ns())
            host = f"[{self.host}]" if ":" in self.host else self.host
            record = build_record(
                node_id=self.node_id,
                identity_public_key=self.identity.public_key_bytes(),
                addresses=[f"{host}:{self.port}"],
                sequence_number=seq,
                ttl=self._config.ttl.record_ttl,
                private_key=self.identity.private_key,
                alias=alias,
            )
            return record, await self.put_record(record)

    def get_inbox(self) -> list[dict]:
        return [dict(row) for row in self._inbox]

    def get_network_state(self) -> dict:
        return {
            "node_id": self.node_id.hex(),
            "host": self.host,
            "port": self.port,
            "routing": self._routing.routing.buckets_info(),
            "contacts": [
                {"node_id": c.node_id_hex, "host": c.host, "port": c.port}
                for c in self._routing.routing.all_contacts()
            ],
            "records": self._store.snapshot(),
            "pools": [pool.snapshot() for pool in self._tunnel_pools],
            "tunnels": [route.describe() for route in self._tunnel_routes.values()],
            "profiles": self._relay_profiles.snapshot(),
        }

    async def put_record(
        self,
        record: NodeRecord,
        *,
        replication_factor: int | None = None,
    ) -> int:
        from overlay.dht.xor import xor_distance_int

        r = (self._config.dht.replication_factor
             if replication_factor is None else replication_factor)
        if r < 2:
            raise ValueError("replication_factor должен быть >= 2")

        record.validate(max_size=self._config.ttl.max_record_size)
        key = record.dht_key()

        if record.node_id == self.node_id:
            self._owned_records.put(key, record)
            self._remember_publication_sequence(key, record.sequence_number)

        candidates, _ = await self.lookup_node(key)
        # Use only contacts discovered via DHT, never an orchestrator catalog.
        pool = {c.node_id: c for c in self._routing.routing.all_contacts()}
        pool.update({c.node_id: c for c in candidates})
        pool[self.node_id] = self.self_contact()

        ordered = sorted(
            pool.values(),
            key=lambda c: xor_distance_int(c.node_id, key),
        )

        holders = []
        for contact in ordered:
            if len(holders) == r:
                break
            if contact.node_id == self.node_id or await self.ping(contact):
                holders.append(contact)

        successes = 0
        for contact in holders:
            try:
                if contact.node_id == self.node_id:
                    self._store.put(key, record)
                    ok = True
                else:
                    ok = await self._store_rpc(contact, key, record)
                if ok:
                    successes += 1
            except Exception:
                continue

        log.info(
            "STORE key=%s seq=%d holders=%s confirmations=%d/%d",
            key.hex(), record.sequence_number,
            [c.node_id_hex for c in holders], successes, r,
        )
        if successes < 2:
            raise RuntimeError(
                f"STORE получил только {successes} подтверждений, нужно ≥ 2"
            )
        return successes

    async def get_record(self, key: bytes) -> NodeRecord | None:
        from overlay.dht.xor import xor_distance_int

        valid: list[NodeRecord] = []

        def consider(record: NodeRecord | None) -> None:
            if record is None:
                return
            try:
                record.validate(max_size=self._config.ttl.max_record_size)
                if record.dht_key() == key:
                    valid.append(record)
            except RecordError:
                return

        consider(self._store.get(key))
        consider(self._owned_records.get(key))

        pool = {
            c.node_id: c for c in
            self._routing.routing.closest(key, self._config.dht.k)
            if c.node_id != self.node_id
        }
        queried: set[bytes] = set()

        while True:
            candidates = sorted(
                (c for nid, c in pool.items() if nid not in queried),
                key=lambda c: xor_distance_int(c.node_id, key),
            )
            if not candidates:
                break
            batch = candidates[:self._config.dht.alpha]
            queried.update(c.node_id for c in batch)
            results = await asyncio.gather(
                *(self._find_value_rpc(c, key) for c in batch),
                return_exceptions=True,
            )
            for response in results:
                if isinstance(response, BaseException):
                    continue
                record, closer = response
                consider(record)
                for contact in closer:
                    if contact.node_id != self.node_id:
                        pool.setdefault(contact.node_id, contact)

        if not valid:
            return None

        # Aliases have no global authority: do not silently select one
        # owner when different owners claim the same alias.
        if len({record.node_id for record in valid}) > 1:
            log.warning("FIND_VALUE: конфликт владельцев key=%s", key.hex())
            return None

        latest = max(record.sequence_number for record in valid)
        newest = [
            record for record in valid
            if record.sequence_number == latest
        ]
        if len({record.signature for record in newest}) != 1:
            log.warning("FIND_VALUE: конфликт версий key=%s", key.hex())
            return None

        # Reads do not create an additional DHT replica.
        return newest[0]

    async def refresh_dht(self) -> None:
        routing = self._routing.routing
        contacts = routing.all_contacts()
        bucket_indices = [b["index"] for b in routing.buckets_info()]
        results = await asyncio.gather(
            *(self.ping(c) for c in contacts),
            return_exceptions=True,
        )
        removed = 0
        for contact, alive in zip(contacts, results):
            if alive is True:
                routing.touch(contact.node_id)
            elif routing.remove(contact.node_id):
                removed += 1

        # Generate one random target in every previously occupied bucket.
        # Index is the common-prefix length, so flip the first differing bit.
        own_id = int.from_bytes(self.node_id, "big")
        for index in bucket_indices:
            suffix_bits = len(self.node_id) * 8 - index - 1
            distance = (1 << suffix_bits) | secrets.randbits(suffix_bits)
            target = (own_id ^ distance).to_bytes(len(self.node_id), "big")
            await self.lookup_node(target)
        await self.lookup_node(self.node_id)
        log.info(
            "DHT refresh node=%s removed=%d contacts=%d",
            self.node_id.hex(), removed, len(routing),
        )

    async def _maintenance_loop(self) -> None:
        ttl_cfg = self._config.ttl
        cleanup_interval = max(1, min(60, ttl_cfg.record_ttl // 3))
        republish_interval = max(1, ttl_cfg.republish_interval)
        refresh_interval = max(1, self._config.dht.refresh_interval)
        tick = 0.5

        last_cleanup = 0.0
        last_republish = 0.0
        last_refresh = asyncio.get_running_loop().time()

        while True:
            now = asyncio.get_running_loop().time()

            self._file_receiver.cleanup()
            self.cleanup_tunnels()
            self._cleanup_app_receipts()

            if now - last_cleanup >= cleanup_interval:
                removed = self._store.cleanup()
                if removed:
                    log.info("cleanup: удалено %d истёкших записей", removed)
                last_cleanup = now

            if now - last_refresh >= refresh_interval:
                try:
                    await self.refresh_dht()
                except Exception:
                    log.exception("Ошибка DHT refresh")
                last_refresh = asyncio.get_running_loop().time()

            if now - last_republish >= republish_interval:
                await self._republish_own_records()
                last_republish = asyncio.get_running_loop().time()

            await asyncio.sleep(tick)

    async def _republish_own_records(self) -> None:
        now = int(time.time())
        ttl = self._config.ttl.record_ttl

        for key, record in self._owned_records.items():
            refreshed = NodeRecord(
                node_id=record.node_id,
                identity_public_key=record.identity_public_key,
                addresses=list(record.addresses),
                sequence_number=record.sequence_number + 1,
                issued_at=now,
                expires_at=now + ttl,
                alias=record.alias,
            )
            refreshed.sign(self._identity.private_key)
            try:
                await self.put_record(refreshed)
                log.info("republish key=%s seq=%d", key.hex(), refreshed.sequence_number)
            except Exception as exc:
                log.warning("republish key=%s: %s", key.hex(), exc)
    async def _send_error(
        self, conn: TransportLike, frame: Frame, message: str
    ) -> None:
        await conn.send(
            Frame(
                msg_type=MessageType.ERROR,
                request_id=frame.request_id,
                payload=message.encode("utf-8"),
                flags=FrameFlags.IS_RESPONSE | FrameFlags.IS_ERROR,
            )
        )
    def _transition_tunnel(self, route: TunnelRoute, state: TunnelState) -> None:
        old = route.state
        route.state = state
        log.info(
            "tunnel=%s %s -> %s route=%s",
            route.tunnel_id.hex(), old.value, state.value,
            [hop.node_id_hex for hop in route.hops],
        )

    def mark_tunnel_degraded(self, tunnel_id: bytes) -> None:
        route = self._tunnel_routes.get(tunnel_id)
        if route is not None and route.state == TunnelState.ACTIVE:
            self._transition_tunnel(route, TunnelState.DEGRADED)

    def cleanup_tunnels(self) -> None:
        for tid, route in list(self._tunnel_routes.items()):
            if route.is_expired():
                self._transition_tunnel(route, TunnelState.DEAD)
                self._tunnel_routes.pop(tid, None)
        for tid, relay in list(self._relay_states.items()):
            if relay.is_expired():
                self._relay_states.pop(tid, None)
                self._e2e_sessions.pop(tid, None)
                self._e2e_pending.pop(tid, None)

    def _cleanup_app_receipts(self) -> None:
        now = time.monotonic()
        while self._app_receipts:
            _, (expires, _, _) = next(iter(self._app_receipts.items()))
            if expires > now and len(self._app_receipts) <= 16384:
                break
            self._app_receipts.popitem(last=False)

    def record_message_event(
        self, direction: str, message_id: bytes, peer_id: bytes,
        tunnel_id: bytes, status: str, size: int,
    ) -> None:
        # Metadata only: neither plaintext, ciphertext nor keys are logged.
        event = {
            "time": time.time(),
            "direction": direction,
            "message_id": message_id.hex(),
            "peer_id": peer_id.hex(),
            "tunnel_id": tunnel_id.hex(),
            "status": status,
            "size": size,
        }
        try:
            path = Path(self._config.node.state_dir) / "messages.jsonl"
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a", encoding="utf-8") as file:
                file.write(json.dumps(event, ensure_ascii=False) + "\n")
        except OSError:
            log.exception("Не удалось записать историю сообщения")

    def _select_relays(
        self,
        destination: Contact,
        count: int,
        exclude: set[bytes] | None = None,
    ) -> list[Contact]:
        import random

        now = time.time()
        exclude = exclude or set()
        candidates = [
            c
            for c in self._routing.routing.all_contacts()
            if c.node_id != self._identity.node_id
            and c.node_id != destination.node_id
            and c.node_id not in exclude
            and self._failed_relays.get(c.node_id, 0.0) < now
        ]
        if not candidates:
            return []

        for contact in candidates:
            self._relay_profiles.observe_host(contact.node_id, contact.host)

        strategy = self._config.dht.relay_strategy
        if strategy == "random":
            random.shuffle(candidates)
            return candidates[:count]

        scored = [
            (self._relay_profiles.score(c.node_id), c) for c in candidates
        ]
        scored.sort(key=lambda x: -x[0])
        return [c for _, c in scored[:count]]

    def mark_relays_failed(self, node_ids: list[bytes]) -> None:
        deadline = time.time() + self._config.tunnel.relay_cooldown
        for nid in node_ids:
            self._failed_relays[nid] = deadline
            log.warning(
                "Ретранслятор %s помечен сбойным до %.0f",
                nid.hex()[:12],
                deadline,
            )

    async def detect_failed_relays(self, tunnel_id: bytes) -> list[bytes]:
        route = self._tunnel_routes.get(tunnel_id)
        if route is None:
            return []
        failed: list[bytes] = []
        for relay in route.relays:
            alive = await self.ping(relay)
            if not alive:
                failed.append(relay.node_id)
        return failed
    async def _send_tunnel_build(
        self,
        target: Contact,
        tunnel_id: bytes,
        prev_hop: Contact | None,
        next_hop: Contact | None,
        max_hops: int,
        ttl: int,
    ) -> bool:
        try:
            secure = await self._connect(target)
        except (
            ConnectionTimeout,
            ConnectionClosed,
            SecureConnectionError,
            OSError,
        ):
            return False
        try:
            rpc = RpcClient(
                secure,
                default_timeout=self._config.transport.rpc_timeout,
            )
            await rpc.start()
            try:
                response = await rpc.request(
                    MessageType.TUNNEL_BUILD,
                    payload=encode_tunnel_build(
                        tunnel_id,
                        prev_hop=prev_hop,
                        next_hop=next_hop,
                        max_hops=max_hops,
                        ttl=ttl,
                    ),
                    expected_response_types={
                        MessageType.TUNNEL_BUILD_OK,
                        MessageType.TUNNEL_BUILD_FAIL,
                    },
                )
                if response.msg_type == MessageType.TUNNEL_BUILD_OK:
                    return decode_tunnel_build_ok(response.payload) == tunnel_id
                return False
            except RpcError:
                return False
            finally:
                await rpc.stop()
        finally:
            secure.close()
            await secure.wait_closed()
    async def _timed_build(
        self,
        hop: Contact,
        tunnel_id: bytes,
        prev_hop: Contact | None,
        next_hop: Contact | None,
        max_hops: int,
        ttl: int,
    ) -> tuple[Contact, bool, float]:
        started = time.monotonic()
        try:
            ok = await self._send_tunnel_build(
                hop, tunnel_id, prev_hop, next_hop, max_hops, ttl
            )
        except Exception:
            ok = False
        return (hop, ok, time.monotonic() - started)
    async def build_tunnel(
        self,
        destination: Contact,
        relay_count: int | None = None,
        ttl: int | None = None,
        exclude: set[bytes] | None = None,
        _selected_relays: list[Contact] | None = None,
    ) -> TunnelRoute:
        settings = self._config.tunnel
        if relay_count is None:
            relay_count = settings.relay_count
        if ttl is None:
            ttl = settings.ttl
        if relay_count + 2 > settings.max_hops:
            raise ValueError("Маршрут превышает max_hops")
        if relay_count < 2:
            raise ValueError("нужно не менее двух ретрансляторов")
        if not 0 < ttl <= settings.ttl:
            raise ValueError("TTL вне допустимого диапазона")
        if _selected_relays is None:
            relays = self._select_relays(
                destination, relay_count, exclude=exclude
            )
        else:
            relays = list(_selected_relays)
            allowed = {
                c.node_id for c in self._select_relays(
                    destination, len(self._routing.routing), exclude=exclude
                )
            }
            if len(relays) != relay_count or any(
                c.node_id not in allowed for c in relays
            ):
                raise ValueError("Ретрансляторы должны быть известными контактами DHT")
        if len(relays) < relay_count:
            raise RuntimeError(
                f"недостаточно ретрансляторов: {len(relays)} < {relay_count}"
            )
        tunnel_id = secrets.token_bytes(16)
        hops = [self.self_contact()] + relays + [destination]
        route = TunnelRoute(
            tunnel_id=tunnel_id,
            hops=hops,
            state=TunnelState.BUILDING,
            max_hops=len(hops),
            expires_at=time.time() + ttl,
        )

        build_tasks = []
        for i in range(1, len(hops)):
            hop = hops[i]
            prev_hop = hops[i - 1]
            next_hop = hops[i + 1] if i + 1 < len(hops) else None
            build_tasks.append(
                self._timed_build(
                    hop, tunnel_id, prev_hop, next_hop, len(hops), ttl
                )
            )
        results = await asyncio.gather(*build_tasks, return_exceptions=True)

        ok_count = 0
        for r in results:
            if isinstance(r, BaseException):
                log.warning("build exception: %r", r)
                continue
            hop, ok, latency = r
            is_relay = hop.node_id != destination.node_id
            if is_relay:
                self._relay_profiles.observe_host(hop.node_id, hop.host)
            if ok:
                if is_relay:
                    self._relay_profiles.record_success(hop.node_id, latency)
                ok_count += 1
            else:
                if is_relay:
                    self._relay_profiles.record_failure(hop.node_id)
                log.warning(
                    "build fail to hop %s (latency=%.3fs)",
                    hop.node_id_hex[:12],
                    latency,
                )

        if ok_count == len(hops) - 1:
            self._transition_tunnel(route, TunnelState.ACTIVE)
            self._tunnel_routes[tunnel_id] = route
            log.info(
                "Туннель %s построен: %d ретрансляторов",
                tunnel_id.hex()[:12],
                route.relay_count,
            )
        else:
            self._transition_tunnel(route, TunnelState.DEAD)
            await self._send_tunnel_close_to_hops(hops[1:], tunnel_id)
            log.warning(
                "Туннель %s не построен: %d/%d подтверждений",
                tunnel_id.hex()[:12],
                ok_count,
                len(hops) - 1,
            )
        return route
    async def _send_tunnel_close_to_hops(
        self, hops: list[Contact], tunnel_id: bytes
    ) -> None:
        for hop in hops:
            try:
                secure = await self._connect(hop)
            except Exception:
                continue
            try:
                await secure.send(
                    Frame(
                        msg_type=MessageType.TUNNEL_CLOSE,
                        request_id=secrets.token_bytes(16),
                        payload=encode_tunnel_close(tunnel_id),
                    )
                )
            except Exception:
                pass
            finally:
                secure.close()
                await secure.wait_closed()

    async def send_via_tunnel(
        self,
        tunnel_id: bytes,
        payload: bytes,
        *,
        encrypted: bool = False,
        timeout: float | None = None,
    ) -> bytes:
        if timeout is None:
            timeout = self._config.tunnel.ack_timeout
        route = self._tunnel_routes.get(tunnel_id)
        if route is None:
            raise RuntimeError("Неизвестный tunnel_id")
        if route.is_expired():
            self.mark_tunnel_degraded(tunnel_id)
            raise RuntimeError("TTL туннеля истёк")
        if route.state != TunnelState.ACTIVE:
            raise RuntimeError(f"Туннель в состоянии {route.state.value}")
        if not encrypted:
            try:
                inner = Frame.decode(payload)
            except FrameError as exc:
                raise RuntimeError("Незащищённые прикладные данные запрещены") from exc
            if inner.msg_type not in {
                MessageType.HANDSHAKE_INIT, MessageType.HANDSHAKE_FINISH,
            }:
                raise RuntimeError("Разрешены только кадры handshake до E2E")

        message_id = secrets.token_bytes(16)
        secure = None
        try:
            secure = await self._connect(route.hops[1])
            rpc = RpcClient(secure, default_timeout=timeout)
            await rpc.start()
            try:
                response = await rpc.request(
                    MessageType.TUNNEL_DATA,
                    payload=encode_tunnel_data(
                        tunnel_id, message_id, payload, encrypted=encrypted
                    ),
                    expected_response_types={MessageType.TUNNEL_ACK},
                )
                ack_tid, ack_id, ack_payload, ack_encrypted = decode_tunnel_ack(
                    response.payload
                )
                if ack_tid != tunnel_id or ack_id != message_id:
                    raise RuntimeError("ACK не соответствует запросу")
                if ack_encrypted != encrypted:
                    raise RuntimeError("ACK не соответствует режиму передачи")
                return ack_payload
            finally:
                await rpc.stop()
        except Exception:
            self.mark_tunnel_degraded(tunnel_id)
            raise
        finally:
            if secure is not None:
                secure.close()
                await secure.wait_closed()

    async def close_tunnel(self, tunnel_id: bytes) -> None:
        route = self._tunnel_routes.pop(tunnel_id, None)
        if route is None:
            return
        self._transition_tunnel(route, TunnelState.CLOSING)
        try:
            await self._send_tunnel_close_to_hops(route.hops[1:], tunnel_id)
        finally:
            self._transition_tunnel(route, TunnelState.DEAD)

    async def _on_tunnel_build(
        self, conn: TransportLike, frame: Frame
    ) -> None:
        try:
            data = decode_tunnel_build(frame.payload)
        except TunnelWireError as e:
            await self._send_error(conn, frame, str(e))
            return
        tunnel_id = data["tunnel_id"]
        if not 4 <= data["max_hops"] <= self._config.tunnel.max_hops:
            await self._send_error(conn, frame, "Недопустимый max_hops")
            return
        if not 0 < data["ttl"] <= self._config.tunnel.ttl:
            await self._send_error(conn, frame, "Недопустимый TTL")
            return
        prev_hop, next_hop = data["prev_hop"], data["next_hop"]
        if (
            prev_hop is None
            or prev_hop.node_id == self.node_id
            or (next_hop is not None and next_hop.node_id in {
                self.node_id, prev_hop.node_id,
            })
        ):
            await self._send_error(conn, frame, "Некорректные хопы")
            return
        if tunnel_id in self._relay_states:
            await conn.send(
                Frame(
                    msg_type=MessageType.TUNNEL_BUILD_FAIL,
                    request_id=frame.request_id,
                    payload=encode_tunnel_build_fail(
                        tunnel_id, "duplicate tunnel_id"
                    ),
                    flags=FrameFlags.IS_RESPONSE,
                )
            )
            return
        self._relay_states[tunnel_id] = RelayState(
            tunnel_id=tunnel_id,
            prev_hop=data["prev_hop"],
            next_hop=data["next_hop"],
            max_hops=data["max_hops"],
            expires_at=time.time() + data["ttl"],
            initiator_id=conn.session.peer_node_id,
        )
        log.info(
            "Relay %s: tunnel %s accepted (prev=%s, next=%s)",
            self._identity.node_id_hex[:12],
            tunnel_id.hex()[:12],
            data["prev_hop"].node_id_hex[:8] if data["prev_hop"] else None,
            data["next_hop"].node_id_hex[:8] if data["next_hop"] else None,
        )
        await conn.send(
            Frame(
                msg_type=MessageType.TUNNEL_BUILD_OK,
                request_id=frame.request_id,
                payload=encode_tunnel_build_ok(tunnel_id),
                flags=FrameFlags.IS_RESPONSE,
            )
        )

    async def _on_tunnel_data(
        self, conn: TransportLike, frame: Frame
    ) -> None:
        try:
            tunnel_id, message_id, payload, encrypted = decode_tunnel_data(
                frame.payload
            )
        except TunnelWireError as e:
            await self._send_error(conn, frame, str(e))
            return

        relay = self._relay_states.get(tunnel_id)
        if relay is None:
            await self._send_error(conn, frame, "unknown tunnel_id")
            return

        if relay.is_expired():
            self.cleanup_tunnels()
            await self._send_error(conn, frame, "TTL туннеля истёк")
            return

        if relay.prev_hop is None or conn.session.peer_node_id != relay.prev_hop.node_id:
            await self._send_error(conn, frame, "Неожиданный предыдущий хоп")
            return

        if relay.was_seen(message_id):
            await self._send_error(conn, frame, "Повтор кадра ретрансляции")
            return

        if not encrypted:
            try:
                inner = Frame.decode(payload)
                if inner.msg_type not in {
                    MessageType.HANDSHAKE_INIT, MessageType.HANDSHAKE_FINISH,
                }:
                    raise RuntimeError("Недопустимый открытый кадр")
            except Exception:
                await self._send_error(conn, frame, "Открытые прикладные данные запрещены")
                return

        if relay.is_destination:
            try:
                response_payload = await self._handle_e2e_data(
                    tunnel_id, payload, encrypted
                )
            except Exception as exc:
                log.warning("E2E кадр отклонён: %s", type(exc).__name__)
                await self._send_error(conn, frame, "E2E кадр отклонён")
                return
            await conn.send(
                Frame(
                    msg_type=MessageType.TUNNEL_ACK,
                    request_id=frame.request_id,
                    payload=encode_tunnel_ack(
                        tunnel_id, message_id, response_payload,
                        encrypted=encrypted,
                    ),
                    flags=FrameFlags.IS_RESPONSE,
                )
            )
            return

        next_hop = relay.next_hop
        assert next_hop is not None
        try:
            secure = await self._connect(next_hop)
        except Exception as e:
            await self._send_error(
                conn, frame, f"relay to {next_hop.node_id_hex[:8]}: {e}"
            )
            return
        try:
            rpc = RpcClient(
                secure,
                default_timeout=self._config.transport.rpc_timeout,
            )
            await rpc.start()
            try:
                response = await rpc.request(
                    MessageType.TUNNEL_DATA,
                    payload=encode_tunnel_data(
                        tunnel_id,
                        message_id,
                        payload,
                        encrypted=encrypted,
                    ),
                    expected_response_types={MessageType.TUNNEL_ACK},
                )
                await conn.send(
                    Frame(
                        msg_type=MessageType.TUNNEL_ACK,
                        request_id=frame.request_id,
                        payload=response.payload,
                        flags=FrameFlags.IS_RESPONSE,
                    )
                )
            except RpcError as e:
                await self._send_error(conn, frame, f"relay: {e}")
            finally:
                await rpc.stop()
        finally:
            secure.close()
            await secure.wait_closed()

    async def _on_tunnel_close(
        self, conn: TransportLike, frame: Frame
    ) -> None:
        try:
            tunnel_id = decode_tunnel_close(frame.payload)
        except TunnelWireError:
            return
        relay = self._relay_states.get(tunnel_id)
        if relay is None or conn.session.peer_node_id != relay.initiator_id:
            return
        self._relay_states.pop(tunnel_id, None)
        self._e2e_sessions.pop(tunnel_id, None)
        self._e2e_pending.pop(tunnel_id, None)
        log.info("Tunnel %s closed", tunnel_id.hex()[:12])
    @staticmethod
    def _encode_e2e_ack(session: SecureSession, request_id: bytes, result: bytes) -> bytes:
        response = Frame(
            msg_type=MessageType.APP_ACK,
            request_id=request_id,
            payload=result,
        ).encode()
        sid = session.session_id
        pre = session.send_aead.send_counter
        counter, ciphertext = session.send_aead.encrypt(
            response, aad=sid + pre.to_bytes(8, "big")
        )
        return sid + counter.to_bytes(8, "big") + ciphertext

    async def _handle_e2e_data(
        self, tunnel_id: bytes, payload: bytes, encrypted: bool,
    ) -> bytes:
        relay = self._relay_states.get(tunnel_id)
        if relay is None or relay.is_expired() or not relay.is_destination:
            raise RuntimeError("Туннель недоступен")

        if not encrypted:
            inner_frame = Frame.decode(payload)
            if inner_frame.msg_type == MessageType.HANDSHAKE_INIT:
                if tunnel_id in self._e2e_sessions or tunnel_id in self._e2e_pending:
                    raise RuntimeError("Handshake уже начат")
                hs = ResponderHandshake(self._identity)
                ack = hs.process_hello(inner_frame.payload)
                if hs.session is None or hs.session.peer_node_id != relay.initiator_id:
                    raise RuntimeError("E2E инициатор не соответствует владельцу туннеля")
                self._e2e_pending[tunnel_id] = hs
                return Frame(
                    msg_type=MessageType.HANDSHAKE_ACK,
                    request_id=inner_frame.request_id,
                    payload=ack,
                ).encode()
            if inner_frame.msg_type == MessageType.HANDSHAKE_FINISH:
                hs = self._e2e_pending.pop(tunnel_id, None)
                if hs is None:
                    raise RuntimeError("HANDSHAKE_FINISH без HANDSHAKE_INIT")
                hs.process_finish(inner_frame.payload)
                if hs.session is None:
                    raise RuntimeError("E2E сессия не создана")
                self._e2e_sessions[tunnel_id] = hs.session
                return self._encode_e2e_ack(hs.session, inner_frame.request_id, b"")
            raise RuntimeError("Незащищённые прикладные данные запрещены")

        session = self._e2e_sessions.get(tunnel_id)
        if session is None:
            raise RuntimeError("E2E сессия не установлена")
        if len(payload) < 24:
            raise RuntimeError("E2E payload слишком короткий")
        sid = payload[:16]
        counter = int.from_bytes(payload[16:24], "big")
        if sid != session.session_id:
            raise RuntimeError("session_id не совпадает")
        inner_frame = Frame.decode(
            session.recv_aead.decrypt(
                counter, payload[24:], aad=sid + counter.to_bytes(8, "big")
            )
        )
        if inner_frame.msg_type != MessageType.APP_MESSAGE:
            raise RuntimeError("Ожидался APP_MESSAGE")

        # Deduplicate by authenticated peer and stable application message ID,
        # not by a tunnel ID or AEAD session counter.
        key = (session.peer_node_id, inner_frame.request_id)
        digest = hashlib.sha256(inner_frame.payload).digest()
        async with self._message_lock:
            self._cleanup_app_receipts()
            cached = self._app_receipts.get(key)
            if cached is not None:
                _, existing_digest, result = cached
                if existing_digest != digest:
                    raise RuntimeError("message_id повторён с другим payload")
                status = "duplicate"
            else:
                result = await self._on_app_message(inner_frame)
                self._app_receipts[key] = (
                    time.monotonic() + max(600, 2 * self._config.tunnel.ttl),
                    digest,
                    result,
                )
                self._cleanup_app_receipts()
                status = "delivered"
                # Text is available to the local UI, but not written to
                # diagnostic history or experimental files.
                try:
                    from overlay.app.file import decode_app_payload
                    app = decode_app_payload(inner_frame.payload)
                    if app.get("kind") == "text" and result == b"ok":
                        self._inbox.append({
                            "time": time.time(),
                            "sender": session.peer_node_id.hex(),
                            "message_id": inner_frame.request_id.hex(),
                            "text": app["text"],
                        })
                except (ValueError, KeyError, TypeError):
                    pass
                except Exception:
                    # Raw diagnostic payloads and file chunks are not inbox text.
                    pass
            self.record_message_event(
                "received", inner_frame.request_id, session.peer_node_id,
                tunnel_id, status, len(inner_frame.payload),
            )
        return self._encode_e2e_ack(session, inner_frame.request_id, result)

    async def _on_app_message(self, inner_frame: Frame) -> bytes:
        from overlay.app.file import FileError, decode_app_payload

        try:
            decode_app_payload(inner_frame.payload)
        except FileError:
            return b"delivered:" + inner_frame.payload[:32]
        return self._file_receiver.handle(inner_frame.payload)
    async def open_secure_tunnel(
        self,
        destination: Contact,
        relay_count: int | None = None,
        exclude: set[bytes] | None = None,
        _selected_relays: list[Contact] | None = None,
    ) -> SecureTunnel:
        options = {}
        if _selected_relays is not None:
            options["_selected_relays"] = _selected_relays
        route = await self.build_tunnel(
            destination, relay_count=relay_count, exclude=exclude, **options
        )
        if route.state != TunnelState.ACTIVE:
            raise RuntimeError(
                f"Не удалось построить туннель (state={route.state.value})"
            )

        secure = None
        try:
            initiator = InitiatorHandshake(self._identity)
            hello_id = secrets.token_bytes(16)
            inner_hello = Frame(
                msg_type=MessageType.HANDSHAKE_INIT,
                request_id=hello_id,
                payload=initiator.create_hello(),
            ).encode()
            ack_payload = await self.send_via_tunnel(
                route.tunnel_id, inner_hello, encrypted=False
            )
            inner_ack = Frame.decode(ack_payload)
            if (
                inner_ack.msg_type != MessageType.HANDSHAKE_ACK
                or inner_ack.request_id != hello_id
            ):
                raise RuntimeError("Некорректный HANDSHAKE_ACK")
            finish = initiator.process_hello_ack(inner_ack.payload)
            if initiator.session is None:
                raise RuntimeError("E2E сессия не создана")
            if initiator.session.peer_node_id != destination.node_id:
                raise RuntimeError("NodeID E2E получателя не совпадает с назначением")

            secure = SecureTunnel(
                self, route.tunnel_id, destination,
                initiator.session, route.relay_count,
            )
            finish_id = secrets.token_bytes(16)
            inner_finish = Frame(
                msg_type=MessageType.HANDSHAKE_FINISH,
                request_id=finish_id,
                payload=finish,
            ).encode()
            finish_ack = await self.send_via_tunnel(
                route.tunnel_id, inner_finish, encrypted=False
            )
            if secure._unwrap_ack(finish_ack, finish_id) != b"":
                raise RuntimeError("Некорректное подтверждение E2E handshake")
            log.info(
                "E2E handshake через туннель %s с %s завершён",
                route.tunnel_id.hex(), destination.node_id.hex(),
            )
            return secure
        except BaseException:
            if secure is not None:
                secure.close()
            await self.close_tunnel(route.tunnel_id)
            raise

    async def close_secure_tunnel(self, secure: SecureTunnel) -> None:
        secure.close()
        await self.close_tunnel(secure.tunnel_id)


    async def open_tunnel_pool(
        self, destination: Contact, *, size: int | None = None,
        relay_count: int | None = None,
    ) -> SecureTunnelPool:
        pool = SecureTunnelPool(
            self, destination,
            self._config.tunnel.pool_size if size is None else size,
            self._config.tunnel.relay_count if relay_count is None else relay_count,
        )
        await pool.start()
        self._tunnel_pools.add(pool)
        return pool