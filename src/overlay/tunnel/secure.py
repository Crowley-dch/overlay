from __future__ import annotations

import asyncio
import secrets
from typing import TYPE_CHECKING

from overlay.crypto.handshake import SecureSession
from overlay.transport.frame import Frame, MessageType

if TYPE_CHECKING:
    from overlay.dht.contact import Contact
    from overlay.node import Node


class SecureTunnelError(Exception):
    pass


class SecureTunnel:
    def __init__(
        self,
        node: "Node",
        tunnel_id: bytes,
        destination: "Contact",
        session: SecureSession,
        relay_count: int,
    ) -> None:
        self._node = node
        self._tunnel_id = tunnel_id
        self.destination = destination
        self._session: SecureSession | None = session
        self._relay_count = relay_count
        self._closed = False
        self._send_lock = asyncio.Lock()

    @property
    def tunnel_id(self) -> bytes:
        return self._tunnel_id

    def _require_session(self) -> SecureSession:
        if self._session is None:
            raise SecureTunnelError("E2E сессия закрыта")
        return self._session

    @property
    def session_id(self) -> bytes:
        return self._require_session().session_id

    @property
    def peer_node_id(self) -> bytes:
        return self._require_session().peer_node_id

    def _wrap(self, message_id: bytes, payload: bytes) -> bytes:
        inner = Frame(
            msg_type=MessageType.APP_MESSAGE,
            request_id=message_id,
            payload=payload,
        ).encode()
        session = self._require_session()
        sid = session.session_id
        pre = session.send_aead.send_counter
        aad = sid + pre.to_bytes(8, "big")
        counter, ct = session.send_aead.encrypt(inner, aad=aad)
        return sid + counter.to_bytes(8, "big") + ct

    def _unwrap_ack(self, ack_data: bytes, message_id: bytes) -> bytes:
        if len(ack_data) < 24:
            raise SecureTunnelError("ACK слишком короткий")
        ack_sid = ack_data[:16]
        ack_counter = int.from_bytes(ack_data[16:24], "big")
        ack_ct = ack_data[24:]
        session = self._require_session()
        if ack_sid != session.session_id:
            raise SecureTunnelError("session_id не совпадает в ACK")
        ack_aad = ack_sid + ack_counter.to_bytes(8, "big")
        inner_bytes = session.recv_aead.decrypt(
            ack_counter, ack_ct, aad=ack_aad
        )
        inner_frame = Frame.decode(inner_bytes)
        if inner_frame.msg_type != MessageType.APP_ACK:
            raise SecureTunnelError(
                f"Ожидался APP_ACK, получен {inner_frame.msg_type}"
            )
        if inner_frame.request_id != message_id:
            raise SecureTunnelError("message_id не совпадает в ACK")
        return inner_frame.payload

    async def _attempt(self, message_id: bytes, payload: bytes) -> bytes:
        wrapped = self._wrap(message_id, payload)
        ack_data = await self._node.send_via_tunnel(
            self._tunnel_id, wrapped, encrypted=True
        )
        return self._unwrap_ack(ack_data, message_id)

    async def _recover(self) -> None:
        self._node.mark_tunnel_degraded(self._tunnel_id)
        failed = await self._node.detect_failed_relays(self._tunnel_id)
        self._node.mark_relays_failed(failed)
        for nid in failed:
            self._node._relay_profiles.record_failure(nid)
        try:
            await self._node.close_tunnel(self._tunnel_id)
        except Exception:
            pass
        self._session = None
        new_tunnel = await self._node.open_secure_tunnel(
            self.destination,
            relay_count=self._relay_count,
            exclude=set(failed),
        )
        self._tunnel_id = new_tunnel._tunnel_id
        self._session = new_tunnel._session
        new_tunnel.close()

    async def send_message(self, payload: bytes) -> bytes:
        async with self._send_lock:
            if self._closed:
                raise SecureTunnelError("SecureTunnel закрыт")
            message_id = secrets.token_bytes(16)
            status = "failed"
            try:
                try:
                    result = await self._attempt(message_id, payload)
                except Exception:
                    if self._closed:
                        raise
                    await self._recover()
                    result = await self._attempt(message_id, payload)
                status = "delivered"
                return result
            finally:
                self._node.record_message_event(
                    "sent", message_id, self.destination.node_id,
                    self._tunnel_id, status, len(payload),
                )

    async def send_file(
        self, path, *, remote_name: str | None = None
    ):
        from overlay.app.file import FileSender
        return await FileSender(self, self._node._config.files).send_file(
            path, remote_name=remote_name
        )

    def close(self) -> None:
        self._closed = True
        self._session = None