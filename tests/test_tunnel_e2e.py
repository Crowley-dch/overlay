import asyncio
import secrets
from pathlib import Path

import pytest

from overlay.config import Config
from overlay.crypto.handshake import InitiatorHandshake
from overlay.node import Node
from overlay.transport.frame import Frame, MessageType
from overlay.transport.rpc import RemoteRpcError
from overlay.transport.secure import SecureConnection
from overlay.tunnel import (
    TunnelState,
    decode_tunnel_data,
    encode_tunnel_data,
)


def _run(coro):
    return asyncio.run(coro)


def _config(state_dir: Path) -> Config:
    cfg = Config()
    cfg.node.host = "127.0.0.1"
    cfg.node.port = 0
    cfg.node.state_dir = str(state_dir)
    cfg.dht.k = 4
    cfg.dht.alpha = 3
    cfg.dht.replication_factor = 3
    cfg.transport.connect_timeout = 1.0
    cfg.ttl.record_ttl = 120
    cfg.ttl.republish_interval = 60
    cfg.ttl.max_record_size = 4096
    return cfg


async def _start_network(tmp_path: Path, n: int) -> list[Node]:
    nodes = []
    for i in range(n):
        node = Node(_config(tmp_path / f"node-{i}"))
        await node.start()
        nodes.append(node)
    seed = nodes[0]
    for node in nodes[1:]:
        await node.bootstrap([seed.self_contact()])
    for node in nodes[1:]:
        await node.bootstrap([seed.self_contact()])
    return nodes


async def _stop_network(nodes: list[Node]) -> None:
    for node in nodes:
        await node.stop()


def test_e2e_handshake_and_message(tmp_path: Path):
    async def scenario():
        nodes = await _start_network(tmp_path, 6)
        a, target = nodes[0], nodes[-1]
        try:
            secure_tunnel = await a.open_secure_tunnel(
                target.self_contact(), relay_count=3
            )
            assert secure_tunnel.peer_node_id == target.node_id
            response = await secure_tunnel.send_message(b"hi-e2e")
            assert response == b"delivered:hi-e2e"
        finally:
            await _stop_network(nodes)

    _run(scenario())


def test_e2e_multiple_messages(tmp_path: Path):
    async def scenario():
        nodes = await _start_network(tmp_path, 6)
        a, target = nodes[0], nodes[-1]
        try:
            secure_tunnel = await a.open_secure_tunnel(
                target.self_contact(), relay_count=2
            )
            for i in range(5):
                payload = f"msg-{i}".encode()
                resp = await secure_tunnel.send_message(payload)
                assert resp == b"delivered:" + payload
        finally:
            await _stop_network(nodes)

    _run(scenario())


def test_relay_never_sees_plaintext(tmp_path: Path):
    async def scenario():
        nodes = await _start_network(tmp_path, 6)
        a, target = nodes[0], nodes[-1]
        try:
            secure_tunnel = await a.open_secure_tunnel(
                target.self_contact(), relay_count=2
            )

            captured = []
            for node in nodes[1:-1]:
                if secure_tunnel.tunnel_id not in node._relay_states:
                    continue
                orig = node._on_tunnel_data

                async def wrapper(conn, frame, _orig=orig):
                    try:
                        _, _, p, enc = decode_tunnel_data(frame.payload)
                        captured.append((p, enc))
                    except Exception:
                        pass
                    return await _orig(conn, frame)

                node._on_tunnel_data = wrapper

            secret_payload = b"ultra-secret-diagnostic"
            await secure_tunnel.send_message(secret_payload)

            for relay_payload, encrypted in captured:
                if encrypted:
                    assert secret_payload not in relay_payload
                    assert b"APP_MESSAGE" not in relay_payload
        finally:
            await _stop_network(nodes)

    _run(scenario())


def test_e2e_deduplicates_at_destination(tmp_path: Path):
    async def scenario():
        nodes = await _start_network(tmp_path, 5)
        a, target = nodes[0], nodes[-1]
        try:
            secure_tunnel = await a.open_secure_tunnel(
                target.self_contact(), relay_count=2
            )

            received = []
            orig_handle = target._on_app_message

            async def capture(inner_frame):
                received.append(inner_frame.request_id)
                return await orig_handle(inner_frame)

            target._on_app_message = capture

            await secure_tunnel.send_message(b"once")
            assert len(received) == 1
        finally:
            await _stop_network(nodes)

    _run(scenario())


def test_e2e_rejects_plaintext_in_encrypted_frame(tmp_path: Path):
    async def scenario():
        nodes = await _start_network(tmp_path, 5)
        a, target = nodes[0], nodes[-1]
        try:
            secure_tunnel = await a.open_secure_tunnel(
                target.self_contact(), relay_count=2
            )

            import secrets as _s
            from overlay.transport.frame import Frame, MessageType as MT

            fake_payload = (
                b"\x00" * 16
                + (0).to_bytes(8, "big")
                + Frame(
                    msg_type=MT.APP_MESSAGE,
                    request_id=_s.token_bytes(16),
                    payload=b"forged",
                ).encode()
            )

            with pytest.raises(RemoteRpcError):
                await a.send_via_tunnel(
                    secure_tunnel.tunnel_id,
                    fake_payload,
                    encrypted=True,
                    timeout=3.0,
                )
        finally:
            await _stop_network(nodes)

    _run(scenario())

def test_recovery_after_relay_failure(tmp_path: Path):
    async def scenario():
        nodes = await _start_network(tmp_path, 6)
        a, target = nodes[0], nodes[-1]
        stopped: list[Node] = []
        try:
            secure_tunnel = await a.open_secure_tunnel(
                target.self_contact(), relay_count=3
            )
            old_tunnel_id = secure_tunnel.tunnel_id
            old_session_id = secure_tunnel.session_id

            route = a._tunnel_routes[old_tunnel_id]
            relay_to_kill = route.relays[1]
            relay_node = next(
                n for n in nodes if n.node_id == relay_to_kill.node_id
            )
            await relay_node.stop()
            stopped.append(relay_node)

            response = await asyncio.wait_for(
                secure_tunnel.send_message(b"after-recovery"),
                timeout=5.0,
            )
            assert response == b"delivered:after-recovery"
            assert secure_tunnel.tunnel_id != old_tunnel_id
            assert secure_tunnel.session_id != old_session_id
        finally:
            for node in nodes:
                if node in stopped:
                    continue
                try:
                    await node.stop()
                except Exception:
                    pass

    _run(scenario())

def test_rejects_mismatched_destination(tmp_path):
    async def scenario():
        nodes = await _start_network(tmp_path, 6)
        a, expected, actual = nodes[0], nodes[-2], nodes[-1]
        original_build = a.build_tunnel

        async def test_build(destination, relay_count=None, exclude=None):
            # In this controlled test, substitute a legitimate test endpoint.
            return await original_build(
                actual.self_contact(), relay_count=relay_count, exclude=exclude
            )

        try:
            a.build_tunnel = test_build
            with pytest.raises(RuntimeError, match="NodeID E2E получателя"):
                await a.open_secure_tunnel(expected.self_contact(), relay_count=2)
            assert not a._tunnel_routes
        finally:
            await _stop_network(nodes)
    _run(scenario())


def test_retry_after_lost_ack_delivers_only_once(tmp_path):
    async def scenario():
        nodes = await _start_network(tmp_path, 6)
        a, target = nodes[0], nodes[-1]
        try:
            tunnel = await a.open_secure_tunnel(target.self_contact(), relay_count=3)
            initial_tunnel = tunnel.tunnel_id

            received = []
            original_handler = target._on_app_message

            async def record(frame):
                received.append(frame.request_id)
                return await original_handler(frame)

            target._on_app_message = record
            original_send = a.send_via_tunnel
            lost = False

            async def lose_first_ack(tid, payload, **kwargs):
                nonlocal lost
                ack = await original_send(tid, payload, **kwargs)
                if kwargs.get("encrypted") and not lost:
                    lost = True
                    raise TimeoutError("simulated lost ACK")
                return ack

            a.send_via_tunnel = lose_first_ack
            assert await tunnel.send_message(b"once") == b"delivered:once"
            assert tunnel.tunnel_id != initial_tunnel
            assert len(received) == 1

            import json
            received_history = [
                json.loads(line)
                for line in (Path(target._config.node.state_dir) / "messages.jsonl").read_text().splitlines()
            ]
            assert [r["status"] for r in received_history] == ["delivered", "duplicate"]
            assert received_history[0]["message_id"] == received_history[1]["message_id"]
            assert "once" not in json.dumps(received_history)
        finally:
            await _stop_network(nodes)
    _run(scenario())


def test_prior_e2e_session_frame_is_rejected(tmp_path):
    async def scenario():
        nodes = await _start_network(tmp_path, 6)
        a, target = nodes[0], nodes[-1]
        try:
            first = await a.open_secure_tunnel(target.self_contact(), relay_count=2)
            captured = first._wrap(secrets.token_bytes(16), b"test-frame")
            await a.close_secure_tunnel(first)
            second = await a.open_secure_tunnel(target.self_contact(), relay_count=2)
            with pytest.raises(RemoteRpcError):
                await a.send_via_tunnel(second.tunnel_id, captured, encrypted=True)
        finally:
            await _stop_network(nodes)
    _run(scenario())


def test_expired_tunnel_is_refused_and_cleaned(tmp_path):
    import time

    async def scenario():
        nodes = await _start_network(tmp_path, 6)
        a, target = nodes[0], nodes[-1]
        try:
            tunnel = await a.open_secure_tunnel(target.self_contact(), relay_count=2)
            tid = tunnel.tunnel_id
            route = a._tunnel_routes[tid]
            route.expires_at = time.time() - 1
            with pytest.raises(RuntimeError, match="TTL"):
                await a.send_via_tunnel(tid, b"", encrypted=True)
            assert route.state == TunnelState.DEGRADED
            a.cleanup_tunnels()
            assert route.state == TunnelState.DEAD
            assert tid not in a._tunnel_routes

            target._relay_states[tid].expires_at = time.time() - 1
            target.cleanup_tunnels()
            assert tid not in target._relay_states
            assert tid not in target._e2e_sessions
        finally:
            await _stop_network(nodes)
    _run(scenario())


def test_plaintext_application_message_refused(tmp_path):
    async def scenario():
        nodes = await _start_network(tmp_path, 5)
        a, target = nodes[0], nodes[-1]
        try:
            route = await a.build_tunnel(target.self_contact(), relay_count=2)
            with pytest.raises(RuntimeError, match="Незащищённые"):
                await a.send_via_tunnel(route.tunnel_id, b"plaintext")
        finally:
            await _stop_network(nodes)
    _run(scenario())