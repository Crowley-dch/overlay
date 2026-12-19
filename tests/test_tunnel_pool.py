import asyncio
from pathlib import Path

import pytest

from overlay.config import Config
from overlay.node import Node
from overlay.tunnel import SecureTunnelError, TunnelState


async def _mesh(tmp_path: Path, n: int = 9):
    # Small controlled stand. Full contacts belong to the test setup only.
    nodes = []
    for i in range(n):
        cfg = Config()
        cfg.node.port = 0
        cfg.node.state_dir = str(tmp_path / str(i))
        cfg.dht.k = n
        cfg.transport.connect_timeout = 0.3
        cfg.transport.rpc_timeout = 0.5
        cfg.tunnel.ack_timeout = 1.0
        node = Node(cfg)
        await node.start()
        nodes.append(node)
    for node in nodes:
        for peer in nodes:
            if node is not peer:
                await node.routing.add_contact(peer.self_contact())
    return nodes


async def _stop(nodes):
    for node in nodes:
        await node.stop()


def test_pool_prepares_three_distinct_routes(tmp_path):
    async def scenario():
        nodes = await _mesh(tmp_path)
        try:
            a, b = nodes[0], nodes[-1]
            pool = await a.open_tunnel_pool(b.self_contact())
            snapshot = pool.snapshot()
            assert snapshot["ready_count"] == 3
            assert len(set(pool.tunnel_ids)) == 3
            sets = {
                frozenset(hop["node_id"] for hop in r["hops"][1:-1])
                for r in snapshot["routes"]
            }
            assert len(sets) == 3
            assert all(len(s) == 3 for s in sets)
            assert await pool.send_message(b"pool message") == b"delivered:pool message"
            tids = pool.tunnel_ids
            await pool.close()
            assert all(tid not in a._tunnel_routes for tid in tids)
        finally:
            await _stop(nodes)
    asyncio.run(scenario())


def test_pool_switches_to_prepared_route_after_relay_failure(tmp_path):
    async def scenario():
        nodes = await _mesh(tmp_path, 10)
        try:
            a, b = nodes[0], nodes[-1]
            pool = await a.open_tunnel_pool(b.self_contact())
            original_ids = set(pool.tunnel_ids)
            primary = pool.tunnel_id
            route = a._tunnel_routes[primary]
            backups = [a._tunnel_routes[t] for t in original_ids if t != primary]
            # In this controlled stand, assert at least one prepared alternative
            # excludes the relay chosen for this single-failure experiment.
            relay = route.relays[0]
            assert any(relay.node_id not in {r.node_id for r in backup.relays} for backup in backups)
            failed = next(n for n in nodes if n.node_id == relay.node_id)
            await failed.stop()
            try:
                assert await pool.send_message(b"switch") == b"delivered:switch"
                assert pool.tunnel_id != primary
                assert pool.tunnel_id in original_ids
                assert pool.last_delivery["used_prepared"]
                assert pool.last_delivery["failure_detection_duration"] >= 0
                assert pool.last_delivery["switch_duration"] >= 0
                assert pool.snapshot()["ready_count"] == 3
                for tid in pool.tunnel_ids:
                    assert relay.node_id not in {
                        r.node_id for r in a._tunnel_routes[tid].relays
                    }
            finally:
                await failed.start()
            await pool.close()
        finally:
            await _stop(nodes)
    asyncio.run(scenario())


def test_pool_does_not_claim_three_routes_when_unavailable(tmp_path):
    async def scenario():
        nodes = await _mesh(tmp_path, 5)
        try:
            a, b = nodes[0], nodes[-1]
            with pytest.raises(SecureTunnelError):
                await a.open_tunnel_pool(b.self_contact(), size=3, relay_count=3)
            assert not a._tunnel_pools
            assert not a._tunnel_routes
        finally:
            await _stop(nodes)
    asyncio.run(scenario())


def test_pool_keeps_message_id_when_ack_is_lost(tmp_path):
    async def scenario():
        nodes = await _mesh(tmp_path)
        try:
            a, b = nodes[0], nodes[-1]
            pool = await a.open_tunnel_pool(b.self_contact())
            original_send = a.send_via_tunnel
            received = []
            original_handler = b._on_app_message

            async def capture(frame):
                received.append(frame.request_id)
                return await original_handler(frame)
            b._on_app_message = capture

            lost = False
            async def lose_ack(tid, payload, **kw):
                nonlocal lost
                ack = await original_send(tid, payload, **kw)
                if kw.get("encrypted") and not lost:
                    lost = True
                    raise TimeoutError("simulated lost ACK")
                return ack
            a.send_via_tunnel = lose_ack

            assert await pool.send_message(b"once") == b"delivered:once"
            assert pool.last_delivery["used_prepared"]
            assert len(received) == 1
            await pool.close()
        finally:
            await _stop(nodes)
    asyncio.run(scenario())