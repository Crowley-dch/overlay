import asyncio
from dataclasses import asdict
from pathlib import Path


import pytest
import yaml

from overlay.config import load_config
from overlay.transport.connection import Connection, ConnectionClosed
from overlay.transport.frame import Frame, FrameError, MessageType
from overlay.transport.server import Server, echo_ping_handler


@pytest.mark.parametrize("name", ["default", "star", "ring", "tree", "multi_seed"])
def test_example_has_complete_config(name):
    path = Path(__file__).resolve().parents[1] / "configs" / f"{name}.yaml"
    assert asdict(load_config(path)) == yaml.safe_load(path.read_text(encoding="utf-8"))


def test_overrides_and_legacy_defaults(tmp_path):
    path = tmp_path / "custom.yaml"
    path.write_text(
        "transport: {handshake_timeout: 0.25, rpc_timeout: 2}\n"
        "dht: {refresh_interval: 45}\n"
        "tunnel: {relay_count: 2, pool_size: 4, ttl: 150}\n"
        "files: {max_file_size: 8192, chunk_size: 512}\n"
    )
    cfg = load_config(path)
    assert cfg.transport.handshake_timeout == 0.25
    assert cfg.transport.rpc_timeout == 2
    assert cfg.dht.refresh_interval == 45
    assert cfg.dht.k == 4
    assert cfg.ttl == load_config().ttl
    assert (cfg.tunnel.relay_count, cfg.tunnel.pool_size, cfg.tunnel.ttl) == (2, 4, 150)
    assert (cfg.files.max_file_size, cfg.files.chunk_size) == (8192, 512)


@pytest.mark.parametrize("invalid", [
    "dht: {node_id_bits: 128}",
    "transport: {handshake_timeout: 0}",
    "transport: {read_timeout: .nan}",
    "ttl: {record_ttl: 120, republish_interval: 61}",
    "tunnel: {relay_count: 3, max_hops: 4}",
    "tunnel: {relay_count: 1}",
    "files: {chunk_size: 65536}",
    "protocol: {max_frame_payload: 65537}",
])
def test_invalid_config(tmp_path, invalid):
    path = tmp_path / "bad.yaml"
    path.write_text(invalid)
    with pytest.raises(ValueError):
        load_config(path)


def test_protocol_limits_per_connection():
    async def scenario():
        protocol = load_config().protocol
        protocol.version = 2
        protocol.max_frame_payload = 4
        server = Server("127.0.0.1", 0, echo_ping_handler, protocol=protocol)
        await server.start()
        try:
            conn = await Connection.connect(server.host, server.port, protocol=protocol)
            try:
                await conn.send(Frame(MessageType.PING, bytes(16), b"1234"))
                response = await asyncio.wait_for(conn.recv(), 1)
                assert response.version == 2
                assert response.payload == b"1234"
                with pytest.raises(FrameError):
                    await conn.send(Frame(MessageType.PING, bytes(16), b"12345"))
            finally:
                conn.close()
                await conn.wait_closed()

            other = await Connection.connect(server.host, server.port)
            try:
                await other.send(Frame(MessageType.PING, bytes(16), b"12345", version=2))
                with pytest.raises(ConnectionClosed):
                    await asyncio.wait_for(other.recv(), 1)
            finally:
                other.close()
                await other.wait_closed()
        finally:
            await server.stop()

    asyncio.run(scenario())