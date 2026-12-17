import asyncio
from unittest.mock import AsyncMock

import pytest

from overlay.transport.connection import Connection
from overlay.transport.frame import Frame, FrameFlags, MessageType
from overlay.transport.rpc import (
    RemoteRpcError,
    RequestTimeout,
    RpcClient,
)
from overlay.transport.server import Server, echo_ping_handler
def _run(coro):
    return asyncio.run(coro)


def test_request_returns_matching_response():
    async def scenario():
        server = Server("127.0.0.1", 0, echo_ping_handler)
        await server.start()
        try:
            conn = await Connection.connect("127.0.0.1", server.port)
            rpc = RpcClient(conn, default_timeout=2.0)
            await rpc.start()
            try:
                response = await rpc.request(
                    MessageType.PING,
                    payload=b"abc",
                    expected_response_types={MessageType.PONG},
                )
                assert response.msg_type == MessageType.PONG
                assert response.payload == b"abc"
                assert response.flags & FrameFlags.IS_RESPONSE
            finally:
                await rpc.stop()
                conn.close()
                await conn.wait_closed()
        finally:
            await server.stop()

    _run(scenario())


def test_wrong_type_alone_times_out():
    async def scenario():
        server = Server("127.0.0.1", 0, echo_ping_handler)
        await server.start()
        try:
            conn = await Connection.connect("127.0.0.1", server.port)
            rpc = RpcClient(conn, default_timeout=0.5)
            await rpc.start()
            try:
                try:
                    await rpc.request(
                        MessageType.PING,
                        payload=b"x",
                        expected_response_types={MessageType.FIND_NODE_RESPONSE},
                    )
                    raised = False
                except RequestTimeout:
                    raised = True
                assert raised, "Ожидался RequestTimeout"
            finally:
                await rpc.stop()
                conn.close()
                await conn.wait_closed()
        finally:
            await server.stop()

    _run(scenario())


def test_parallel_requests_are_correlated():
    async def scenario():
        server = Server("127.0.0.1", 0, echo_ping_handler)
        await server.start()
        try:
            conn = await Connection.connect("127.0.0.1", server.port)
            rpc = RpcClient(conn, default_timeout=2.0)
            await rpc.start()
            try:
                async def one(i: int) -> bytes:
                    payload = f"p{i}".encode()
                    resp = await rpc.request(
                        MessageType.PING,
                        payload=payload,
                        expected_response_types={MessageType.PONG},
                    )
                    assert resp.payload == payload
                    return resp.payload

                results = await asyncio.gather(*(one(i) for i in range(20)))
                assert sorted(results) == sorted(f"p{i}".encode() for i in range(20))
            finally:
                await rpc.stop()
                conn.close()
                await conn.wait_closed()
        finally:
            await server.stop()

    _run(scenario())
@pytest.mark.parametrize(
    "kind, flags",
    [
        (MessageType.ERROR, FrameFlags.NONE),
        (MessageType.PONG, FrameFlags.IS_ERROR),
    ],
)
def test_rpc_error_is_immediate(kind, flags):
    async def scenario():
        conn = AsyncMock(spec=Connection)
        rpc = RpcClient(conn, default_timeout=10.0)

        async def send(req):
            rpc._dispatch(
                Frame(
                    kind,
                    req.request_id,
                    b"bad",
                    flags=FrameFlags.IS_RESPONSE | flags,
                )
            )

        conn.send.side_effect = send

        with pytest.raises(RemoteRpcError) as error:
            await asyncio.wait_for(
                rpc.request(
                    MessageType.PING,
                    expected_response_types={MessageType.PONG},
                ),
                timeout=1.0,
            )

        assert error.value.payload == b"bad"
        assert not rpc._pending

    _run(scenario())


def test_unrelated_frames_do_not_consume_request():
    async def scenario():
        conn = AsyncMock(spec=Connection)
        rpc = RpcClient(conn, default_timeout=1.0)

        async def send(req):
            rid = req.request_id
            other = bytes([rid[0] ^ 1]) + rid[1:]
            flags = FrameFlags.IS_RESPONSE

            rpc._dispatch(
                Frame(MessageType.ERROR, other, flags=flags)
            )

            rpc._dispatch(
                Frame(
                    MessageType.FIND_NODE_RESPONSE,
                    rid,
                    flags=flags,
                )
            )

            rpc._dispatch(
                Frame(
                    MessageType.PONG,
                    rid,
                    b"ok",
                    flags=flags,
                )
            )

        conn.send.side_effect = send

        result = await rpc.request(
            MessageType.PING,
            expected_response_types={MessageType.PONG},
        )

        assert result.payload == b"ok"
        assert not rpc._pending

    _run(scenario())


def test_silent_peer_times_out():
    async def scenario():
        rpc = RpcClient(AsyncMock(spec=Connection))

        with pytest.raises(RequestTimeout):
            await rpc.request(
                MessageType.PING,
                timeout=0.1,
            )

        assert not rpc._pending

    _run(scenario())


def test_cancel_removes_pending_request():
    async def scenario():
        conn = AsyncMock(spec=Connection)
        rpc = RpcClient(conn, default_timeout=10.0)
        sent = asyncio.Event()

        async def send(req):
            sent.set()

        conn.send.side_effect = send

        task = asyncio.create_task(
            rpc.request(MessageType.PING)
        )

        await asyncio.wait_for(sent.wait(), timeout=1.0)
        task.cancel()

        with pytest.raises(asyncio.CancelledError):
            await task

        assert not rpc._pending

    _run(scenario())