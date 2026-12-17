import asyncio
import secrets

import pytest

from overlay.transport.connection import Connection, ConnectionClosed, ConnectionTimeout
from overlay.transport.frame import HEADER_SIZE, Frame, FrameFlags, MessageType
from overlay.transport.server import Server, echo_ping_handler


def test_ping_pong():
    async def scenario():
        server = Server("127.0.0.1", 0, echo_ping_handler)
        await server.start()
        try:
            conn = await Connection.connect("127.0.0.1", server.port)
            try:
                request_id = secrets.token_bytes(16)
                await conn.send(
                    Frame(
                        msg_type=MessageType.PING,
                        request_id=request_id,
                        payload=b"hello",
                    )
                )
                response = await conn.recv()
                assert response.msg_type == MessageType.PONG
                assert response.request_id == request_id
                assert response.payload == b"hello"
                assert response.flags & FrameFlags.IS_RESPONSE
            finally:
                conn.close()
                await conn.wait_closed()
        finally:
            await server.stop()

    asyncio.run(scenario())


def test_multiple_pings_one_connection():
    async def scenario():
        server = Server("127.0.0.1", 0, echo_ping_handler)
        await server.start()
        try:
            conn = await Connection.connect("127.0.0.1", server.port)
            try:
                for i in range(10):
                    rid = secrets.token_bytes(16)
                    await conn.send(
                        Frame(
                            msg_type=MessageType.PING,
                            request_id=rid,
                            payload=str(i).encode(),
                        )
                    )
                    resp = await conn.recv()
                    assert resp.request_id == rid
                    assert resp.payload == str(i).encode()
            finally:
                conn.close()
                await conn.wait_closed()
        finally:
            await server.stop()

    asyncio.run(scenario())

def test_server_survives_bad_client_and_others_work():
    import asyncio
    import secrets
    import struct

    from overlay.transport.frame import PROTOCOL_VERSION

    async def scenario():
        server = Server("127.0.0.1", 0, echo_ping_handler)
        await server.start()
        try:
            good = await Connection.connect("127.0.0.1", server.port)
            try:
                bad = await Connection.connect("127.0.0.1", server.port)
                try:
                    header = struct.pack(
                        "!BBH16sI",
                        PROTOCOL_VERSION + 1,
                        MessageType.PING,
                        0,
                        secrets.token_bytes(16),
                        0,
                    )
                    bad._writer.write(header)
                    await bad._writer.drain()
                    await asyncio.sleep(0.1)
                finally:
                    bad.close()
                    await bad.wait_closed()

                for i in range(5):
                    rid = secrets.token_bytes(16)
                    await good.send(
                        Frame(
                            msg_type=MessageType.PING,
                            request_id=rid,
                            payload=str(i).encode(),
                        )
                    )
                    resp = await good.recv()
                    assert resp.request_id == rid
                    assert resp.payload == str(i).encode()
            finally:
                good.close()
                await good.wait_closed()
        finally:
            await server.stop()

    asyncio.run(scenario())


@pytest.mark.parametrize("cut", [HEADER_SIZE - 1, HEADER_SIZE + 2])
def test_eof_inside_frame_closes_writer(cut):
    async def scenario():
        server = Server("127.0.0.1", 0, echo_ping_handler)
        await server.start()
        try:
            reader, writer = await asyncio.open_connection(server.host, server.port)
            try:
                frame = Frame(MessageType.PING, secrets.token_bytes(16), b"payload")
                writer.write(frame.encode()[:cut])
                await writer.drain()
                # Закрываем только направление отправки. EOF в ответ доказывает,
                # что сервер закрыл свой writer до остановки сервера.
                writer.write_eof()
                assert await asyncio.wait_for(reader.read(1), 1.0) == b""
            finally:
                writer.close()
                await writer.wait_closed()
        finally:
            await server.stop()

    asyncio.run(scenario())


def test_read_timeout_closes_connection():
    async def scenario():
        server = Server("127.0.0.1", 0, echo_ping_handler)
        await server.start()
        try:
            conn = await Connection.connect(server.host, server.port, read_timeout=0.1)
            try:
                with pytest.raises(ConnectionTimeout):
                    await asyncio.wait_for(conn.recv(), 1.0)
                assert conn.is_closed
                with pytest.raises(ConnectionClosed):
                    await conn.recv()
            finally:
                conn.close()
                await asyncio.wait_for(conn.wait_closed(), 1.0)
        finally:
            await server.stop()

    asyncio.run(scenario())


def test_close_still_closes_writer_when_already_marked_broken():
    from unittest.mock import Mock

    writer = Mock(spec=asyncio.StreamWriter)
    writer.get_extra_info.return_value = ("127.0.0.1", 9000)
    writer.is_closing.side_effect = [False, True]
    conn = Connection(Mock(spec=asyncio.StreamReader), writer)
    conn._closed = True
    conn.close()
    conn.close()
    writer.close.assert_called_once_with()