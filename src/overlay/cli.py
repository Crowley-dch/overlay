"""Interactive console for an independent educational overlay node."""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import shlex
from pathlib import Path

from overlay.app.file import encode_app_text
from overlay.config import load_config
from overlay.dht.contact import Contact
from overlay.dht.record import (
    RecordError,
    record_key_for_alias,
    record_key_for_node,
    validate_address,
)
from overlay.node import Node


HELP = """Команды:
  join NodeID@host:port [NodeID@host:port ...]
  peers                       известные контакты
  lookup NodeID                поиск узла
  publish [alias]              публикация собственного адреса
  find NodeID|@alias           поиск подписанной записи
  send NodeID|@alias "текст"    отправка через пул
  send-file NodeID|@alias PATH  передача файла через пул
  inbox                        полученные тексты (в памяти)
  history [count]              история доставки (метаданные)
  status                       состояние узла
  tunnels                      состояние туннелей и пулов
  profiles                     профили ретрансляторов
  close NodeID|@alias           закрыть пул получателя
  help
  exit
"""


def parse_node_id(value: str) -> bytes:
    if len(value) != 64:
        raise ValueError("NodeID должен содержать 64 hex-символа")
    try:
        node_id = bytes.fromhex(value)
    except ValueError as exc:
        raise ValueError("Некорректный NodeID") from exc
    if len(node_id) != 32:
        raise ValueError("Некорректный NodeID")
    return node_id


def split_address(address: str) -> tuple[str, int]:
    try:
        validate_address(address)
    except RecordError as exc:
        raise ValueError(str(exc)) from exc
    host, _, port = address.rpartition(":")
    return host.strip("[]"), int(port)


def parse_contact(value: str) -> Contact:
    node_id, sep, address = value.partition("@")
    if not sep:
        raise ValueError("Ожидается NodeID@host:port")
    host, port = split_address(address)
    return Contact(parse_node_id(node_id), host, port)


def record_key(value: str) -> bytes:
    return (
        record_key_for_alias(value[1:])
        if value.startswith("@")
        else record_key_for_node(parse_node_id(value))
    )


class Console:
    def __init__(self, node: Node, emit=print):
        self.node = node
        self.emit = emit
        self.pools = {}

    def show(self, value) -> None:
        self.emit(json.dumps(value, ensure_ascii=False, indent=2))

    async def resolve(self, destination: str) -> Contact:
        alias = destination.startswith("@")
        key = record_key(destination)
        record = await self.node.get_record(key)
        if record is not None:
            for address in record.addresses:
                host, port = split_address(address)
                contact = Contact(record.node_id, host, port)
                if contact.node_id != self.node.node_id and await self.node.ping(contact):
                    return contact
        if not alias:
            target = parse_node_id(destination)
            contacts, _ = await self.node.lookup_node(target)
            for contact in contacts:
                if contact.node_id == target:
                    return contact
        raise RuntimeError("Получатель не найден или недоступен")

    async def _pool_for(self, destination: str):
        contact = await self.resolve(destination)
        pool = self.pools.get(contact.node_id)
        if pool is None:
            pool = await self.node.open_tunnel_pool(contact)
            self.pools[contact.node_id] = pool
        return pool

    async def execute(self, line: str) -> bool:
        args = shlex.split(line)
        if not args:
            return True
        command, *params = args

        if command in {"exit", "quit"}:
            return False
        if command == "help":
            self.emit(HELP)
        elif command == "join":
            if not params:
                raise ValueError("join требует хотя бы один начальный контакт")
            await self.node.bootstrap([parse_contact(p) for p in params])
            self.show({"contacts": len(self.node.routing.routing)})
        elif command in {"peers", "status", "tunnels", "profiles"}:
            if params:
                raise ValueError(f"{command} не принимает аргументы")
            state = self.node.get_network_state()
            if command == "peers":
                self.show(state["contacts"])
            elif command == "tunnels":
                self.show({"tunnels": state["tunnels"], "pools": state["pools"]})
            elif command == "profiles":
                self.show(state["profiles"])
            else:
                self.show(state)
        elif command == "lookup":
            if len(params) != 1:
                raise ValueError("lookup NodeID")
            result, stats = await self.node.lookup_node(parse_node_id(params[0]))
            self.show({
                "contacts": [{"node_id": c.node_id_hex, "host": c.host, "port": c.port} for c in result],
                "iterations": stats.iterations, "rpc": stats.rpc_count,
                "duration": stats.duration,
            })
        elif command == "publish":
            if len(params) > 1:
                raise ValueError("publish [alias]")
            # Always publish the NodeID record, then optionally its alias.
            record, replicas = await self.node.publish_self()
            self.show({"key": record.dht_key().hex(), "replicas": replicas})
            if params:
                record, replicas = await self.node.publish_self(params[0].removeprefix("@"))
                self.show({"alias": record.alias, "key": record.dht_key().hex(), "replicas": replicas})
        elif command == "find":
            if len(params) != 1:
                raise ValueError("find NodeID|@alias")
            record = await self.node.get_record(record_key(params[0]))
            self.show(record.to_dict() if record else {"found": False})
        elif command == "send":
            if len(params) < 2:
                raise ValueError('send NodeID|@alias "текст"')
            pool = await self._pool_for(params[0])
            ack = await pool.send_message(encode_app_text(" ".join(params[1:])))
            if ack != b"ok":
                raise RuntimeError("Получатель отклонил сообщение")
            self.show({"delivered": True, **pool.last_delivery})
        elif command == "send-file":
            if len(params) != 2:
                raise ValueError("send-file NodeID|@alias PATH")
            pool = await self._pool_for(params[0])
            meta = await pool.send_file(params[1])
            self.show({"name": meta.name, "size": meta.size, "sha256": meta.sha256_hex})
        elif command == "inbox":
            if params:
                raise ValueError("inbox не принимает аргументы")
            self.show(self.node.get_inbox())
        elif command == "history":
            if len(params) > 1:
                raise ValueError("history [count]")
            count = int(params[0]) if params else 20
            if not 1 <= count <= 1000:
                raise ValueError("count должен быть в диапазоне 1..1000")
            path = Path(self.node._config.node.state_dir) / "messages.jsonl"
            from collections import deque
            if path.exists():
                with path.open(encoding="utf-8") as stream:
                    self.show([json.loads(row) for row in deque(stream, maxlen=count)])
            else:
                self.show([])
        elif command == "close":
            if len(params) != 1:
                raise ValueError("close NodeID|@alias")
            contact = await self.resolve(params[0]) if params[0].startswith("@") else None
            nid = contact.node_id if contact else parse_node_id(params[0])
            pool = self.pools.pop(nid, None)
            if pool:
                await pool.close()
            self.show({"closed": pool is not None})
        else:
            raise ValueError("Неизвестная команда; введите help")

        return True

    async def close(self):
        for pool in list(self.pools.values()):
            await pool.close()
        self.pools.clear()


async def run(args) -> None:
    config = load_config(args.config)
    if args.host is not None:
        config.node.host = args.host
    if args.port is not None:
        if not 0 <= args.port <= 65535:
            raise ValueError("Порт должен быть 0..65535")
        config.node.port = args.port
    if args.state_dir is not None:
        config.node.state_dir = args.state_dir
    logging.basicConfig(
        level=args.log_level or config.logging.level,
        format=config.logging.format,
    )
    node = Node(config)
    console = Console(node)
    try:
        await node.start()
        display_host = f"[{node.host}]" if ":" in node.host else node.host
        print(f"Контакт: {node.node_id.hex()}@{display_host}:{node.port}", flush=True)
        if args.bootstrap:
            await node.bootstrap([parse_contact(value) for value in args.bootstrap])
        print(HELP, flush=True)
        while True:
            try:
                line = await asyncio.to_thread(input, "overlay> ")
                if not await console.execute(line):
                    break
            except EOFError:
                break
            except Exception as exc:
                print(f"Ошибка: {exc}", flush=True)
    finally:
        await console.close()
        await node.stop()


def main() -> None:
    parser = argparse.ArgumentParser(description="Консоль узла Overlay")
    parser.add_argument("--config", default=None)
    parser.add_argument("--host")
    parser.add_argument("--port", type=int)
    parser.add_argument("--state-dir")
    parser.add_argument("--bootstrap", action="append", default=[])
    parser.add_argument("--log-level", choices=["DEBUG", "INFO", "WARNING", "ERROR"])
    args = parser.parse_args()
    try:
        asyncio.run(run(args))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()