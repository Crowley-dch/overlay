from __future__ import annotations

import math
import os
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any

import yaml

from overlay.identity.node_id import NODE_ID_LENGTH


@dataclass(slots=True)
class ProtocolConfig:
    version: int = 1
    max_frame_payload: int = 65536


@dataclass(slots=True)
class TransportConfig:
    connect_timeout: float = 5.0
    read_timeout: float = 10.0
    write_timeout: float = 5.0
    handshake_timeout: float = 5.0
    rpc_timeout: float = 5.0


@dataclass(slots=True)
class NodeConfig:
    host: str = "127.0.0.1"
    port: int = 9000
    state_dir: str = "data/node-0"


@dataclass(slots=True)
class DhtConfig:
    k: int = 4
    alpha: int = 3
    replication_factor: int = 3
    relay_strategy: str = "rating"
    node_id_bits: int = NODE_ID_LENGTH * 8
    refresh_interval: int = 60


@dataclass(slots=True)
class TtlConfig:
    record_ttl: int = 180
    republish_interval: int = 80
    max_record_size: int = 4096


@dataclass(slots=True)
class TunnelConfig:
    relay_count: int = 3
    max_hops: int = 8
    ttl: int = 300
    pool_size: int = 3
    ack_timeout: float = 30.0
    failure_threshold: int = 2
    relay_cooldown: float = 60.0


# Двойное hex-кодирование блока (приложение и туннель) увеличивает его в 4 раза.
CHUNK_SIZE = 12 * 1024
MAX_FILE_SIZE = 5 * 1024 * 1024
DEFAULT_TIMEOUT = 60.0


@dataclass(slots=True)
class FileConfig:
    max_file_size: int = MAX_FILE_SIZE
    chunk_size: int = CHUNK_SIZE
    transfer_timeout: float = DEFAULT_TIMEOUT


@dataclass(slots=True)
class BootstrapConfig:
    scheme: str = "star"
    n_nodes: int = 5


@dataclass(slots=True)
class LoggingConfig:
    level: str = "INFO"
    format: str = "%(asctime)s %(levelname)s %(name)s: %(message)s"


@dataclass(slots=True)
class Config:
    protocol: ProtocolConfig = field(default_factory=ProtocolConfig)
    transport: TransportConfig = field(default_factory=TransportConfig)
    node: NodeConfig = field(default_factory=NodeConfig)
    dht: DhtConfig = field(default_factory=DhtConfig)
    ttl: TtlConfig = field(default_factory=TtlConfig)
    tunnel: TunnelConfig = field(default_factory=TunnelConfig)
    files: FileConfig = field(default_factory=FileConfig)
    bootstrap: BootstrapConfig = field(default_factory=BootstrapConfig)
    logging: LoggingConfig = field(default_factory=LoggingConfig)

    def __post_init__(self) -> None:
        for section in ("protocol", "transport", "dht", "ttl", "tunnel", "files"):
            obj = getattr(self, section)
            for item in fields(obj):
                value = getattr(obj, item.name)
                if type(item.default) is int:
                    valid = type(value) is int and value > 0
                elif type(item.default) is float:
                    valid = type(value) in (float, int) and math.isfinite(value) and value > 0
                else:
                    continue
                if not valid:
                    raise ValueError(f"{section}.{item.name} должен быть положительным числом")
        if self.protocol.version > 255 or self.protocol.max_frame_payload > 65536:
            raise ValueError("Недопустимая версия или размер кадра")
        if self.dht.node_id_bits != NODE_ID_LENGTH * 8:
            raise ValueError("dht.node_id_bits должен соответствовать SHA-256")
        if self.dht.relay_strategy not in ("rating", "random"):
            raise ValueError("dht.relay_strategy должен быть rating или random")
        if self.ttl.republish_interval * 2 > self.ttl.record_ttl:
            raise ValueError("republish_interval не должен превышать половину record_ttl")
        if self.tunnel.relay_count < 2:
            raise ValueError("tunnel.relay_count должен быть не меньше двух")
        if self.tunnel.relay_count + 2 > self.tunnel.max_hops:
            raise ValueError("max_hops должен учитывать оба конца маршрута")
        if self.files.chunk_size > CHUNK_SIZE:
            raise ValueError("files.chunk_size превышает лимит кодека 12 КиБ")


def _merge_dataclass(cls, data: dict[str, Any] | None):
    if not data:
        return cls()
    known = {f.name for f in cls.__dataclass_fields__.values()}
    filtered = {k: v for k, v in data.items() if k in known}
    return cls(**filtered)


def load_config(path: str | os.PathLike | None = None) -> Config:
    if path is None:
        return Config()
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Конфиг не найден: {p}")
    with p.open("r", encoding="utf-8") as f:
        raw = yaml.safe_load(f) or {}
    return Config(
        protocol=_merge_dataclass(ProtocolConfig, raw.get("protocol")),
        transport=_merge_dataclass(TransportConfig, raw.get("transport")),
        node=_merge_dataclass(NodeConfig, raw.get("node")),
        dht=_merge_dataclass(DhtConfig, raw.get("dht")),
        ttl=_merge_dataclass(TtlConfig, raw.get("ttl")),
        tunnel=_merge_dataclass(TunnelConfig, raw.get("tunnel")),
        files=_merge_dataclass(FileConfig, raw.get("files")),
        bootstrap=_merge_dataclass(BootstrapConfig, raw.get("bootstrap")),
        logging=_merge_dataclass(LoggingConfig, raw.get("logging")),
    )