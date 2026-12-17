# Overlay — защищённая оверлейная P2P-сеть

Курсовая работа. Тема: «Защищённая оверлейная сеть передачи данных на основе пиринговых протоколов». Уровень — продвинутый.

Проект — воспроизводимый программный прототип узла децентрализованной оверлейной сети поверх TCP/IP. Не промышленная система. Оцениваются корректность сетевых и криптографических механизмов, архитектурная обоснованность, качество испытаний и способность интерпретировать результаты.

## Требования

- Python 3.11+
- Linux
- Docker и Docker Compose (для развёртывания сети из `N` узлов, этап 6+)

## Установка

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```
## Запуск тестов 
```bash
pytest -v
pytest tests/test_frame.py -v
pytest tests/test_connection.py -v
pytest tests/test_rpc.py -v
pytest tests/test_identity.py -v
pytest tests/test_xor.py -v
pytest tests/test_kbucket.py -v
pytest tests/test_routing.py -v
pytest tests/test_manager.py -v
pytest tests/test_record.py -v
pytest tests/test_store.py -v
pytest tests/test_store_integration.py -v
pytest tests/test_maintenance.py -v
pytest tests/test_hkdf.py -v
pytest tests/test_aead.py -v
pytest tests/test_handshake.py -v
pytest tests/test_secure.py -v
pytest tests/test_tunnel.py -v
```

## Проверка Ping/Pong 
### терминал 1 
```bash
python scripts/ping_server.py
```
### терминал 2
```bash
python scripts/ping_client.py
```
Сервер отвечает PONG на каждый PING. Клиент шлёт 5 пингов и печатает ответы. Завершение — Ctrl+C.

Дополнительно есть минимальный smoke-тест, который поднимает сервер на случайном порту и проверяет один обмен:
```bash
python scripts/smoke_ping.py
```

## Проверка bootstrap-схем
Запуск сети из 10 узлов по схеме star:
```bash 
python scripts/run_bootstrap.py configs/star.yaml 10
```
По схеме ring:
```bash 
python scripts/run_bootstrap.py configs/ring.yaml 10
```
Обе схемы отличаются только полем bootstrap.scheme. Результаты сохраняются в data/runs/bootstrap-<scheme>-<timestamp>/:
- manifest.json — параметры прогона, node_ids, launch_order;
- routing.json — снимок k-bucket каждого узла (buckets_info);
- convergence.json — два раунда контрольных lookup с iterations, rpc_count, timeouts, duration;
- node-XX/identity.pem — приватные ключи (не коммитятся).

Ожидаемый вывод в конце:
```text
Схема: star, узлов: 10
Успешных lookup в последнем раунде: 100.0%
Среднее число контактов в таблице: 8.1
```
## Проверка защищённой сессии и туннелей
Защищённая сессия между двумя узлами проверяется автоматически в tests/test_secure.py:

```bash
pytest tests/test_secure.py -v
```
Туннели проверяются в tests/test_tunnel.py:
```bash
pytest tests/test_tunnel.py -v
```
## Конфигурация

Полный пример настроек узла приведён в [configs/default.yaml](configs/default.yaml).
Для сетевых прогонов используются [star](configs/star.yaml), [ring](configs/ring.yaml),
[tree](configs/tree.yaml) и [multi-seed](configs/multi_seed.yaml). Изменить схему
можно через `bootstrap.scheme`. Пропущенные параметры получают значения из
[config.py](src/overlay/config.py).

Все интервалы и тайм-ауты заданы в секундах, размеры данных в байтах.

| Раздел | Что настраивается |
|---|---|
| `protocol` | Версия внешнего TCP-кадра и предел его payload до 65 536 байт |
| `transport` | Подключение, чтение целого кадра, запись, весь handshake и ожидание RPC |
| `node` | Адрес, порт и каталог состояния |
| `dht` | Размер k-bucket, параллелизм, репликация, выбор ретрансляторов. Для SHA-256 допустим только `node_id_bits: 256` |
| `ttl` | Срок жизни записи, интервал переопубликования до половины TTL и лимит размера записи |
| `tunnel` | Число ретрансляторов, лимит узлов маршрута с обоими концами, TTL, ожидание ACK, порог последовательных отказов для рейтинга и срок исключения ретранслятора |
| `files` | Размер файла, размер блока и время очистки незавершённой передачи при отсутствии активности |

Для передачи файлов у отправителя и получателя задайте одинаковый `chunk_size`.
При стандартном лимите кадра используется блок до 12 КиБ с учётом двух слоёв
hex-кодирования. Если уменьшаете лимит кадра, уменьшите и размер блока.

Параметры `dht.refresh_interval` и `tunnel.pool_size` загружаются и проверяются.
Периодическое обновление DHT и автоматическое управление пулом туннелей
запланированы на следующий этап.

Проверка замечаний по конфигурации, импорту, транспорту и идентичности пира

```bash
python -c "from overlay.node import Node; from overlay.dht.lookup import IterativeLookup, LookupStats"
python -m pytest -q tests/test_config.py tests/test_connection.py tests/test_secure.py tests/test_node.py tests/test_lookup.py
```

## Структура 
```text
overlay/
├── ARCHITECTURE.md          архитектура и границы этапов
├── PROTOCOL.md              спецификация кадра и типов
├── TRACEABILITY.md          матрица требование-код-тест-данные
├── USERGUIDE.md             руководство пользователя
├── configs/
│   ├── star.yaml
│   ├── ring.yaml
│   ├── tree.yaml
│   ├── multi_seed.yaml
│   └── default.yaml
├── data/                    состояние и результаты (не коммитится)
├── scripts/
│   ├── ping_server.py / ping_client.py / smoke_ping.py
│   ├── run_bootstrap.py
│   ├── run_scale.py
│   ├── compare_relay_strategies.py
│   └── analyze.py
├── src/overlay/
│   ├── config.py
│   ├── node.py              объединяет identity, DHT, store, tunnel
│   ├── transport/
│   │   ├── frame.py         24-байтовый заголовок, FrameBuffer
│   │   ├── connection.py    асинхронное соединение
│   │   ├── server.py        приём соединений
│   │   ├── rpc.py           корреляция request_id
│   │   ├── secure.py        SecureConnection
│   │   └── types.py         TransportLike
│   ├── identity/
│   │   ├── node_id.py       SHA-256(canonical_encode(pubkey))
│   │   ├── keypair.py       Ed25519
│   │   └── store.py         load_or_create с правами 0600
│   ├── crypto/
│   │   ├── hkdf.py          HKDF-SHA-256, направленные ключи
│   │   ├── aead.py          AES-GCM и ChaCha20-Poly1305, replay
│   │   └── handshake.py     hello / hello_ack / finish
│   ├── dht/
│   │   ├── xor.py / contact.py / kbucket.py / routing.py
│   │   ├── manager.py       ContactManager + ping_fn
│   │   ├── lookup.py        итеративный ALPHA=3
│   │   ├── wire.py          JSON-сериализация
│   │   ├── record.py        NodeRecord с подписью
│   │   └── store.py         RecordStore с TTL и rollback
│   ├── tunnel/
│   │   ├── state.py / route.py / wire.py
│   │   ├── secure.py        SecureTunnel E2E
│   │   └── relay_profile.py EMA успешности и задержки
│   ├── app/
│   │   └── file.py          передача файлов
│   ├── bootstrap.py         star / ring / tree / multi-seed
│   └── metrics/
│       └── writer.py
└── tests/                   тесты проекта
```