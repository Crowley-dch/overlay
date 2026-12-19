# Overlay — защищённая оверлейная P2P-сеть

Курсовая работа. Тема: «Защищённая оверлейная сеть передачи данных на основе пиринговых протоколов». Уровень — продвинутый.

Проект — воспроизводимый программный прототип узла децентрализованной оверлейной сети поверх TCP/IP. Не промышленная система. Оцениваются корректность сетевых и криптографических механизмов, архитектурная обоснованность, качество испытаний и способность интерпретировать результаты.

## Требования

- Python 3.11+
- Linux
- Отдельные процессы/асинхронный лабораторный стенд; Docker не обязателен.
- iproute2, util-linux, nftables и tcpdump для дополнительных Linux-сценариев.

## Установка

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```
## Основная приёмочная последовательность

Из корня проекта после установки:

```bash
python -m pytest -q
python scripts/run_scale.py configs/star.yaml -n 20 --seed 42
```

Сценарий запускает сеть, проверяет два контрольных раунда сходимости,
невырожденность DHT, lookup, STORE/FIND_VALUE при отказе хранителя,
отказ кандидата lookup и ретранслятора, доставку и работу без seed.
Сохраняет новую папку data/runs/scale-*. Для полной процедуры защиты
см. [DEFENSE.md](DEFENSE.md), [TRACEABILITY.md](TRACEABILITY.md),
[EXPERIMENTS.md](EXPERIMENTS.md), [RESULTS.md](RESULTS.md).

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

Параметр `dht.refresh_interval` управляет периодическим обновлением DHT.
Параметр `tunnel.pool_size` задаёт число заранее подготовленных
защищённых туннелей на одного получателя.

Проверка пула и переключения на резерв:

```bash
pytest tests/test_tunnel_pool.py -v
python scripts/run_pool.py configs/star.yaml -n 20 --trials 5 --seed 42
```

Сценарий сохраняет независимо от обычного `run_scale.py` исходные события
`pool_failures.jsonl`, снимки маршрутов и отдельные измерения обнаружения,
переключения и пополнения в `data/runs/pool-*/`.

Рабочие прикладные сообщения отправляются только через `open_secure_tunnel()`
и `SecureTunnel.send_message()`. История исходов передачи (без содержимого
и ключей) сохраняется в `<node.state_dir>/messages.jsonl`.

Проверка замечаний по конфигурации, импорту, транспорту и идентичности пира

```bash
python -c "from overlay.node import Node; from overlay.dht.lookup import IterativeLookup, LookupStats"
python -m pytest -q tests/test_config.py tests/test_connection.py tests/test_secure.py tests/test_node.py tests/test_lookup.py
```

## Консоль и выбор ретрансляторов

```bash
python -m overlay.cli --config configs/star.yaml --port 9101 --state-dir data/node-1 --log-level WARNING
python scripts/compare_relay_strategies.py configs/star.yaml -n 20 --trials 40 --seed 42
```

Консоль позволяет присоединиться к сети, публиковать подписанные записи,
разрешать получателя по NodeID или псевдониму, отправлять тексты и файлы
через пул туннелей и просматривать диагностические данные. Порядок запуска
нескольких независимых узлов описан в USERGUIDE.md. Эксперимент сравнивает
случайный выбор и рейтинг на одинаковых парах целей и сценариях остановки
узла, сохраняя события по каждой попытке.

## Эксперимент с сетевой деградацией

```bash
python scripts/run_netem.py configs/star.yaml -n 20 --seed 42
```

Linux-стенд на отдельном network namespace сравнивает baseline, задержку
и потери пакетов, измеряет lookup, защищённую доставку и файловый goodput.
Подготовка системы, безопасный режим проверки без netem и формат
результатов описаны в USERGUIDE.md.

## Ограниченная IP-достижимость

```bash
python scripts/run_underlay.py configs/star.yaml -n 20
```

В изолированном Linux network namespace временное правило nftables
ограничивает доступ к одному адресу лабораторного узла. Сценарий
проверяет TCP и аутентифицированный PING до, во время и после ограничения
и сохраняет правила, счётчики и результаты. См. USERGUIDE.md.

## Итоговая серия испытаний

```bash
python scripts/run_suite.py configs/star.yaml -n 20 --seed 42
```

Оркестратор запускает по пять независимых прогонов каждой из четырёх
bootstrap-схем с одинаковой базовой конфигурацией, сохраняет индекс
фактических результатов и проверяет достаточность объёма наблюдений.
Параметры, порядок выполнения и формат результатов — в USERGUIDE.md.

## Обработка результатов

```bash
python scripts/run_traffic.py configs/star.yaml -n 20 --seed 42
python scripts/analyze_suite.py --suite data/runs/suite-YYYYMMDD-HHMMSS
```

Анализатор выбирает прогоны только из указанного индекса серии,
формирует исходные наблюдения, описательную статистику и графики.
Опциональные аргументы для анализа пула, стратегий, netem, underlay
и протокольных накладных расходов описаны в USERGUIDE.md.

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
│   ├── run_pool.py
│   ├── run_netem.py
│   ├── run_underlay.py
│   ├── run_suite.py
│   ├── run_traffic.py
│   ├── analyze_suite.py
│   ├── run_capture.py
│   ├── run_scale.py
│   ├── compare_relay_strategies.py
│   └── analyze.py
├── src/overlay/
│   ├── config.py
│   ├── cli.py               интерактивная консоль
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
│   │   ├── pool.py          SecureTunnelPool
│   │   ├── secure.py        SecureTunnel E2E
│   │   └── relay_profile.py EMA успешности и задержки
│   ├── app/
│   │   └── file.py          передача файлов
│   ├── bootstrap.py         star / ring / tree / multi-seed
│   └── metrics/
│       └── writer.py
└── tests/                   тесты проекта
```