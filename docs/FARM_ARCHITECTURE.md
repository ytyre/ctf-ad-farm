# Архитектура фермы `ctf-ad-farm`

Адаптеры ACS в `farm/acs/`:
- `forcad.py` — ForcAD (`api/client/teams/`, `tasks/`, `attack_data/`, батчевая сдача `PUT /flags` с `X-Team-Token`).
- `hackerdom.py` — HackerDom/checksystem (`/api/info`, `/flag_ids`, `PUT /flags`).
- `volga.py` — VolgaCTF Final (`service/list`, `open_data`, `flag/submit`, декодер JWT-капсул).
- `static.py` — статические цели из `config/event.yaml` для локальной проверки и dry-run.

## 1. Задача

- В сети N команд с одинаковыми сервисами и уязвимостями.
- Каждый раунд ACS генерирует новые флаги. Ферма должна:
  1. как можно раньше обнаружить новый флаг у каждого соперника;
  2. **сразу** поставить его в очередь отправки;
  3. отправить в ACS с учётом лимитов и без дублей;
  4. работать непрерывно, не теряя проходы из-за медленной цели или ошибки плагина.

## 2. Поток данных

```text
                       ┌────────────────────────────────────────────┐
                       │ config/event.yaml + .env (ACS token)       │
                       └──────────────────┬─────────────────────────┘
                                          ▼
                                  create_adapter(cfg)
                     ┌────────────────────┴─────────────────────┐
                     ▼                                          ▼
         HackerDomAcs (flag_ids)                    VolgaAcs (open_data)
                     │                                          │
                     └──────────────┬───────────────────────────┘
                                    ▼
                 Dispatcher (service groups, 1 poller per service)
                                    │
                 TargetBinding {team_id, host, locators, ...}
                                    │
            ┌───────────────────────┼─────────────────────────┐
            ▼                       ▼                         ▼
      worker(team1)            worker(team2)            worker(team3)
      exploit(ctx,target)      ...                      ...
            │ ctx.emit(flag)     │                         │
            └────────────────────┴──────────┬──────────────┘
                                            ▼
                        Submitter.enqueue (sync, non-blocking)
                                            ▼
                      queue ──► rate limiter ──► ACS submit API
                                            ▼
                         team_state/submissions.jsonl + logs
```

## 3. Модули

| Файл | Ответственность |
|---|---|
| `farm/config.py` | `event.yaml`, `.env`, env overrides, dataclasses `EventConfig`, `TeamSpec`, `ServiceSpec`, `FarmTuning` |
| `farm/models.py` | `TeamRecord`, `ServiceRecord`, `TargetBinding`, `Target`, `SubmitOutcome`, `SubmitItem`, `PluginInfo` |
| `farm/flags.py` | `FlagExtractor` (regex patterns), `normalize_flag`, `looks_like_flag`, Volga capsule decoder |
| `farm/ratelimit.py` | `LeakyBucket` — равномерные разрешения на отправку |
| `farm/submitter.py` | очередь, дедупликация, batched/per-flag submit, ретраи, журнал, статистика |
| `farm/acs/base.py` | интерфейс адаптера |
| `farm/acs/hackerdom.py` | адаптер HackerDom/checksystem (`/api/info`, `/flag_ids`, `PUT /flags`) |
| `farm/acs/forcad.py` | адаптер ForcAD (`api/client/teams/`, `tasks/`, `attack_data/`, `PUT /flags`, ответ `{flag,msg}`) |
| `farm/acs/volga.py` | адаптер VolgaCTF Final (`service/list`, `open_data`, `flag/submit`) |
| `farm/acs/static.py` | без ACS: цели из конфига, только для dry-run/локальной практики |
| `farm/acs/__init__.py` | авто-детект (`detect_acs_kind`) и `create_adapter` |
| `farm/plugins.py` | загрузка `exploits/<slug>/exploit.py` и `manifest.yaml` |
| `farm/context.py` | `ExploitContext` (`emit`, `emit_text`, `http`, `cache`, `settings`, `log`) |
| `farm/dispatcher.py` | группировка сервисов, поллеры, воркеры, `run_once`, надзор, статус |
| `farm/discovery.py` | asyncio TCP-connect сканер LAN |
| `farm/lab.py` | локальное доказательство: запуск `seed_test.py`, вызов плагина, capture |
| `farm/findings.py` | JSONL + генерация `FINDINGS.md`, блокировка на запись |
| `farm/scaffold.py` | создание `services/<slug>/source`, `analyses/<slug>.md`, `exploits/<slug>/` из шаблонов |
| `farm/cli.py` | `python -m farm ...` (`doctor`, `detect`, `scan`, `scaffold`, `prove`, `findings`, `submit`, `farm`, `vm`) |
| `farm/vm.py` | VirtualBox helpers: `VBoxManage` discovery, VM/NIC/snapshot info, SSH banner wait |

## 4. Диспетчер и воркеры

- После `create_adapter` и `load_plugins` диспетчер сопоставляет каждый плагин
  с сервисом ACS:
  - по `manifest.acs_name` (регистронезависимо) или id;
  - либо по `services`-маппингу из `config/event.yaml` (`acs_id`, `acs_name`,
    `name`, `plugin`, `port`, `options`).
- Если плагин не сматчился с сервисом ACS — предупреждение, он пропускается.
  В статическом режиме сервис синтезируется из `acs_name`.
- На каждый сервис запускается один `_poll_loop`:
  - HackerDom: `GET /flag_ids?service_id=<id>` (нужен `X-Team-Token`);
  - Volga: `GET /api/open_data/v1` (кэш ≥0.75 с, ≤2 rps), разбивка по
    `service_id/team_id`, декодирование `open_data`.
  - При ошибке — экспоненциальный backoff до 10 с, затем продолжение.
- `_poll_loop` обновляет `runtime.bindings: dict[team_id, TargetBinding]`.
- `_supervise_workers` каждые ~0.1–1 с проверяет объединение команд из
  `adapter.list_teams()` и `bindings` и создаёт воркер на каждую тройку
  `(service, team_id, plugin)`.
- Воркер `_worker_loop`:
  - берёт `TargetBinding` из runtime; host = binding.host или team.host; если
    host нет — ждёт и не шумит;
  - если команда наша (`team_id == cfg.team_id` или host в `own_ips`, или
    `is_own`) — пропускает;
  - создаёт `Target(host, port, team_id, locators, ...)`;
  - вызывает `exploit(ctx, target)` в `asyncio.wait_for(... timeout_sec)`;
  - по завершении ждёт `max(0, cycle_delay_sec - elapsed)`;
  - любая ошибка/таймаут логируется, но воркер продолжает работу.
- Воркеры независимы: медленный/упавший target не блокирует остальные.
  Общий семафор `max_inflight` ограничивает число одновременных вызовов.

### Почему не «один общий цикл по всем целям»

Общий `gather` ждал бы самую медленную цель и терял бы время на каждом круге.
Здесь каждый target живёт своим темпом; новый флаг не ждёт остальных.
При этом ACS-поллеры общие на сервис, чтобы не дублировать запросы.

## 5. `Submitter` — «нашёл → сразу сдал»

- `ctx.emit(value)` вызывает `Submitter.enqueue` **синхронно** — только
  `normalize_flag` + `seen/pending` проверка + `queue.put_nowait`.
  Никаких `await` и сетевых вызовов внутри `exploit` после `emit`.
- Фоновая задача `_run` ждёт первый элемент очереди:
  - для HackerDom (`submit_mode="batch"`) забирает все уже готовые элементы
    (до `submit_batch_size`) и отправляет их **одним** `PUT /flags` — пакет
    формируется только из того, что уже лежит в очереди, без искусственного
    ожидания;
  - для Volga (`submit_mode="per_flag"`) каждый флаг — отдельный `POST
    /api/flag/v1/submit`.
- Перед запросом `LeakyBucket.acquire()` выдерживает равномерный интервал
  `1/rate_limit_rps` (первый запрос сразу). По умолчанию 8 rps — с запасом ниже
  лимита Volga 10 rps; для HackerDom это лимит на HTTP-пакет, не на флаг.
- Отправка выполняется конкурентно: до `submit_concurrency` (по умолчанию 8)
  HTTP-запросов могут лететь одновременно, а лимитер задаёт только частоту их
  старта. Поэтому медленный ответ ACS не блокирует очередь: следующий флаг
  уходит, как только для него наступил слот.
- Дедупликация:
  - `_seen` — все значения, которые уже приняты/отклонены/в очереди;
  - `_pending` — ожидают отправки/ретрая; `flush` ждёт, пока он опустеет.
  - одинаковые флаги от нескольких воркеров не создают дублей.
- Ретраи: `retryable` (сеть, 429, 5xx) → экспоненциальный backoff
  `retry_base_sec * 2^(attempts-1)` c потолком 5 с, до `retry_max`; терминальные
  ошибки (неверный/просроченный/свой/уже сданный флаг) не ретраятся.
- Журнал: `team_state/submissions.jsonl` — одна JSON-запись на переход
  (`accepted`/`rejected`/`dry-run`), с `flag`, `service`, `target`, `source`,
  `attempts`, `message`, `ts`. Файл содержит настоящие флаги — не цитировать.

## 6. Flag-форматы и нормализация

`farm/flags.py`:

- Встроенные regex (список можно расширять через `flags.patterns`):
  - `FLAG{...}`, `CTF{...}`, `NSKCTF{...}`, `VOLGACTF{...}`, `CTFCUP{...}` и др.;
  - `TEAM123_<alnum>`-стиль (встречался в A/D-раундах Кубка);
  - `32hex=` (Volga);
  - общий `word{token}`.
- `normalize_flag`: HTML-unescape, снятие обрамляющих кавычек, проверка
  длины/управляющих символов; если значение — капсула
  `VolgaCTF{header.payload.sig}`, декодирует payload и возвращает `flag` из
  него (подпись для чтения не проверяется — она доказывает происхождение ACS,
  а не нужна для извлечения).
- `ctx.emit(value)` принимает уже извлечённое значение и **не требует**
  совпадения с regex; `ctx.emit_text(text)` прогоняет regex-экстрактор.
  Поэтому нестандартный формат флага не потеряется, если плагин сам его
  распарсил. Добавлять формат в `flags.patterns` нужно только для `emit_text`.
- `FlagExtractor.extract` дедуплицирует и сохраняет порядок.

## 7. Локальное доказательство (`farm prove`)

```
python -m farm prove <slug> [--port P] [--flag TESTFLAG{...}]
```

1. Загружает плагин и конфиг (или минимальный конфиг, если event.yaml ещё нет).
2. Генерирует `TESTFLAG{<uuid>}` (или `--flag`).
3. Запускает `seed_test.py --flag ... --host ... --port ...` (subprocess, cwd =
   plugin dir). Скрипт кладёт синтетический флаг в локальный сервис.
4. Берёт локаторы из последней JSON-строки stdout (`{"locators": [...]}`) или
   из `manifest.lab.locators`.
5. Создаёт `CaptureSink` (принимает `ctx.emit`, но ничего не отправляет) и
   `ExploitContext`, вызывает `exploit(ctx, target)` с `--host/--port`.
6. PASS, если среди captured есть точный synthetic flag. Если флаг emitted до
   последующего исключения/таймаута — PASS с предупреждением.
7. Пишет запись в `team_state/proofs.jsonl` (synthetic flag, locators, результат).

`seed_test.py` — не часть продакшн-эксплойта; это фикстура для проверки. Он
запускается только локально и никогда не идёт на настоящий ACS.

## 8. Конфигурация (сокращённо)

Полный пример — `config/event.example.yaml`.

```yaml
team_id: "13"
own_ips: ["10.60.0.23"]
network_cidr: "10.60.0.0/24"
teams:
  - { id: "1", host: "10.60.0.11" }
  ...
acs:
  kind: auto        # hackerdom | volga | static | auto
  base_url: "http://10.60.0.254:8080"
  token: "${ACS_TOKEN}"
  verify_tls: true
flags:
  patterns: []      # дополнительно к встроенным
farm:
  cycle_delay_sec: 0.5
  poll_interval_sec: 0.75
  submit_rate_limit_rps: 8.0
  submit_concurrency: 8
  submit_batch_size: 32
  retry_max: 8
```

- `ACS_TOKEN` кладётся в `.env` (не в git).
- `team_id` — id НАШЕЙ команды в ACS (не номер по порядку VLAN/хоста).
- `own_ips` — наши адреса; любые target с таким host/ID пропускаются.
- `teams` — соответствие id → host. HackerDom подставляет host из `/flag_ids`,
  но `config.teams` полезен как fallback; Volga без него не работает.
- `port`: берётся из `manifest.port`, иначе из `services[].port` в config.
  `manifest.port` имеет приоритет в текущей реализации.
- `services[].options` + `manifest.options` → `ctx.settings`.
- В `farm` задаются тайминги/лимиты; можно переопределить `--log-level`.

## 9. Авто-детект ACS

`farm detect --url URL` последовательно пробует:

1. `GET /api/service/v1/list` — Volga-подобный ответ `[{id,name}]` → `volga`;
2. `GET /api/info` — объект с `teams` и `services` → `hackerdom`;
3. `GET /api/open_data/v1` — массив → `volga`.

Если ничего не подошло — нужен новый адаптер. Интерфейс: `list_teams`,
`list_services`, `fetch_bindings`, `submit_flags` (см. `farm/acs/base.py`).
Реализации `hackerdom.py` и `volga.py` — готовые образцы. Это единственное
место, требующее изменения ядра при самописном ACS; плагины сервисов
абстрагированы от типа платформы.

## 10. Производительность и узкие места

- HTTP-клиент `httpx.AsyncClient` один на ферму, `limits(max_connections=128,
  max_keepalive=64)` — keep-alive переиспользуется.
- Все воркеры асинхронные; синхронный плагин уходит в thread pool (`to_thread`).
- `cycle_delay_sec` по умолчанию 0.5 с; таймаут плагина 8 с; поллинг ACS 0.75 с.
- Поллинг Volga кэшируется (≥0.75 с), чтобы не превысить 2 rps даже при
  нескольких сервисах.
- Стоимость: 12 команд × S сервисов × (запросы эксплойта) за проход.
  Не делай внутри плагина тяжёлых/лишних запросов: один раз залогинься и
  переиспользуй сессию в `ctx.cache`.
- `Submitter` не ждёт заполнения батча: он берёт только уже готовые элементы.
  Для одного нового флага задержка = время сети до ACS, не «до конца раунда».

## 11. Тесты и проверка

Запуск проверок в `.venv`:

```powershell
.venv\Scripts\python -m pytest -q
.venv\Scripts\ruff check farm tests
.venv\Scripts\python -m farm doctor --config config\event.example.yaml
```

## 12. Телеметрия, Web Dashboard и управление в рантайме

- `farm/telemetry.py` — потокобезопасный `FarmTelemetry` с кольцевым буфером событий (флаги всегда маскируются как `flag#<sha256[:10]>`), бакетами по 10 секунд для графика throughput и матрицей `Service × Team` (флаги, задержки, статусы `ok`/`timeout`/`error`/`paused`).
- `farm/web.py` + `farm/static/index.html` — встроенный (`farm --ui`) и автономный (`farm ui --demo` / journal tail) FastAPI-сервер с SSE-стримом (`/api/events`), управлением плагинами (`POST /api/plugins/{name}/toggle`, `POST /api/plugins/{name}/reload`) и ручной отправкой (`POST /api/submit`). Интерфейс полностью автономный (без CDN).
- `farm/tui.py` — кроссплатформенный Rich-монитор (`farm watch`) для терминала.
- `Dispatcher` поддерживает горячую перезагрузку (`reload_plugin`) и паузу/возобновление (`set_plugin_paused`) любого плагина без остановки фермы.

### Известные ограничения

- `farm scan` сканирует только IPv4 TCP connect; для UDP/OS fingerprint используйте `nmap`.
- Для VolgaCTF нет API team→host: сопоставление только через `config.teams`.
- Журнал `team_state/submissions.jsonl` — append-only JSONL без ротации.
- `Submitter` считает `seen` по точному значению строки; при нестандартном регистре нормализуйте значение в плагине до `ctx.emit`.
