# ctf-ad-farm

Асинхронная ферма флагов для соревнований **Attack-Defense CTF**.

Чистое ядро без привязки к конкретной игре: независимые воркеры по каждой паре `(сервис, команда)`, неблокирующая отправка флагов сразу после обнаружения, дедупликация, rate-limiting и поддержка популярных ACS.

## Возможности

- **Мульти-ACS из коробки** (`farm/acs/`):
  - **ForcAD** (`api/client/teams/`, `tasks/`, `attack_data/`, батчевая сдача `PUT /flags` с `X-Team-Token`);
  - **HackerDom / checksystem** (`/api/info`, `/flag_ids`, `PUT /flags`);
  - **VolgaCTF Final** (`api/service/v1/list`, `api/open_data/v1`, `flag/submit`, декодер JWT-капсул);
  - **Static** — цели из `config/event.yaml` для локальной отладки и dry-run.
  - Автоопределение платформы командой `detect` (или `acs.kind: auto`).
- **Быстрый асинхронный диспетчер** (`farm/dispatcher.py`): один поллер на сервис, отдельные воркеры на каждую команду, общий семафор `max_inflight`, автоматический пропуск своей команды (`team_id` / `own_ips`).
- **Мгновенный Submitter** (`farm/submitter.py`): `ctx.emit(flag)` работает синхронно и без блокировок; дедупликация, `LeakyBucket` rate-limiter, конкурентная отправка, батчи и экспоненциальные ретраи с журналом `team_state/submissions.jsonl`.
- **Распознавание флагов** (`farm/flags.py`): встроенные regex (ForcAD `[A-Z][A-Z0-9]{30}=`, `FLAG{...}`, `CTF{...}`, `32hex=`, etc.), декодер капсул VolgaCTF, HTML-unescape и поддержка пользовательских паттернов.
- **Простая система плагинов** (`exploits/<slug>/`): генерация шаблонов через `scaffold` и локальное доказательство эксплойта через `prove`.
- **Дополнительные утилиты**:
  - `scan` — асинхронный TCP-сканер портов;
  - `findings` — общий реестр уязвимостей (JSONL + автогенерация `FINDINGS.md`);
  - `vm` — помощники для работы с VirtualBox (`VBoxManage`);
  - `scripts/watch_farm.ps1` — консольный монитор принятых флагов (без вывода самих значений).

## Быстрый старт

### 1. Установка

Windows (PowerShell):

```powershell
.\scripts\bootstrap.ps1
```

Linux / macOS:

```bash
./scripts/bootstrap.sh
```

### 2. Настройка

Скопируйте шаблоны конфига и переменных окружения:

```powershell
copy config\event.example.yaml config\event.yaml
copy .env.example .env
```

- В `.env` укажите `ACS_TOKEN=<токен команды>`.
- В `config/event.yaml` заполните `team_id`, `own_ips`, `acs.base_url` (и при необходимости `teams` / `services`).
- Поддерживается прокси через переменную окружения `CTF_PROXY` (например, `socks5h://127.0.0.1:10808`).

### 3. Проверка и запуск

```powershell
# Проверить зависимости, конфиг и плагины
.\ctf.cmd doctor

# Автоопределить ACS и вывести команды/сервисы
.\ctf.cmd detect --url http://10.10.0.2:8080

# Создать шаблон плагина для сервиса
.\ctf.cmd scaffold my-service --acs-name my-service --port 8080

# Проверить эксплойт на локальной копии сервиса
.\ctf.cmd prove my-service --port 8080

# Пробный проход без отправки флагов
.\ctf.cmd farm --config config\event.yaml --dry-run --once

# Боевой непрерывный режим
.\ctf.cmd farm --config config\event.yaml
```

На Linux / macOS используйте `./ctf.sh` вместо `.\ctf.cmd` (или `python -m farm ...`).

## Контракт плагина

Команда `scaffold <slug>` создаёт `exploits/<slug>/` из шаблона `exploits/_template/`:

- `manifest.yaml` — имя сервиса в ACS, порт, таймаут, `cycle_delay_sec`, настройки `lab`;
- `exploit.py` — точка входа `async def exploit(ctx, target)`;
- `seed_test.py` — локальный скрипт для `farm prove` (принимает `--flag/--host/--port`, печатает JSON `{"locators": [...]}` последней строкой stdout).

Минимальный пример `exploit.py`:

```python
async def exploit(ctx, target):
    for loc in target.locators or []:
        resp = await ctx.http.get(f"{target.base_url}/api/items/{loc}")
        if resp.status_code == 200:
            ctx.emit_text(resp.text)
```

Доступно в `ctx`: `ctx.http` (`httpx.AsyncClient`), `ctx.emit(flag)`, `ctx.emit_text(text)`, `ctx.cache` (dict), `ctx.settings` (dict), `ctx.log`.

## Основные команды CLI

| Команда | Описание |
|---|---|
| `doctor` | Проверка Python-зависимостей, конфига и плагинов |
| `detect --url URL` | Автоопределение ACS и список сервисов/команд |
| `scan --cidr CIDR` | Асинхронный TCP-сканер портов |
| `scaffold <slug>` | Создание шаблонов плагина и анализа сервиса |
| `prove <slug>` | Локальная проверка плагина синтетическим флагом |
| `submit <flag...>` | Ручная отправка флагов через настроенный ACS |
| `findings add/list/update/rebuild` | Ведение общего списка находок |
| `farm [--once] [--dry-run]` | Запуск непрерывной фермы флагов |
| `vm list/doctor/show/snapshot/net/...` | Управление VirtualBox VM |

## Структура проекта

```text
farm/                  # Ядро фермы (CLI, диспетчер, submitter, флаги, плагины, ACS)
  acs/                 # Адаптеры: forcad, hackerdom, volga, static
exploits/_template/    # Шаблон плагина сервиса (manifest, exploit, seed_test)
analyses/_TEMPLATE.md  # Шаблон разбора сервиса
config/
  event.example.yaml   # Шаблон конфигурации события
scripts/
  bootstrap.ps1 / .sh  # Создание venv и установка зависимостей
  watch_farm.ps1       # Мониторинг прогресса в терминале
docs/
  FARM_ARCHITECTURE.md # Подробное описание архитектуры
tests/                 # Юнит-тесты ядра
ctf.cmd / ctf.sh       # Обёртки запуска python -m farm
.env.example           # Шаблон переменных окружения
```

## Разработка и тесты

```powershell
.venv\Scripts\ruff check farm tests
.venv\Scripts\python -m pytest -q
```

## Ответственное использование

Инструмент предназначен исключительно для авторизованного участия в соревнованиях CTF и тестирования собственных лабораторных стендов.
