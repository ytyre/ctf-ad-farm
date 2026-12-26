# ctf-ad-farm

Асинхронная ферма флагов для соревнований **Attack-Defense CTF** с живым веб-дашбордом, Rich TUI и управлением плагинами без перезапуска.

![ctf-ad-farm Web Dashboard](docs/dashboard.png)

## Возможности

- **Живой HEX Web Dashboard** (`farm/web.py`, `farm/static/index.html`) — 100% автономный (без CDN, работает в закрытой CTF-сети):
  - **Переключение языка `RU / EN`** (по умолчанию русский, сохраняется в `localStorage`) и **Светлая / Тёмная тема**;
  - **Редактор скриптов (Script Studio)**: создание и правка плагинов прямо в браузере, проверка синтаксиса Python, `Сохранить и перезагрузить` (`Hot-Reload`) и **`Тест (без сдачи)`** по выбранной команде с выводом `stdout`/`stderr` и задержки;
  - **Универсальный раннер внешних скриптов** (`kind: script` в `manifest.yaml`): поддержка standalone-скриптов Python / Bash / бинарников с потоковым парсингом флагов из `stdout`;
  - **Таймер раунда (`farm.round_sec`)**, индикатор здоровья ACS (`ACS OK / ERR`) и процент живых целей (`ЦЕЛИ UP %`);
  - **KPI-метрики**, график пропускной способности (SVG stacked bars, интервалы по 10 с) и **интерактивная матрица `сервис × команда`** (клик по ячейке фильтрует журнал);
  - **Журнал ошибок плагина** (клик по `ош: N`) и **экспорт `JSON` / `CSV`** (`/api/export?format=json|csv`);
  - Лента отправок с фильтрами, маскированием флагов (`flag#<sha256>`) и ручной сдачей.
- **Кроссплатформенный Rich TUI** (`farm/tui.py`) — `python -m farm watch` для мониторинга `submissions.jsonl` прямо в терминале.
- **Мульти-ACS из коробки** (`farm/acs/`):
  - **ForcAD** (`api/client/teams/`, `tasks/`, `attack_data/`, батчевая сдача `PUT /flags` с `X-Team-Token`);
  - **HackerDom / checksystem** (`/api/info`, `/flag_ids`, `PUT /flags`);
  - **VolgaCTF Final** (`api/service/v1/list`, `api/open_data/v1`, `flag/submit`, декодер JWT-капсул);
  - **Static** — цели из `config/event.yaml` для локальной отладки и dry-run.
- **Быстрый асинхронный диспетчер** (`farm/dispatcher.py`): один поллер на сервис, отдельные воркеры на каждую команду, общий семафор `max_inflight`, автоматический пропуск своей команды (`team_id` / `own_ips`).
- **Мгновенный Submitter** (`farm/submitter.py`): `ctx.emit(flag)` синхронный и неблокирующий; дедупликация, `LeakyBucket` rate-limiter, конкурентные батчи, экспоненциальные ретраи и журнал `team_state/submissions.jsonl`.
- **Распознавание флагов** (`farm/flags.py`): встроенные regex (ForcAD `[A-Z][A-Z0-9]{30}=`, `FLAG{...}`, `CTF{...}`, `32hex=`), декодер капсул VolgaCTF, HTML-unescape и кастомные паттерны.
- **Плагины и локальное доказательство**: `scaffold` + `prove` для проверки эксплойта синтетическим флагом до запуска на бою.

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

### 2. Демо-режим дашборда (посмотреть UI за 1 команду)

```powershell
.\ctf.cmd ui --demo --host 127.0.0.1 --port 8765
```

Откройте **http://127.0.0.1:8765** в браузере.

### 3. Настройка под игру

```powershell
copy config\event.example.yaml config\event.yaml
copy .env.example .env
```

- В `.env` укажите `ACS_TOKEN=<токен команды>`.
- В `config/event.yaml` заполните `team_id`, `own_ips`, `acs.base_url`.
- При необходимости прокси задаётся через `CTF_PROXY` (например, `socks5h://127.0.0.1:10808`).

### 4. Проверка и запуск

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

# Боевой режим со встроенным веб-дашбордом
.\ctf.cmd farm --config config\event.yaml --ui --ui-port 8765

# Или терминальный монитор по журналу
.\ctf.cmd watch
```

На Linux / macOS используйте `./ctf.sh` вместо `.\ctf.cmd` (или `python -m farm ...`).

## Контракт плагина

Команда `scaffold <slug>` создаёт `exploits/<slug>/` из шаблона `exploits/_template/`:

- `manifest.yaml` — имя сервиса в ACS, порт, таймаут, `cycle_delay_sec`, настройки `lab`;
- `exploit.py` — точка входа `async def exploit(ctx, target)`;
- `seed_test.py` — локальный скрипт для `farm prove` (принимает `--flag/--host/--port`, печатает JSON `{"locators": [...]}` последней строкой stdout).

```python
async def exploit(ctx, target):
    for loc in target.locators or []:
        resp = await ctx.http.get(f"{target.base_url}/api/items/{loc}")
        if resp.status_code == 200:
            ctx.emit_text(resp.text)
```

Доступно в `ctx`: `ctx.http` (`httpx.AsyncClient`), `ctx.emit(flag)`, `ctx.emit_text(text)`, `ctx.cache`, `ctx.settings`, `ctx.log`.

## Основные команды CLI

| Команда | Описание |
|---|---|
| `doctor` | Проверка Python-зависимостей, конфига и плагинов |
| `detect --url URL` | Автоопределение ACS и список сервисов/команд |
| `scan --cidr CIDR` | Асинхронный TCP-сканер портов |
| `scaffold <slug>` | Создание шаблонов плагина и анализа сервиса |
| `prove <slug>` | Локальная проверка плагина синтетическим флагом |
| `submit <flag...>` | Ручная отправка флагов через настроенный ACS |
| `findings add/list/update/rebuild` | Ведение общего реестра находок |
| `farm [--ui] [--once] [--dry-run]` | Запуск непрерывной фермы (с опциональным Web UI) |
| `ui [--demo] [--port 8765]` | Автономный Web Dashboard (по журналу или в демо-режиме) |
| `watch [--once]` | Кроссплатформенный Rich TUI-монитор |
| `vm list/doctor/show/snapshot/net/...` | Управление VirtualBox VM |

## Структура проекта

```text
farm/                  # Ядро фермы (CLI, диспетчер, submitter, флаги, плагины, ACS)
  acs/                 # Адаптеры: forcad, hackerdom, volga, static
  static/index.html    # Автономный Web Dashboard (SSE + SVG + heatmap)
  telemetry.py         # Потокобезопасная телеметрия и маскирование флагов
  web.py               # FastAPI-сервер дашборда и DemoSimulator
  tui.py               # Rich-монитор для терминала
exploits/_template/    # Шаблон плагина сервиса
analyses/_TEMPLATE.md  # Шаблон разбора сервиса
config/
  event.example.yaml   # Шаблон конфигурации события
scripts/
  bootstrap.ps1 / .sh  # Создание venv и установка зависимостей
  watch_farm.ps1       # PowerShell-монитор
docs/
  FARM_ARCHITECTURE.md # Подробное описание архитектуры
  dashboard.png        # Скриншот веб-дашборда
tests/                 # Юнит-тесты ядра, телеметрии, API и TUI
```

## Разработка и тесты

```powershell
.venv\Scripts\ruff check farm tests
.venv\Scripts\python -m pytest -q
```

## Ответственное использование

Инструмент предназначен исключительно для авторизованного участия в соревнованиях CTF и тестирования собственных лабораторных стендов.
