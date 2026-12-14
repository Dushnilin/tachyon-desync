# Tachyon Desync CLI — справочник командной строки

Документация описывает консольный интерфейс `tachyon-desync-cli` и `tachyon-desync` для автономной работы на Windows, Linux и macOS, диагностики маршрутов, управления адаптивной базой `AdaptiveBrain` и интеграции с системными службами.

---

## 1. Общие сведения

### 1.1. Бинарные файлы: `tachyon-desync-cli` и `tachyon-desync`

| Характеристика | `tachyon-desync-cli` | `tachyon-desync` |
| --- | --- | --- |
| Назначение | Автономный headless-клиент для серверов, скриптов и фоновых служб | Полный десктопный клиент (GUI + CLI) |
| Графические зависимости | Нет (собирается с `--no-default-features`, без X11 / Wayland / OpenGL) | `eframe` / `egui`, графическая подсистема ОС |
| Подсистема Windows | Нативная консольная (`console`) — корректная работа каналов `stdout`/`stderr` и кодов выхода | Графическая (`windows`), при CLI-аргументах подключается к родительской консоли |
| Запуск без аргументов | Печатает справку (`help`) и завершается с кодом `0` | Открывает графический интерфейс |
| Опции GUI | Не поддерживаются | `--minimized` / `--tray`, `--no-autostart` |

Оба бинарника используют единый парсер аргументов и поддерживают одинаковый набор CLI-команд.

### 1.2. Коды выхода

| Код | Значение |
| --- | --- |
| `0` | Команда выполнена успешно |
| `1` | Ошибка выполнения (сбой Control-IPC, ошибка ввода-вывода, невалидный чекпоинт, сбой сети) |
| `2` | Ошибка аргументов командной строки (неизвестный флаг, отсутствующий параметр, выход за допустимый диапазон) |

### 1.3. Каталоги конфигурации, файлы и переменные окружения

По умолчанию каталог данных определяется платформой и может быть переопределён флагом `--config <dir>`:

- **Windows**: `%LOCALAPPDATA%\TachyonDesync` (резервный путь: `%APPDATA%\TachyonDesync`)
- **Linux и macOS**: `~/.config/tachyon-desync`

Файлы в каталоге данных:

- `state.json` — конфигурация приложения (схема `v4`: режим перехвата, порт локального прокси, настройки DNS `UDP`/`DoT`/`DoH`, параметры сетевого стека `BBR`/`MTU`/`IPv6`, списки доменов и подсетей, правила процессов).
- `adaptive_cache.json` — энергонезависимая память `AdaptiveBrain` (`L1` домены, `L2` подсети `/24`, `L3` рейтинг рецептов, закреплённые рецепты, маски ограничений и состояние QUIC).
- `.control.json` — временный файл с портом loopback TCP и токеном аутентификации локального Control-IPC. Создаётся при запуске фонового движка и удаляется при штатном завершении.

Переменные окружения:

- `TACHYON_ADAPTIVE_CHECKPOINT_PATHS` — список путей к файлам чекпоинтов `AdaptiveBrain` (разделитель `;` на Windows, `:` на Linux/macOS) для автоматического поиска и восстановления при старте.

---

## 2. Состав готовых платформенных архивов CLI

Релизные архивы CLI содержат исполняемый файл, набор готовых скриптов управления, шаблоны системных служб и копию данной документации (`CLI.md`, `CLI.en.md`).

### 2.1. Windows (`tachyon-desync-cli-windows-amd64.zip`)

Скрипты расположены в корне архива (в репозитории — `scripts/cli/windows/`), используют кодировку UTF-8 (`chcp 65001`) и корректно обрабатывают пробелы в пути через `"%~dp0"`.

| Файл | Назначение |
| --- | --- |
| `tachyon-desync-cli.exe` | Консольный бинарник без GUI |
| `start-tun.bat` | Проверяет права Администратора (`net session`), при необходимости запрашивает UAC и запускает `run --mode tun %*` |
| `start-proxy.bat` | Запускает `run --mode system-proxy --port 7897 %*` без прав Администратора |
| `start-local-proxy.bat` | Запускает `run --mode local-proxy --port 7897 %*` без изменения системного прокси |
| `status.bat` | Выводит `status`, `flows` и `domains` |
| `diagnose-domain.bat` | Принимает домен аргументом `%~1` или запрашивает интерактивно, выполняет `diagnose` и `probe --sweep --192k --ttl` |
| `dns-bench.bat` | Запускает бенчмарк DNS и применяет оптимальный профиль (`dns bench --apply`) |
| `checkpoint-backup.bat` | Экспортирует SHA-256 чекпоинт в `adaptive_checkpoint.json` рядом со скриптом и показывает `checkpoint status` |
| `stop.bat` | Штатно завершает работающий процесс (`stop --exit`) |
| `README.txt` | Краткая памятка по скриптам и основным флагам |

### 2.2. Linux (`tachyon-desync-cli-linux-{amd64,arm64}.tar.gz`)

Скрипты расположены в корне архива (в репозитории — `scripts/cli/linux/`), используют `#!/usr/bin/env bash` и `set -euo pipefail`.

| Файл | Назначение |
| --- | --- |
| `tachyon-desync-cli` | Консольный бинарник без графических зависимостей |
| `start-tun.sh` | Проверяет `uid == 0` или наличие `CAP_NET_ADMIN` в `/proc/self/status`; при отсутствии прав выводит инструкцию `setcap`/`sudo`, иначе запускает `run --mode tun "$@"` |
| `start-proxy.sh` | Запускает `run --mode system-proxy --port 7897 "$@"` |
| `start-local-proxy.sh` | Запускает `run --mode local-proxy --port 7897 "$@"` |
| `status.sh` | Выводит `status`, `flows` и `domains` |
| `diagnose-domain.sh` | Запускает `diagnose` и `probe --sweep --192k --ttl` для указанного домена |
| `dns-bench.sh` | Выполняет `dns bench --apply` |
| `checkpoint-backup.sh` | Экспортирует SHA-256 чекпоинт в `adaptive_checkpoint.json` и выводит `checkpoint status` |
| `stop.sh` | Штатно завершает работающий процесс (`stop --exit`) |
| `tachyon-desync-cli.service` | Готовый юнит `systemd` с `AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW` и `Restart=on-failure` |
| `install-systemd.sh` | Устанавливает бинарник в `/usr/local/bin/tachyon-desync-cli`, назначает `setcap`, копирует юнит в `/etc/systemd/system/` и обновляет `systemd` |
| `README.txt` | Краткая памятка по установке и запуску |

### 2.3. macOS (`tachyon-desync-cli-macos-{arm64,amd64}.tar.gz`)

Скрипты расположены в корне архива (в репозитории — `scripts/cli/macos/`).

| Файл | Назначение |
| --- | --- |
| `tachyon-desync-cli` | Консольный бинарник без графических зависимостей |
| `start-tun.sh` | При запуске не от `root` перезапускается через `exec sudo` и запускает `run --mode tun "$@"` |
| `start-proxy.sh` | Запускает `run --mode system-proxy --port 7897 "$@"` |
| `start-local-proxy.sh` | Запускает `run --mode local-proxy --port 7897 "$@"` |
| `status.sh` | Выводит `status`, `flows` и `domains` |
| `diagnose-domain.sh` | Запускает `diagnose` и `probe --sweep --192k --ttl` для указанного домена |
| `dns-bench.sh` | Выполняет `dns bench --apply` |
| `checkpoint-backup.sh` | Экспортирует SHA-256 чекпоинт в `adaptive_checkpoint.json` и выводит `checkpoint status` |
| `stop.sh` | Штатно завершает работающий процесс (`stop --exit`) |
| `io.tachyon.desync.cli.plist` | Шаблон службы `launchd` (для `~/Library/LaunchAgents` или `/Library/LaunchDaemons`) |
| `README.txt` | Краткая памятка по запуску и `launchd` |

---

## 3. Справочник команд и флагов

Во всех командах, принимающих значения флагов, допускаются оба синтаксиса: `--flag value` и `--flag=value`. Формат вывода задаётся через `--json` или `-f <text|json>` / `--format <text|json>` (`txt` принимается как синоним `text`).

### 3.1. Запуск фонового движка

```bash
tachyon-desync-cli run [опции]
```

Алиасы команды запуска: `--headless`, `--cli`, `--run-core`.

| Флаг | Значение / диапазон | Описание |
| --- | --- | --- |
| `--mode <mode>` | `tun`, `system-proxy`, `local-proxy` | Переопределить режим перехвата трафика. Алиасы: `system_proxy`, `proxy`, `system` -> `system-proxy`; `local_proxy`, `local` -> `local-proxy` |
| `-p`, `--port <N>` | `1..65535` | Переопределить порт локального SOCKS5/HTTP-прокси (по умолчанию из `state.json`, обычно `7897`) |
| `--allow-lan` | флаг | Привязать локальный прокси к `0.0.0.0` вместо `127.0.0.1` |
| `--config <dir>` | путь к каталогу | Использовать отдельный каталог для `state.json`, `adaptive_cache.json` и `.control.json` |
| `--checkpoint <path>` | путь к файлу | Импортировать SHA-256 чекпоинт `AdaptiveBrain` перед запуском перехвата |
| `--checkpoint-if-empty` | флаг | Применять чекпоинт из `--checkpoint` только если локальный кэш `AdaptiveBrain` пуст |
| `--parent-pid <pid>` | целое число (`u32`) | Автоматически завершить процесс при выходе родительского процесса с указанным PID |
| `--no-autostart` | флаг | Запустить процесс и сервер Control-IPC без автоматического старта перехвата трафика |
| `-q`, `--quiet` | флаг | Подавить информационный консольный вывод (ошибки по-прежнему пишутся в `stderr`) |

Примеры:

```bash
# Системный перехват TUN с тихим выводом
tachyon-desync-cli run --mode tun --quiet

# Локальный прокси для LAN на порту 10808 с предзагрузкой чекпоинта при пустом кэше
tachyon-desync-cli run --mode local-proxy --port 10808 --allow-lan \
  --checkpoint ./adaptive_checkpoint.json --checkpoint-if-empty
```

Для графического бинарника `tachyon-desync` дополнительно доступны опции GUI:

- `--minimized`, `--tray` — запустить свёрнутым в системный трей;
- `--no-autostart` — открыть GUI без автоматического включения перехвата.

---

### 3.2. Диагностика и зонды

#### `probe <domain[:port]>`

Проверяет адаптивные рецепты десинхронизации пакетов против целевого узла (поддерживаются TLS 1.3, постквантовый ClientHello, TLS 1.2 и QUIC Initial). Аргумент `<domain[:port]>` автоматически очищает префиксы `https://` и `http://`, а также поддерживает IPv6 в формате `[addr]:port`.

| Флаг | Значение / диапазон | По умолчанию | Описание |
| --- | --- | --- | --- |
| `--ip <addr>` | IPv4 / IPv6 | DNS-резолв | Переопределить целевой IP-адрес без изменения SNI/Host |
| `-p`, `--port <N>` | `1..65535` | `443` | Порт назначения (перекрывает порт из `domain:port`) |
| `--sweep` | флаг | выкл. | Проверить набор приоритетных кандидатов `AdaptiveBrain` |
| `--all` | флаг | выкл. | Проверить все 42 адаптивных рецепта ядра |
| `--max-recipes <N>` | `1..42` | `12` | Ограничить число рецептов при `--sweep` (автоматически включает `--sweep`) |
| `--recipe <id>` | `0..41` | нет | Проверить один конкретный рецепт по его номеру |
| `--192k`, `--stream-192k` | флаг | выкл. | Включить проверку устойчивого потока объёмом более 192 КиБ после рукопожатия |
| `--verify-bytes <N>` | `4096..524288` | стандартный порог | Задать пользовательский порог подтверждения передачи данных в байтах |
| `--pq-hello` | флаг | выкл. | Использовать 2-пакетный постквантовый TLS 1.3 ClientHello |
| `--tls12` | флаг | выкл. | Выполнить зонд рукопожатия TLS 1.2 |
| `--quic` | флаг | выкл. | Выполнить зонд QUIC Initial по UDP |
| `--path <uri>` | строка | `/` | Пользовательский URI HTTP-запроса внутри TLS-зонда |
| `--method <verb>` | строка | `GET` | Пользовательский HTTP-метод (`GET`, `HEAD` и др.) |
| `--ttl` | флаг | выкл. | Дополнительно выполнить бинарную авто-калибровку TTL |
| `--timeout-ms <ms>` | миллисекунды | `2500` | Таймаут одной пробы |
| `--json`, `-f <text\|json>` | `text` \| `json` | `text` | Формат вывода |

Примеры:

```bash
# Базовый подбор с проверкой потока > 192 КиБ и калибровкой TTL
tachyon-desync-cli probe example.com --sweep --192k --ttl

# Проверка конкретного рецепта #35 с постквантовым ClientHello и выводом в JSON
tachyon-desync-cli probe example.com --recipe 35 --pq-hello --verify-bytes 65536 --json

# Полный перебор всех 42 рецептов на нестандартном порту с явным IP
tachyon-desync-cli probe example.com:8443 --ip 93.184.216.34 --all --timeout-ms 3000

# Проверка QUIC по UDP
tachyon-desync-cli probe example.com --quic
```

#### `diagnose <domain[:port]>`

Комплексная диагностика сетевого маршрута: проверяет TCP-соединение, прямое рукопожатие TLS 1.3 и TLS 1.2, контрольный SNI, соединение без SNI, QUIC UDP, определяет тип промежуточного сетевого узла, границу TTL, наличие поддельного TCP RST и формирует список рекомендованных рецептов.

| Флаг | Значение / диапазон | По умолчанию | Описание |
| --- | --- | --- | --- |
| `--ip <addr>` | IPv4 / IPv6 | DNS-резолв | Переопределить целевой IP-адрес |
| `-p`, `--port <N>` | `1..65535` | `443` | Порт назначения |
| `--timeout-ms <ms>` | миллисекунды | `3500` | Таймаут диагностических шагов |
| `--json`, `-f <text\|json>` | `text` \| `json` | `text` | Формат вывода |

```bash
tachyon-desync-cli diagnose example.com --timeout-ms 5000 --json
```

#### `ttl <domain[:port]>`

Калибровка рабочего значения TTL до промежуточного сетевого узла.

| Флаг | Значение / диапазон | По умолчанию | Описание |
| --- | --- | --- | --- |
| `--ip <addr>` | IPv4 / IPv6 | DNS-резолв | Переопределить целевой IP-адрес |
| `-p`, `--port <N>` | `1..65535` | `443` | Порт назначения |
| `--binary` | флаг | выкл. | Использовать бинарный поиск вместо линейного перебора |
| `--timeout-ms <ms>` | миллисекунды | `2200` | Таймаут пробы на шаг |
| `--json`, `-f <text\|json>` | `text` \| `json` | `text` | Формат вывода |

```bash
tachyon-desync-cli ttl example.com --binary
```

#### `recipes` (алиас: `--check-upstream`)

Выводит полный перечень из 42 синхронизированных адаптивных рецептов ядра (номер, кодовое имя, описание).

- Флаги: `--json`, `-f <text|json>`.

```bash
tachyon-desync-cli recipes --json
```

#### `doctor`

Формирует диагностический отчёт об окружении: версия, привилегии, состояние драйвера/TUN, настройки DNS, списки, состояние `AdaptiveBrain` и Control-IPC. Если фоновый процесс запущен, запрашивает живой отчёт по Control-IPC; иначе собирает оффлайн-отчёт локально.

- Флаги: `--json`, `-f <text|json>`, `--config <dir>`.

```bash
tachyon-desync-cli doctor
```

---

### 3.3. Управление базой `AdaptiveBrain` и чекпоинтами

Все команды данного раздела поддерживают **двойной режим работы**: при активном фоновом движке изменения отправляются через локальный Control-IPC и применяются немедленно в памяти; если движок остановлен, CLI автоматически переходит в **оффлайн-режим** и обновляет `adaptive_cache.json` напрямую.

Общие флаги для всех команд раздела (кроме `checkpoint export`, который принимает только `--config`):
- `--json`, `-f <text|json>` — машиночитаемый вывод;
- `--config <dir>` — альтернативный каталог данных.

| Команда | Описание |
| --- | --- |
| `domains` | Таблица обученных доменов в `AdaptiveBrain` (хост, рецепт, подтверждение 32 КиБ, число отказов, число ограничений, уровень, название рецепта) |
| `pin <domain> <0..41>` | Жёстко закрепить указанный рецепт (`0..41`) за доменом |
| `unpin <domain>` | Снять закрепление рецепта с домена и вернуть его в адаптивный подбор |
| `unban <domain>` | Снять битовую маску отбракованных рецептов для домена |
| `relearn <domain>` | Удалить запись домена из `AdaptiveBrain` для повторного обучения с нуля |
| `reset-brain` | Полностью очистить кэш `AdaptiveBrain` (`adaptive_cache.json`) |
| `quic-reset [domain]` | Сбросить состояние отказов QUIC для конкретного домена или для всех доменов (если аргумент не указан) |
| `checkpoint export <path>` | Экспортировать текущую память `AdaptiveBrain` в JSON-файл с контрольной суммой SHA-256 |
| `checkpoint import <path> [--if-empty]` | Проверить целостность SHA-256 и импортировать чекпоинт. С флагом `--if-empty` импорт выполняется только при пустом локальном кэше |
| `checkpoint status` | Показать версию схемы чекпоинта, ревизию памяти `AdaptiveBrain` и статус последнего автовосстановления |

Примеры:

```bash
tachyon-desync-cli domains
tachyon-desync-cli pin example.com 35
tachyon-desync-cli unpin example.com
tachyon-desync-cli unban example.com
tachyon-desync-cli relearn example.com
tachyon-desync-cli quic-reset example.com
tachyon-desync-cli reset-brain

tachyon-desync-cli checkpoint export ./backup_cp.json
tachyon-desync-cli checkpoint import ./backup_cp.json --if-empty --json
tachyon-desync-cli checkpoint status
```

---

### 3.4. Управление процессом, списками, DNS и конфигурацией

#### Управление работающим процессом (требуется запущенный движок и Control-IPC)

Общие флаги: `--json`, `-f <text|json>`, `--config <dir>`.

| Команда | Дополнительные флаги | Описание |
| --- | --- | --- |
| `status` | — | Состояние движка: активен/остановлен, режим и порт, время работы, счётчики соединений, трафик TX/RX, активный DNS, число обученных доменов |
| `flows` | — | Таблица активных и недавних сетевых потоков (ID, протокол, приложение, хост, адрес назначения, действие, TX/RX, состояние) |
| `logs` | `--limit <N>` (по умолчанию `50`) | Последние `N` записей внутреннего журнала событий |
| `start` | — | Включить перехват трафика у запущенного процесса |
| `toggle` | — | Переключить состояние перехвата (вкл./выкл.) |
| `stop` | `--exit` | Остановить перехват трафика; с флагом `--exit` — штатно завершить сам фоновый процесс |
| `reload` | — | Перезагрузить списки доменов и пересобрать правила десинхронизации без перезапуска процесса |

#### Списки доменов (Control-IPC + оффлайн-режим)

| Команда | Флаги | Описание |
| --- | --- | --- |
| `lists` | `--json`, `-f <text\|json>`, `--config <dir>` | Показать настроенные группы доменов, их статус, назначенную стратегию и количество записей |
| `lists sync` | `--json`, `-f <text\|json>`, `--config <dir>` | Синхронизировать списки доменов (`.trs`) из настроенных источников |

#### DNS-подсистема

| Команда | Флаги | Описание |
| --- | --- | --- |
| `dns bench` | `--apply`, `--json` | Провести бенчмарк доступных серверов DNS (`UDP` / `DoT` / `DoH`) с оценкой задержки и потерь. С `--apply` автоматически применяет рекомендованную конфигурацию (через Control-IPC или напрямую в `state.json`) |
| `dns speed [domains...]` | `--json` | Многодоменный тест задержки текущих DNS-серверов (`min` / `median` / `avg` / `max`). При передаче доменов аргументами тестирует их вместо списка по умолчанию |
| `dns flush` | — | Очистить локальный кэш DNS (и уведомить работающий процесс через Control-IPC) |

#### Экспорт и импорт конфигурации (`state.json`)

| Команда | Флаги | Описание |
| --- | --- | --- |
| `config export <path>` | `--config <dir>` | Экспортировать текущий `state.json` в указанный файл |
| `config import <path>` | `--config <dir>` | Проверить JSON-схему и импортировать файл в `state.json` |

#### Служебные команды

| Команда | Алиасы | Флаги | Описание |
| --- | --- | --- | --- |
| `version` | `-V`, `--version` | `--json`, `-f <text\|json>` | Вывести имя бинарника, версию, наличие GUI-фичи и количество рецептов |
| `help` | `-h`, `--help` | — | Вывести встроенную справку |

---

## 4. Практические сценарии и автоматизация

### 4.1. Windows: запуск через `.bat` и Планировщик задач (Task Scheduler)

Для ручного запуска достаточно распаковать `tachyon-desync-cli-windows-amd64.zip` (например, в `C:\Tools\TachyonDesync`) и выполнить `start-tun.bat` (с запросом UAC) или `start-proxy.bat` (без прав Администратора).

Регистрация фонового автозапуска при старте системы через `schtasks` (выполняется в PowerShell или CMD от имени Администратора):

```powershell
schtasks /Create `
  /TN "TachyonDesyncCLI" `
  /TR "`"C:\Tools\TachyonDesync\tachyon-desync-cli.exe`" run --mode tun --quiet --config `"C:\ProgramData\TachyonDesync`"" `
  /SC ONSTART `
  /RU SYSTEM `
  /RL HIGHEST `
  /F
```

Проверка состояния и штатная остановка службы из консоли:

```powershell
C:\Tools\TachyonDesync\tachyon-desync-cli.exe status --config C:\ProgramData\TachyonDesync
C:\Tools\TachyonDesync\tachyon-desync-cli.exe stop --exit --config C:\ProgramData\TachyonDesync
```

### 4.2. Linux: `.sh`, `setcap` и `systemd`

Распаковка архива и запуск с минимальными привилегиями (без постоянного `root`):

```bash
tar -xzf tachyon-desync-cli-linux-amd64.tar.gz -C /opt/tachyon-desync
sudo setcap cap_net_admin,cap_net_raw+eip /opt/tachyon-desync/tachyon-desync-cli
/opt/tachyon-desync/start-tun.sh --quiet
```

Установка как системной службы `systemd` через готовый скрипт из архива:

```bash
cd /opt/tachyon-desync
sudo ./install-systemd.sh
sudo systemctl enable --now tachyon-desync-cli.service
sudo systemctl status tachyon-desync-cli.service
```

Юнит `tachyon-desync-cli.service` запускает `/usr/local/bin/tachyon-desync-cli run --mode tun --quiet` с правами `AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW`, выполняет штатное завершение через `stop --exit` и автоматически перезапускается при сбое (`Restart=on-failure`).

### 4.3. macOS: `.sh` и `launchd`

Распаковка и ручной запуск:

```bash
tar -xzf tachyon-desync-cli-macos-arm64.tar.gz -C ~/tachyon-desync
cd ~/tachyon-desync
./start-local-proxy.sh --port 7897
# или с системным utun:
./start-tun.sh --quiet
```

Установка фоновой службы `launchd` для режима локального прокси (уровень пользователя):

```bash
sudo install -m 0755 ./tachyon-desync-cli /usr/local/bin/tachyon-desync-cli
cp ./io.tachyon.desync.cli.plist ~/Library/LaunchAgents/io.tachyon.desync.cli.plist
launchctl load -w ~/Library/LaunchAgents/io.tachyon.desync.cli.plist
```

Для системного режима `tun` скопируйте `io.tachyon.desync.cli.plist` в `/Library/LaunchDaemons/`, укажите `--mode tun` в `ProgramArguments` и загрузите через `sudo launchctl load -w /Library/LaunchDaemons/io.tachyon.desync.cli.plist`.

### 4.4. Автоматизация с `--json` (PowerShell и `jq`)

**PowerShell (`ConvertFrom-Json`)**:

```powershell
# Получить сводку состояния движка
$st = .\tachyon-desync-cli.exe status --json | ConvertFrom-Json
"Running=$($st.running) Mode=$($st.active_mode) Active=$($st.active_connections)"

# Запустить зонд и вывести лучший рабочий рецепт
$probe = .\tachyon-desync-cli.exe probe example.com --sweep --192k --json | ConvertFrom-Json
$best = $probe.best_recipe_id
if ($null -ne $best) {
    .\tachyon-desync-cli.exe pin example.com $best
}
```

**Bash + `jq`**:

```bash
# Список доменов с подтверждённым рецептом (32 KiB verified)
tachyon-desync-cli domains --json | jq -r '.domains[] | select(.verified == true) | "\(.host)\t#\(.recipe_id)\t\(.recipe_title)"'

# Проверка доступности и сохранение диагностического отчёта
tachyon-desync-cli diagnose example.com --json | jq '{domain, resolved_ip, block_type, dpi_hops, recommended_recipes}'

# Мониторинг активных потоков с объёмом приёма > 1 MiB
tachyon-desync-cli flows --json | jq '.[] | select(.active == true and .rx_bytes > 1048576) | {host, proto, action, rx_bytes}'
```

### 4.5. Перенос обученных профилей через SHA-256 чекпоинты

Чекпоинт содержит сериализованную базу `AdaptiveBrain` с контрольной суммой SHA-256, что гарантирует целостность при переносе между машинами.

На эталонной машине:

```bash
tachyon-desync-cli checkpoint export ./office_profile_cp.json
tachyon-desync-cli checkpoint status
```

На целевой машине (разовый импорт без перезаписи уже накопленных данных):

```bash
tachyon-desync-cli checkpoint import ./office_profile_cp.json --if-empty
```

Автоматическая предзагрузка при старте фонового движка:

```bash
tachyon-desync-cli run --mode tun --checkpoint /etc/tachyon-desync/office_profile_cp.json --checkpoint-if-empty
```

Либо через переменную окружения `TACHYON_ADAPTIVE_CHECKPOINT_PATHS`:

```bash
export TACHYON_ADAPTIVE_CHECKPOINT_PATHS="/etc/tachyon-desync/office_profile_cp.json"
tachyon-desync-cli run --mode tun --quiet
```

---

## 5. Шпаргалка по группам из 42 адаптивных рецептов

Ядро содержит 42 предопределённых рецепта десинхронизации (`#00`–`#41`). Полный список с кодовыми идентификаторами доступен в любой момент через `tachyon-desync-cli recipes`.

| Диапазон / ID | Группа | Краткая техническая характеристика |
| --- | --- | --- |
| `#00–#27` | Базовый набор адаптивных рецептов | Классические комбинации `FakeSplit`, `FakeDisorder`, `MultiSplit`, `MultiDisorder`, `HostFakeSplit`, `TlsRec`, `AutoTTL`, `OOB Urgent` (`#16–#17`), перекрытие сегментов `SeqOvl=210` (`#18`), `IPv6 HopByHop2`/`DestOpt2` (`#05`, `#27`), `IPFrag` (`#24`), модификации `MD5`/`BadSeq`/`BadAck`/`BadSum`/`PadEncap`/`SYNData`/`DataNoAck` |
| `#28–#30` | `NoFake` (чистая сегментация) | Десинхронизация без инъекции ложных пакетов: `NoFake MultiDisorder` (`#28`), 7-точечный `MultiDisorder + DataPhase` (`#29`), 7-точечный `MultiSplit + SeqOvl=5` с перекрытием заголовка TLS (`#30`) |
| `#31–#32`, `#41` | `BadSum@2` | Инъекция ложных сегментов с некорректной контрольной суммой на смещении `pos=2` (`x4` и `x2`) в связке с 7-точечным `MultiDisorder + DataPhase` (`#31–#32`) и IP-фрагментацией `IPFrag + FakeDisorder + DataPhase` (`#41`) |
| `#33`, `#40` | `wsize=1:scale=6` | Ограничение окна приёма TCP (`wsize=1:scale=6`) для дробления ответного потока: `NoFake MultiDisorder` (`#33`) и вариант для TLS 1.2 с `FakeDisorder + TlsRec + SeqOvl=64` (`#40`) |
| `#34` | `SendEcho` | Дублирование начальных сегментов (`SendEcho x2` на `seq=0`) поверх `NoFake MultiDisorder` |
| `#35–#36` | `FakedSplit` / `FakedDisorder` | Глубокое перекрытие сегментов (`SeqOvl=384` с `TlsRec` и `MD5` в `#35`; `SeqOvl=512` с `Md5BadAck + DataPhase` в `#36`) |
| `#37` | `FirstByte` | Отправка первого байта без флага `PSH` (`1B PSH=0`) + разрез по SNI + `DataPhase`; работает в пользовательском пространстве без raw-сокетов |
| `#38` | `TcbTeardown` | Ложное завершение состояния TCB на транзитном узле в комбинации с 7-точечным `MultiDisorder + DataPhase` |
| `#39` | `PastSeq` | `FakeSplit` с двойной отправкой сегментов со смещённым назад номером последовательности (`PastSeq x2` по границе SNI) |
