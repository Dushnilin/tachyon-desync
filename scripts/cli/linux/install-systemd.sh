#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SRC_BIN="$SCRIPT_DIR/tachyon-desync-cli"
SRC_UNIT="$SCRIPT_DIR/tachyon-desync-cli.service"
DST_BIN="/usr/local/bin/tachyon-desync-cli"
DST_UNIT="/etc/systemd/system/tachyon-desync-cli.service"

if [[ "$(id -u)" -ne 0 ]]; then
    echo "Запустите скрипт с правами root: sudo \"$0\"" >&2
    exit 1
fi

if [[ ! -f "$SRC_BIN" ]]; then
    echo "Ошибка: не найден бинарный файл $SRC_BIN" >&2
    exit 1
fi

if [[ ! -f "$SRC_UNIT" ]]; then
    echo "Ошибка: не найден unit-файл $SRC_UNIT" >&2
    exit 1
fi

install -m 0755 "$SRC_BIN" "$DST_BIN"
if command -v setcap >/dev/null 2>&1; then
    setcap cap_net_admin,cap_net_raw+eip "$DST_BIN"
else
    echo "Предупреждение: утилита setcap не найдена; для systemd достаточно AmbientCapabilities." >&2
fi

install -m 0644 "$SRC_UNIT" "$DST_UNIT"
systemctl daemon-reload

echo "Установка завершена."
echo "Включение и запуск службы:"
echo "  sudo systemctl enable --now tachyon-desync-cli.service"
echo "Проверка статуса:"
echo "  systemctl status tachyon-desync-cli.service"
