#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
if [[ -x "$SCRIPT_DIR/tachyon-desync-cli" ]]; then
    BIN="$SCRIPT_DIR/tachyon-desync-cli"
elif command -v tachyon-desync-cli >/dev/null 2>&1; then
    BIN="$(command -v tachyon-desync-cli)"
else
    echo "Ошибка: бинарный файл tachyon-desync-cli не найден рядом со скриптом и в PATH." >&2
    exit 1
fi

echo "=== Состояние движка ==="
"$BIN" status "$@"
echo ""
echo "=== Активные потоки ==="
"$BIN" flows "$@"
echo ""
echo "=== Обученные домены ==="
"$BIN" domains "$@"
