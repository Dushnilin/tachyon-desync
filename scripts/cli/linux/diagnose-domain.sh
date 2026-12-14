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

TARGET="${1:-}"
if [[ -z "$TARGET" ]]; then
    read -r -p "Введите домен (например, example.com): " TARGET
fi
if [[ -z "$TARGET" ]]; then
    echo "Домен не указан." >&2
    exit 2
fi

echo "=== Диагностика $TARGET ==="
"$BIN" diagnose "$TARGET"
echo ""
echo "=== Зонд рецептов (--sweep --192k --ttl) ==="
"$BIN" probe "$TARGET" --sweep --192k --ttl
