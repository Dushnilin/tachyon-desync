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

if [[ "$(id -u)" -ne 0 ]]; then
    exec sudo "$BIN" run --mode tun "$@"
fi

exec "$BIN" run --mode tun "$@"
