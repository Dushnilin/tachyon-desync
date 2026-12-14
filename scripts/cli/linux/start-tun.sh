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

has_cap_net_admin() {
    local cap_hex
    cap_hex="$(awk '/^CapEff:/ { print $2 }' /proc/self/status 2>/dev/null || true)"
    if [[ -n "$cap_hex" ]] && (( (16#$cap_hex & (1 << 12)) != 0 )); then
        return 0
    fi
    if command -v getcap >/dev/null 2>&1 && getcap "$BIN" 2>/dev/null | grep -q 'cap_net_admin'; then
        return 0
    fi
    return 1
}

if [[ "$(id -u)" -ne 0 ]] && ! has_cap_net_admin; then
    echo "Для режима TUN требуются права root или capability CAP_NET_ADMIN." >&2
    echo "Назначьте права бинарному файлу один раз:" >&2
    echo "  sudo setcap cap_net_admin,cap_net_raw+eip \"$BIN\"" >&2
    echo "Или запустите скрипт от имени root:" >&2
    echo "  sudo \"$0\" $*" >&2
    exit 1
fi

exec "$BIN" run --mode tun "$@"
