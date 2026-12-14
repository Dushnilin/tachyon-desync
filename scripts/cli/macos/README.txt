Tachyon Desync CLI — скрипты запуска для macOS
==============================================

Все скрипты ищут tachyon-desync-cli рядом со скриптом, а при отсутствии — в PATH.

Скрипты и файлы:
  start-tun.sh                  Запуск системного перехвата TUN через utun
                                (автоматически запрашивает sudo при необходимости).
  start-proxy.sh                Запуск в режиме системного прокси macOS на порту 7897.
  start-local-proxy.sh          Запуск локального SOCKS5/HTTP-прокси на порту 7897.
  status.sh                     Вывод состояния движка, активных потоков и обученных
                                доменов (status, flows, domains).
  diagnose-domain.sh            Диагностика домена и подбор рецепта с проверкой
                                192 KiB и TTL (diagnose + probe --sweep --192k --ttl).
  dns-bench.sh                  Тестирование DNS-серверов и применение лучшего
                                (dns bench --apply).
  checkpoint-backup.sh          Экспорт SHA-256 чекпоинта AdaptiveBrain в
                                adaptive_checkpoint.json и вывод checkpoint status.
  stop.sh                       Штатное завершение работающего процесса (stop --exit).
  io.tachyon.desync.cli.plist   Готовый манифест launchd (LaunchAgents / LaunchDaemons).

Если macOS Gatekeeper блокирует первый запуск:
  xattr -dr com.apple.quarantine ./tachyon-desync-cli ./*.sh

Автозапуск через launchd:
  sudo install -m 0755 ./tachyon-desync-cli /usr/local/bin/tachyon-desync-cli
  cp ./io.tachyon.desync.cli.plist ~/Library/LaunchAgents/
  launchctl load -w ~/Library/LaunchAgents/io.tachyon.desync.cli.plist

Полезные дополнительные флаги (передаются в start-*.sh):
  --port <N>                    Сменить порт прокси (по умолчанию 7897).
  --allow-lan                   Разрешить подключения из локальной сети.
  --config <dir>                Указать отдельный каталог конфигурации.
  --checkpoint <file>           Импортировать чекпоинт AdaptiveBrain при старте.
  --checkpoint-if-empty         Импортировать чекпоинт только если база пуста.
  --quiet                       Минимальный вывод в консоль.

Полный справочник команд: см. CLI.md / CLI.en.md.
