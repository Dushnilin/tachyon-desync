# Changelog

## 0.2.83

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.7.6` (`175a7877`)**:
  - добавили экспорт и восстановление профилей adaptive, expected_status_by_url и фолбек ОЗУ для Linux < 3.14.
  - починили штраф и обход нестабильных узлов в least_load и пулах urltest.
  - ускорили горячий путь desync, починили ipv6 destopt/routing и расширили тесты.
  - убрали подмену dns-резолвера на bootstrap внутри wireguard и masque (#98).
  - добавили tcp_repair, quic/stun переупорядочивание, профили, api и cli desync.

## 0.2.82

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.7.6` (`175a7877`)**:
  - добавили экспорт и восстановление профилей adaptive, expected_status_by_url и фолбек ОЗУ для Linux < 3.14.
  - починили штраф и обход нестабильных узлов в least_load и пулах urltest.
  - ускорили горячий путь desync, починили ipv6 destopt/routing и расширили тесты.
  - убрали подмену dns-резолвера на bootstrap внутри wireguard и masque (#98).
  - добавили tcp_repair, quic/stun переупорядочивание, профили, api и cli desync.

## 0.2.81

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.7.6` (`d1d8f6a9`)**:
  - починили штраф и обход нестабильных узлов в least_load и пулах urltest.
  - ускорили горячий путь desync, починили ipv6 destopt/routing и расширили тесты.
  - убрали подмену dns-резолвера на bootstrap внутри wireguard и masque (#98).
  - добавили tcp_repair, quic/stun переупорядочивание, профили, api и cli desync.
  - подтянули стабильность wire, кэшей, icmp, пробов и валидации desync.

## 0.2.80

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.7.6` (`d1d8f6a9`)**:
  - починили штраф и обход нестабильных узлов в least_load и пулах urltest.
  - ускорили горячий путь desync, починили ipv6 destopt/routing и расширили тесты.
  - убрали подмену dns-резолвера на bootstrap внутри wireguard и masque (#98).
  - добавили tcp_repair, quic/stun переупорядочивание, профили, api и cli desync.
  - подтянули стабильность wire, кэшей, icmp, пробов и валидации desync.

## 0.2.79

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.7.6` (`810e9cbe`)**:
  - починили штраф и обход нестабильных узлов в least_load и пулах urltest.
  - убрали подмену dns-резолвера на bootstrap внутри wireguard и masque (#98).
  - починили сброс "*" и алиас "base" в tailscale PacketFilters (#16).
  - добили стриминг и десинк для ютуба на tcp и quic.
  - починили desync detour, изоляцию delay-batch, multi-url в urltest и сохранение ключей tailscale на android.

## 0.2.78

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.7.6` (`c94dc963`)**:
  - починили сброс "*" и алиас "base" в tailscale PacketFilters (#16).
  - добили стриминг и десинк для ютуба на tcp и quic.
  - починили desync detour, изоляцию delay-batch, multi-url в urltest и сохранение ключей tailscale на android.
  - версия 0.7.6-beta.9: починили fullcone nat для входящих udp ответов в режиме tproxy.
  - чиним зависание старта на keenetic entware из-за notrack.

## 0.2.77

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.7.6` (`c94dc963`)**:
  - починили сброс "*" и алиас "base" в tailscale PacketFilters (#16).
  - добили стриминг и десинк для ютуба на tcp и quic.
  - починили desync detour, изоляцию delay-batch, multi-url в urltest и сохранение ключей tailscale на android.
  - версия 0.7.6-beta.9: починили fullcone nat для входящих udp ответов в режиме tproxy.
  - чиним зависание старта на keenetic entware из-за notrack.

## 0.2.76

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.7.6-beta.13` (`36cc6646`)**:
  - починили desync detour, изоляцию delay-batch, multi-url в urltest и сохранение ключей tailscale на android.
  - версия 0.7.6-beta.9: починили fullcone nat для входящих udp ответов в режиме tproxy.
  - чиним зависание старта на keenetic entware из-за notrack.
  - снизить расход памяти и cpu на простоях и неактивных группах, релиз 0.7.6-beta.5.
  - починили разбор happ crypt5, network_id и сборку под mips для 0.7.6-beta.4.

## 0.2.75

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.7.6-beta.11` (`0547e742`)**:
  - версия 0.7.6-beta.9: починили fullcone nat для входящих udp ответов в режиме tproxy.
  - чиним зависание старта на keenetic entware из-за notrack.
  - снизить расход памяти и cpu на простоях и неактивных группах, релиз 0.7.6-beta.5.
  - починили разбор happ crypt5, network_id и сборку под mips для 0.7.6-beta.4.
  - починили короткие алиасы desync и релиз 0.7.6-beta.3.

## 0.2.74

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.7.6-beta.8` (`7191812a`)**:
  - чиним зависание старта на keenetic entware из-за notrack.
  - снизить расход памяти и cpu на простоях и неактивных группах, релиз 0.7.6-beta.5.
  - починили разбор happ crypt5, network_id и сборку под mips для 0.7.6-beta.4.
  - починили короткие алиасы desync и релиз 0.7.6-beta.3.
  - уменьшили пиковую и фоновую память без потери скорости.

## 0.2.73

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.7.6-beta.4` (`68ee36fe`)**:
  - починили разбор happ crypt5, network_id и сборку под mips для 0.7.6-beta.4.
  - починили короткие алиасы desync и релиз 0.7.6-beta.3.
  - уменьшили пиковую и фоновую память без потери скорости.
  - тесты: покрытие новых инвариантов и доработка poll_shutdown.
  - десинк: параметризация, улучшение проб, health-карантин и бандит udp 443.

## 0.2.72

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.7.6-beta.1` (`40db3054`)**:
  - тесты: покрытие новых инвариантов и доработка poll_shutdown.
  - десинк: параметризация, улучшение проб, health-карантин и бандит udp 443.
  - адаптивка десинка: сброс при смене сети, rx-щит, cache v4 и watchdog.
  - починили баги десинка, парсеров и валидатора.
  - починили vless reality vision на входе, dns-телеметрию и фильтр заглушек в desync, релиз 0.7.6-beta.1.

## 0.2.71

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.7.5` (`112b3277`)**:
  - фикс early_abort и причин проб priority, изоляция quic_dead, api failover/desync и 0.7.5-beta.7.
  - фикс lan-изоляции на ::ffff:0:0/96, причины проб priority, flight для inbounds и 0.7.5-beta.6.
  - добавили openvpn tls, мягкий старт с изоляцией сломанных узлов и 0.7.5-beta.4.
  - допилили kcp, quic, плагины shadowsocks и починили hysteria2 к 0.7.5-beta.3.
  - поправили hot reload wireguard, память xhttp/h2, приоритетный карантин, live-счётчики и лимит 14 MiB для 0.7.5-beta.2.

## 0.2.70

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.7.5-beta.6` (`9819b713`)**:
  - фикс lan-изоляции на ::ffff:0:0/96, причины проб priority, flight для inbounds и 0.7.5-beta.6.
  - добавили openvpn tls, мягкий старт с изоляцией сломанных узлов и 0.7.5-beta.4.
  - допилили kcp, quic, плагины shadowsocks и починили hysteria2 к 0.7.5-beta.3.
  - поправили hot reload wireguard, память xhttp/h2, приоритетный карантин, live-счётчики и лимит 14 MiB для 0.7.5-beta.2.
  - поправили сброс фрейминга и дочитывание payload в vision, атомарный релиз и подняли версию до 0.7.5-beta.1.

## 0.2.69

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.7.5-beta.3` (`82d84ee7`)**:
  - допилили kcp, quic, плагины shadowsocks и починили hysteria2 к 0.7.5-beta.3.
  - поправили hot reload wireguard, память xhttp/h2, приоритетный карантин, live-счётчики и лимит 14 MiB для 0.7.5-beta.2.
  - поправили сброс фрейминга и дочитывание payload в vision, атомарный релиз и подняли версию до 0.7.5-beta.1.
  - убрали спин в wireguard и udp/tproxy, добавили детали проб и dns-поля в мониторинг.
  - поправили quic на windows, tproxy direct на linux 6.12, валидацию openvpn/openconnect в yaml v1 и добавили сборки perf к v0.7.4-rc.7.

## 0.2.68

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.7.4` (`2007f99b`)**:
  - убрали спин в wireguard и udp/tproxy, добавили детали проб и dns-поля в мониторинг.
  - поправили quic на windows, tproxy direct на linux 6.12, валидацию openvpn/openconnect в yaml v1 и добавили сборки perf к v0.7.4-rc.7.
  - выпилили неиспользуемые заглушки и довели клиентские фичи ядра.
  - fix(tun,tailscale): add legacy kernel suppress_prefixlength fallback and PacketFilters support.
  - выпуск 0.7.4-rc.3.

## 0.2.67

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.7.4` (`2007f99b`)**:
  - убрали спин в wireguard и udp/tproxy, добавили детали проб и dns-поля в мониторинг.
  - поправили quic на windows, tproxy direct на linux 6.12, валидацию openvpn/openconnect в yaml v1 и добавили сборки perf к v0.7.4-rc.7.
  - выпилили неиспользуемые заглушки и довели клиентские фичи ядра.
  - fix(tun,tailscale): add legacy kernel suppress_prefixlength fallback and PacketFilters support.
  - выпуск 0.7.4-rc.3.

## 0.2.66

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.7.4-rc.6` (`8f5a2c52`)**:
  - выпилили неиспользуемые заглушки и довели клиентские фичи ядра.
  - fix(tun,tailscale): add legacy kernel suppress_prefixlength fallback and PacketFilters support.
  - выпуск 0.7.4-rc.3.
  - поправили видеопотоки, quic-откат и сторожки на десинке.
  - дотянули quic ech, edns0 keepalive, finalmask, utls и обновили интеропы.

## 0.2.65

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.7.4-rc.5` (`3166b882`)**:
  - fix(tun,tailscale): add legacy kernel suppress_prefixlength fallback and PacketFilters support.
  - выпуск 0.7.4-rc.3.
  - поправили видеопотоки, quic-откат и сторожки на десинке.
  - дотянули quic ech, edns0 keepalive, finalmask, utls и обновили интеропы.
  - адаптивный desync 3.0 и эскалация на fallback outbound.

## 0.2.64

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.7.4-rc.4` (`3166b882`)**:
  - fix(tun,tailscale): add legacy kernel suppress_prefixlength fallback and PacketFilters support.
  - выпуск 0.7.4-rc.3.
  - поправили видеопотоки, quic-откат и сторожки на десинке.
  - дотянули quic ech, edns0 keepalive, finalmask, utls и обновили интеропы.
  - адаптивный desync 3.0 и эскалация на fallback outbound.

## 0.2.63

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.7.3` (`10f49bc6`)**:
  - адаптивный desync 3.0 и эскалация на fallback outbound.
  - ускорили wireguard, quic, vless и grpc и поджали память.
  - починили lan-окна quic, подкрутили splice и включили автоофлоад wireguard в ядро.
  - вернули стабильный quic без лишних шардов, переписали splice на однозадачный poll_fn и ускорили salamander с wireguard.
  - вынесли quic в отдельные шарды на поток и ускорили header protection и splice.

## 0.2.62

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.7.3` (`10f49bc6`)**:
  - адаптивный desync 3.0 и эскалация на fallback outbound.
  - ускорили wireguard, quic, vless и grpc и поджали память.
  - починили lan-окна quic, подкрутили splice и включили автоофлоад wireguard в ядро.
  - вернули стабильный quic без лишних шардов, переписали splice на однозадачный poll_fn и ускорили salamander с wireguard.
  - вынесли quic в отдельные шарды на поток и ускорили header protection и splice.

## 0.2.61

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.7.3` (`10f49bc6`)**:
  - адаптивный desync 3.0 и эскалация на fallback outbound.
  - ускорили wireguard, quic, vless и grpc и поджали память.
  - починили lan-окна quic, подкрутили splice и включили автоофлоад wireguard в ядро.
  - вернули стабильный quic без лишних шардов, переписали splice на однозадачный poll_fn и ускорили salamander с wireguard.
  - вынесли quic в отдельные шарды на поток и ускорили header protection и splice.

## 0.2.60

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.7.2` (`10f49bc6`)**:
  - адаптивный desync 3.0 и эскалация на fallback outbound.
  - ускорили wireguard, quic, vless и grpc и поджали память.
  - починили lan-окна quic, подкрутили splice и включили автоофлоад wireguard в ядро.
  - вернули стабильный quic без лишних шардов, переписали splice на однозадачный poll_fn и ускорили salamander с wireguard.
  - вынесли quic в отдельные шарды на поток и ускорили header protection и splice.

## 0.2.59

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.7.2` (`5abc7158`)**:
  - ускорили wireguard, quic, vless и grpc и поджали память.
  - починили lan-окна quic, подкрутили splice и включили автоофлоад wireguard в ядро.
  - вернули стабильный quic без лишних шардов, переписали splice на однозадачный poll_fn и ускорили salamander с wireguard.
  - вынесли quic в отдельные шарды на поток и ускорили header protection и splice.
  - убрали лишние аллокации на приеме quic и добавили чанковый релей для tunstream.

## 0.2.58

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.7.1` (`5abc7158`)**:
  - ускорили wireguard, quic, vless и grpc и поджали память.
  - починили lan-окна quic, подкрутили splice и включили автоофлоад wireguard в ядро.
  - вернули стабильный quic без лишних шардов, переписали splice на однозадачный poll_fn и ускорили salamander с wireguard.
  - вынесли quic в отдельные шарды на поток и ускорили header protection и splice.
  - убрали лишние аллокации на приеме quic и добавили чанковый релей для tunstream.

## 0.2.57

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.7.0` (`17ac4667`)**:
  - chore: fix clippy warnings for light/client profiles and add tarball checksums.
  - перевели atomic i64 в mux на portable_atomic для mips32.
  - поправили форматирование в wireguard.
  - убрали предупреждения clippy в тестах mux и edition.
  - ускорили пакетный путь wireguard и масштабирование очереди tun.

## 0.2.56

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.7.0` (`17ac4667`)**:
  - chore: fix clippy warnings for light/client profiles and add tarball checksums.
  - перевели atomic i64 в mux на portable_atomic для mips32.
  - поправили форматирование в wireguard.
  - убрали предупреждения clippy в тестах mux и edition.
  - ускорили пакетный путь wireguard и масштабирование очереди tun.

## 0.2.55

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.7.0` (`17ac4667`)**:
  - chore: fix clippy warnings for light/client profiles and add tarball checksums.
  - перевели atomic i64 в mux на portable_atomic для mips32.
  - поправили форматирование в wireguard.
  - убрали предупреждения clippy в тестах mux и edition.
  - ускорили пакетный путь wireguard и масштабирование очереди tun.

## 0.2.54

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.7.0` (`17ac4667`)**:
  - chore: fix clippy warnings for light/client profiles and add tarball checksums.
  - перевели atomic i64 в mux на portable_atomic для mips32.
  - поправили форматирование в wireguard.
  - убрали предупреждения clippy в тестах mux и edition.
  - ускорили пакетный путь wireguard и масштабирование очереди tun.

## 0.2.53

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.7.0` (`17ac4667`)**:
  - chore: fix clippy warnings for light/client profiles and add tarball checksums.
  - перевели atomic i64 в mux на portable_atomic для mips32.
  - поправили форматирование в wireguard.
  - убрали предупреждения clippy в тестах mux и edition.
  - ускорили пакетный путь wireguard и масштабирование очереди tun.

## 0.2.52

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.7.0` (`17ac4667`)**:
  - chore: fix clippy warnings for light/client profiles and add tarball checksums.
  - перевели atomic i64 в mux на portable_atomic для mips32.
  - поправили форматирование в wireguard.
  - убрали предупреждения clippy в тестах mux и edition.
  - ускорили пакетный путь wireguard и масштабирование очереди tun.

## 0.2.51

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.7.0` (`17ac4667`)**:
  - chore: fix clippy warnings for light/client profiles and add tarball checksums.
  - перевели atomic i64 в mux на portable_atomic для mips32.
  - поправили форматирование в wireguard.
  - убрали предупреждения clippy в тестах mux и edition.
  - ускорили пакетный путь wireguard и масштабирование очереди tun.

## 0.2.50

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.7.0-rc.5` (`ecd6d7f5`)**:
  - добили зависания стриминга, quic 443 и рост памяти под urltest.
  - дочистили жизненный цикл tachyon_raw и засев conntrack под udp ipfrag.
  - fix(tlsspoof): не снимать conntrack с обычных сокетов ядра.
  - сохранили вес 1 для коротких обрывов уже проверенных стратегий.
  - поправили вес коротких сбоев десинка и пороги тестов под стриминг.

## 0.2.49

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.7.0-rc.2` (`b9db2a65`)**:
  - сохранили вес 1 для коротких обрывов уже проверенных стратегий.
  - поправили вес коротких сбоев десинка и пороги тестов под стриминг.
  - добили мягкий 1-rtt quic, защиту стриминга и честный ttl кэша десинка.
  - выровнять форматирование изменённых файлов.
  - добавить юнит-тесты для инвариантов адаптивного десинка.

## 0.2.48

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.7.0-rc.1` (`53e934d5`)**:
  - поддержали routing_mark и bind_interface в probe_tls и подготовили v0.7.0-rc.1.
  - дотянули адаптивный классификатор и эскалацию desync.
  - ужали бинарник на 600 кб, убрали парсер json с горячего пути и постранично читаем bbolt.
  - не валим приоритетный баланс в карантин из-за закрытых api и целевых сбросов.
  - снизили расход озу, убрали залипание idle-сессий и пиковые аллокации.

## 0.2.47

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.6.9` (`ef2735da`)**:
  - дотянули адаптивный классификатор и эскалацию desync.
  - ужали бинарник на 600 кб, убрали парсер json с горячего пути и постранично читаем bbolt.
  - не валим приоритетный баланс в карантин из-за закрытых api и целевых сбросов.
  - снизили расход озу, убрали залипание idle-сессий и пиковые аллокации.
  - fix(desync): параллельный address-check и ограничение списка IP из DNS.

## 0.2.46

### Исправления и улучшения

- **Поддержка системного трея на Linux (`tray`, `Cargo.toml`)**: добавлен нативный бэкенд `ksni` (StatusNotifierItem через `zbus`) с меню управления туннелем, активными профилями и скрытием окна в трей.
- **Привилегированное фоновое ядро и IPC (`tray`, `gui`)**: добавлен запуск отдельного привилегированного фонового процесса ядра для режима L3 TUN без закрытия основного окна интерфейса и прозрачное перенаправление команд через `.control.json`.
- **Сборка инсталлятора Windows (`wix/`, `.github/workflows/release.yml`)**: добавлен проект WiX для упаковки `TachyonDesync.msi` в релизных артефактах и обновлена прослойка совместимости `upstream_compat` и списки `.trs` для синхронизации с `tachyon-core`.

## 0.2.45

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.6.9` (`99571687`)**:
  - fix(desync): параллельный address-check и ограничение списка IP из DNS.
  - fix(desync): использовать portable_atomic::AtomicU64 для 32-битных mips/mipsel.
  - слой здоровья адресов, внутрисемейственная гонка и API доменов desync.
  - фиксы MASQUE/UDP/urltest/подписок, адаптивный профиль desync и CLI probe-tls.
  - чиню linux-сборку после socket2.

## 0.2.44

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.6.9` (`99571687`)**:
  - fix(desync): параллельный address-check и ограничение списка IP из DNS.
  - fix(desync): использовать portable_atomic::AtomicU64 для 32-битных mips/mipsel.
  - слой здоровья адресов, внутрисемейственная гонка и API доменов desync.
  - фиксы MASQUE/UDP/urltest/подписок, адаптивный профиль desync и CLI probe-tls.
  - чиню linux-сборку после socket2.

## 0.2.43

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.6.9` (`99571687`)**:
  - fix(desync): параллельный address-check и ограничение списка IP из DNS.
  - fix(desync): использовать portable_atomic::AtomicU64 для 32-битных mips/mipsel.
  - слой здоровья адресов, внутрисемейственная гонка и API доменов desync.
  - фиксы MASQUE/UDP/urltest/подписок, адаптивный профиль desync и CLI probe-tls.
  - чиню linux-сборку после socket2.

## 0.2.42

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.6.9` (`51a1a8b6`)**:
  - fix(desync): использовать portable_atomic::AtomicU64 для 32-битных mips/mipsel.
  - слой здоровья адресов, внутрисемейственная гонка и API доменов desync.
  - фиксы MASQUE/UDP/urltest/подписок, адаптивный профиль desync и CLI probe-tls.
  - чиню linux-сборку после socket2.
  - добил остатки аудита.

## 0.2.41

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.6.9` (`51a1a8b6`)**:
  - fix(desync): использовать portable_atomic::AtomicU64 для 32-битных mips/mipsel.
  - слой здоровья адресов, внутрисемейственная гонка и API доменов desync.
  - фиксы MASQUE/UDP/urltest/подписок, адаптивный профиль desync и CLI probe-tls.
  - чиню linux-сборку после socket2.
  - добил остатки аудита.

## 0.2.40

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.6.9` (`51a1a8b6`)**:
  - fix(desync): использовать portable_atomic::AtomicU64 для 32-битных mips/mipsel.
  - слой здоровья адресов, внутрисемейственная гонка и API доменов desync.
  - фиксы MASQUE/UDP/urltest/подписок, адаптивный профиль desync и CLI probe-tls.
  - чиню linux-сборку после socket2.
  - добил остатки аудита.

## 0.2.39

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.6.9` (`58553071`)**:
  - фиксы MASQUE/UDP/urltest/подписок, адаптивный профиль desync и CLI probe-tls.
  - чиню linux-сборку после socket2.
  - добил остатки аудита.
  - почистил дубли и мёртвый код.
  - portable-atomic для last_active_ms: mips/mipsel без 64-битных атомиков.

## 0.2.38

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.6.9` (`58553071`)**:
  - фиксы MASQUE/UDP/urltest/подписок, адаптивный профиль desync и CLI probe-tls.
  - чиню linux-сборку после socket2.
  - добил остатки аудита.
  - почистил дубли и мёртвый код.
  - portable-atomic для last_active_ms: mips/mipsel без 64-битных атомиков.

## 0.2.37

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.6.9` (`58553071`)**:
  - фиксы MASQUE/UDP/urltest/подписок, адаптивный профиль desync и CLI probe-tls.
  - чиню linux-сборку после socket2.
  - добил остатки аудита.
  - почистил дубли и мёртвый код.
  - portable-atomic для last_active_ms: mips/mipsel без 64-битных атомиков.

## 0.2.36

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.6.9` (`f9426aa5`)**:
  - portable-atomic для last_active_ms: mips/mipsel без 64-битных атомиков.
  - без лишних операций: пробы по idle, 304 без второго запроса, кэш подписки без перезаписи.
  - тест dial_timeout перестроил на локальную чёрную дыру.
  - пороги давления памяти считаем от реального ОЗУ устройства.
  - fix(tlsspoof): initialize badseq_increment and badack_increment in Linux read_socket_route_meta.

## 0.2.35

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.6.9` (`7e7e1be8`)**:
  - тест dial_timeout перестроил на локальную чёрную дыру.
  - пороги давления памяти считаем от реального ОЗУ устройства.
  - fix(tlsspoof): initialize badseq_increment and badack_increment in Linux read_socket_route_meta.
  - fix(desync,udp): send ICMP Port Unreachable on blocked UDP, add wssize/badseq/badack options, guard PQ tlsrec_first (#77).
  - починили tuic udp под tproxy, tun на macos и xray fallbackTag с header-custom (#73, #74, #75).

## 0.2.34

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.6.9` (`7e7e1be8`)**:
  - тест dial_timeout перестроил на локальную чёрную дыру.
  - пороги давления памяти считаем от реального ОЗУ устройства.
  - fix(tlsspoof): initialize badseq_increment and badack_increment in Linux read_socket_route_meta.
  - fix(desync,udp): send ICMP Port Unreachable on blocked UDP, add wssize/badseq/badack options, guard PQ tlsrec_first (#77).
  - починили tuic udp под tproxy, tun на macos и xray fallbackTag с header-custom (#73, #74, #75).

## 0.2.33

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.6.9` (`75ed2587`)**:
  - fix(tlsspoof): initialize badseq_increment and badack_increment in Linux read_socket_route_meta.
  - fix(desync,udp): send ICMP Port Unreachable on blocked UDP, add wssize/badseq/badack options, guard PQ tlsrec_first (#77).
  - починили tuic udp под tproxy, tun на macos и xray fallbackTag с header-custom (#73, #74, #75).
  - дофлашили буфер vmess при ожидании чтения и заменили сброс xhttp на backpressure.
  - починили разыменование TrackedStream в ветках lock-free релея для mieru, anytls и vmess.

## 0.2.32

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.6.9` (`d1914b14`)**:
  - починили tuic udp под tproxy, tun на macos и xray fallbackTag с header-custom (#73, #74, #75).
  - дофлашили буфер vmess при ожидании чтения и заменили сброс xhttp на backpressure.
  - починили разыменование TrackedStream в ветках lock-free релея для mieru, anytls и vmess.
  - устранили краш WS-фрейминга, голодание NaiveProxy, лишний CPU в Snell и рост RSS.
  - починили согласование окна и автотюнинг smoltcp в userspace-стеках.

## 0.2.31

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.6.9` (`945aa774`)**:
  - дофлашили буфер vmess при ожидании чтения и заменили сброс xhttp на backpressure.
  - починили разыменование TrackedStream в ветках lock-free релея для mieru, anytls и vmess.
  - устранили краш WS-фрейминга, голодание NaiveProxy, лишний CPU в Snell и рост RSS.
  - починили согласование окна и автотюнинг smoltcp в userspace-стеках.
  - починили дуплекс masque, буферы smoltcp под 40ms и выделенный цикл wireguard.

## 0.2.30

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.6.9` (`945aa774`)**:
  - дофлашили буфер vmess при ожидании чтения и заменили сброс xhttp на backpressure.
  - починили разыменование TrackedStream в ветках lock-free релея для mieru, anytls и vmess.
  - устранили краш WS-фрейминга, голодание NaiveProxy, лишний CPU в Snell и рост RSS.
  - починили согласование окна и автотюнинг smoltcp в userspace-стеках.
  - починили дуплекс masque, буферы smoltcp под 40ms и выделенный цикл wireguard.

## 0.2.29

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.6.9` (`945aa774`)**:
  - дофлашили буфер vmess при ожидании чтения и заменили сброс xhttp на backpressure.
  - починили разыменование TrackedStream в ветках lock-free релея для mieru, anytls и vmess.
  - устранили краш WS-фрейминга, голодание NaiveProxy, лишний CPU в Snell и рост RSS.
  - починили согласование окна и автотюнинг smoltcp в userspace-стеках.
  - починили дуплекс masque, буферы smoltcp под 40ms и выделенный цикл wireguard.

## 0.2.28

### Новые возможности и улучшения

- **Синхронизация с `tachyon-core v0.6.9` (`28` рецептов десинхронизации)**:
  - Матрица адаптивных рецептов расширена с 24 до **28** (`#24 FakeDisorder + IPFrag`, `#25 5-Seg HostFakeSplit`, `#26 FakeDisorder FinRst + PadEncap`, `#27 IPv6 DestOpt2 + FakeDisorder`), обновлены слой совместимости `build.rs` / `upstream_compat.rs` (`core_config`, `HardwareProfile` метрики и `PreconnectSyndata`).
  - В Конструкторе, профилях и ядре поддержаны расширенные методы `ip6_destopt`, `ip6_ah`, `finrst`, флаг `ipfrag` и UDP-параметры `udp_fake_payload`, `udp_out_range`, `udp_keep_socket`.
- **Полноценный CLI-режим, локальный Control-IPC и диагностика (`doctor`)**:
  - Подключён консольный вывод на Windows в `release`-сборках (`AttachConsole`) и единый механизм защиты от дубля процесса на Unix (`flock` по `.instance.lock`).
  - Реализованы CLI-команды с поддержкой `--json`: `run` (`--mode`, `--port`, `--config`, `--no-autostart`), `probe <domain>` (`--stream-192k`, `--ttl`, `--recipe`), `dns bench [--apply]`, `dns speed`, `dns flush`, `doctor`, `recipes`, `config export|import`, а также управление живым процессом через защищённый loopback Control-IPC (`status`, `flows`, `logs`, `toggle`, `stop`, `reload`, `pin`).
  - В интерфейс («Журнал» и «О программе») добавлена кнопка копирования полного диагностического отчёта (`DiagnosticReport`), а палитра команд `Ctrl+K` обновлена под 28 рецептов.
- **Исправления в `TUN`, локальном прокси, GUI и самообновлении**:
  - **TUN `IPv6` и планировщик**: реализована настройка адресов и маршрутов `::/1`, `8000::/1` на Windows (`netsh`), Linux (`ip -6`) и macOS (`ifconfig`/`route -n`), цикл `run_tun_capture` переведён на `iface.poll_delay(...)`, добавлена аварийная очистка маршрутов `emergency_cleanup_tun_routes()`.
  - **Локальный прокси**: раннее отклонение правил `Block` (`0x05 0x02` для `SOCKS5` и `403 Forbidden` для `HTTP CONNECT`) до DNS-резолва и ответа `200`/`0x00`, нормализация не-`CONNECT` HTTP-запросов, общий 5-секундный таймаут заголовков (`431` при `> 16 KiB`), сохранение/восстановление системного прокси Windows и поддержка KDE Plasma на Linux.
  - **Неблокирующий UI и безопасное обновление**: команды и опрос снимка в `gui.rs` вынесены из главного потока на фоновый воркер `GuiCommand`; в `updater.rs` убран кросс-архитектурный фоллбэк, сверка `SHA256SUMS` сделана обязательной, добавлены проверки `.deb`/`setcap` на Linux и `.app`-бандла на macOS.

## 0.2.27

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.6.2` (`d7880479`)**:
  - добавил разбор ?ed= в пути websocket и проверку лимита early data.
  - убрал задержку vision на коротких сырых ответах без eof.
  - починил обработку статусов xudp и смену адреса без сброса сессии.
  - добавил автовосстановление udp-сессий hysteria2 после обрыва quic.
  - упорядочил остановку стека masque и перевёл udp_bridge на общий буфер.

## 0.2.26

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.6.2` (`d7880479`)**:
  - добавил разбор ?ed= в пути websocket и проверку лимита early data.
  - убрал задержку vision на коротких сырых ответах без eof.
  - починил обработку статусов xudp и смену адреса без сброса сессии.
  - добавил автовосстановление udp-сессий hysteria2 после обрыва quic.
  - упорядочил остановку стека masque и перевёл udp_bridge на общий буфер.

## 0.2.25

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.6.2` (`d7880479`)**:
  - добавил разбор ?ed= в пути websocket и проверку лимита early data.
  - убрал задержку vision на коротких сырых ответах без eof.
  - починил обработку статусов xudp и смену адреса без сброса сессии.
  - добавил автовосстановление udp-сессий hysteria2 после обрыва quic.
  - упорядочил остановку стека masque и перевёл udp_bridge на общий буфер.

## 0.2.24

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.6.2` (`d7880479`)**:
  - добавил разбор ?ed= в пути websocket и проверку лимита early data.
  - убрал задержку vision на коротких сырых ответах без eof.
  - починил обработку статусов xudp и смену адреса без сброса сессии.
  - добавил автовосстановление udp-сессий hysteria2 после обрыва quic.
  - упорядочил остановку стека masque и перевёл udp_bridge на общий буфер.

## 0.2.23

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.6.2` (`d7880479`)**:
  - добавил разбор ?ed= в пути websocket и проверку лимита early data.
  - убрал задержку vision на коротких сырых ответах без eof.
  - починил обработку статусов xudp и смену адреса без сброса сессии.
  - добавил автовосстановление udp-сессий hysteria2 после обрыва quic.
  - упорядочил остановку стека masque и перевёл udp_bridge на общий буфер.

## 0.2.22

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.6.2` (`d7880479`)**:
  - добавил разбор ?ed= в пути websocket и проверку лимита early data.
  - убрал задержку vision на коротких сырых ответах без eof.
  - починил обработку статусов xudp и смену адреса без сброса сессии.
  - добавил автовосстановление udp-сессий hysteria2 после обрыва quic.
  - упорядочил остановку стека masque и перевёл udp_bridge на общий буфер.

## 0.2.21

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.6.2` (`d7880479`)**:
  - добавил разбор ?ed= в пути websocket и проверку лимита early data.
  - убрал задержку vision на коротких сырых ответах без eof.
  - починил обработку статусов xudp и смену адреса без сброса сессии.
  - добавил автовосстановление udp-сессий hysteria2 после обрыва quic.
  - упорядочил остановку стека masque и перевёл udp_bridge на общий буфер.

## 0.2.20

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.6.2` (`d7880479`)**:
  - добавил разбор ?ed= в пути websocket и проверку лимита early data.
  - убрал задержку vision на коротких сырых ответах без eof.
  - починил обработку статусов xudp и смену адреса без сброса сессии.
  - добавил автовосстановление udp-сессий hysteria2 после обрыва quic.
  - упорядочил остановку стека masque и перевёл udp_bridge на общий буфер.

## 0.2.19

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.6.1` (`12b16aeb`)**:
  - починил head для xhttp, разогнал wireguard и снизил расход памяти в транспортах и dns.
  - добавил телеметрию, диагностику и сброс кэша dns в clash api.
  - починил сборку mips без atomicu64 и ограничил rx udp_window по mtu для #66.
  - починил раздувание udp_window в awg 3.1 и зависание tx_batch после wouldblock.
  - добавил откат vmess zero к aead, выровнял батчи под tls и подкрутил окна quic и smoltcp.

## 0.2.18

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.6.1` (`12b16aeb`)**:
  - починил head для xhttp, разогнал wireguard и снизил расход памяти в транспортах и dns.
  - добавил телеметрию, диагностику и сброс кэша dns в clash api.
  - починил сборку mips без atomicu64 и ограничил rx udp_window по mtu для #66.
  - починил раздувание udp_window в awg 3.1 и зависание tx_batch после wouldblock.
  - добавил откат vmess zero к aead, выровнял батчи под tls и подкрутил окна quic и smoltcp.

## 0.2.17

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.6.1` (`12b16aeb`)**:
  - починил head для xhttp, разогнал wireguard и снизил расход памяти в транспортах и dns.
  - добавил телеметрию, диагностику и сброс кэша dns в clash api.
  - починил сборку mips без atomicu64 и ограничил rx udp_window по mtu для #66.
  - починил раздувание udp_window в awg 3.1 и зависание tx_batch после wouldblock.
  - добавил откат vmess zero к aead, выровнял батчи под tls и подкрутил окна quic и smoltcp.

## 0.2.16

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.6.1` (`12b16aeb`)**:
  - починил head для xhttp, разогнал wireguard и снизил расход памяти в транспортах и dns.
  - добавил телеметрию, диагностику и сброс кэша dns в clash api.
  - починил сборку mips без atomicu64 и ограничил rx udp_window по mtu для #66.
  - починил раздувание udp_window в awg 3.1 и зависание tx_batch после wouldblock.
  - добавил откат vmess zero к aead, выровнял батчи под tls и подкрутил окна quic и smoltcp.

## 0.2.15

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.6.0` (`61e4ce9e`)**:
  - починил сборку mips без atomicu64 и ограничил rx udp_window по mtu для #66.
  - починил раздувание udp_window в awg 3.1 и зависание tx_batch после wouldblock.
  - добавил откат vmess zero к aead, выровнял батчи под tls и подкрутил окна quic и smoltcp.
  - убрал предупреждения clippy после разделения потоков.
  - подогнал окна quic, пулы h2 и пороги dec_worker wireguard под железо и rtt.

## 0.2.14

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.6.0` (`61e4ce9e`)**:
  - починил сборку mips без atomicu64 и ограничил rx udp_window по mtu для #66.
  - починил раздувание udp_window в awg 3.1 и зависание tx_batch после wouldblock.
  - добавил откат vmess zero к aead, выровнял батчи под tls и подкрутил окна quic и smoltcp.
  - убрал предупреждения clippy после разделения потоков.
  - подогнал окна quic, пулы h2 и пороги dec_worker wireguard под железо и rtt.

## 0.2.13

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.6.0` (`61e4ce9e`)**:
  - починил сборку mips без atomicu64 и ограничил rx udp_window по mtu для #66.
  - починил раздувание udp_window в awg 3.1 и зависание tx_batch после wouldblock.
  - добавил откат vmess zero к aead, выровнял батчи под tls и подкрутил окна quic и smoltcp.
  - убрал предупреждения clippy после разделения потоков.
  - подогнал окна quic, пулы h2 и пороги dec_worker wireguard под железо и rtt.

## 0.2.12

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.6.0` (`61e4ce9e`)**:
  - починил сборку mips без atomicu64 и ограничил rx udp_window по mtu для #66.
  - починил раздувание udp_window в awg 3.1 и зависание tx_batch после wouldblock.
  - добавил откат vmess zero к aead, выровнял батчи под tls и подкрутил окна quic и smoltcp.
  - убрал предупреждения clippy после разделения потоков.
  - подогнал окна quic, пулы h2 и пороги dec_worker wireguard под железо и rtt.

## 0.2.11

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.6.0` (`92335ec7`)**:
  - починил раздувание udp_window в awg 3.1 и зависание tx_batch после wouldblock.
  - добавил откат vmess zero к aead, выровнял батчи под tls и подкрутил окна quic и smoltcp.
  - убрал предупреждения clippy после разделения потоков.
  - подогнал окна quic, пулы h2 и пороги dec_worker wireguard под железо и rtt.
  - ускорил vmess-tls через zero-режим, пул буферов и прямой двухпоточный relay.

## 0.2.10

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.5.9` (`ceb31b94`)**:
  - не перебивать ручную стратегию desync эвристиками на cold-старте.
  - добавить udp_fake_payload, udp_out_range и udp_keep_socket в desync (#65).
  - Fix WDTT DialOptions detour propagation, VK cookie auth, chunked HTTP parsing, and srtp_mode/vk_token validation.
  - целочисленный bbr в smoltcp, tcp_congestion, фоллбэк портов mieru и защита fakeip lru.
  - добавить credit guard в masque и wireguard при падении стека (#64).

## 0.2.9

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.5.9` (`ceb31b94`)**:
  - не перебивать ручную стратегию desync эвристиками на cold-старте.
  - добавить udp_fake_payload, udp_out_range и udp_keep_socket в desync (#65).
  - Fix WDTT DialOptions detour propagation, VK cookie auth, chunked HTTP parsing, and srtp_mode/vk_token validation.
  - целочисленный bbr в smoltcp, tcp_congestion, фоллбэк портов mieru и защита fakeip lru.
  - добавить credit guard в masque и wireguard при падении стека (#64).

## 0.2.8

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.5.9` (`ceb31b94`)**:
  - не перебивать ручную стратегию desync эвристиками на cold-старте.
  - добавить udp_fake_payload, udp_out_range и udp_keep_socket в desync (#65).
  - Fix WDTT DialOptions detour propagation, VK cookie auth, chunked HTTP parsing, and srtp_mode/vk_token validation.
  - целочисленный bbr в smoltcp, tcp_congestion, фоллбэк портов mieru и защита fakeip lru.
  - добавить credit guard в masque и wireguard при падении стека (#64).

## 0.2.7

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.5.9` (`ceb31b94`)**:
  - не перебивать ручную стратегию desync эвристиками на cold-старте.
  - добавить udp_fake_payload, udp_out_range и udp_keep_socket в desync (#65).
  - Fix WDTT DialOptions detour propagation, VK cookie auth, chunked HTTP parsing, and srtp_mode/vk_token validation.
  - целочисленный bbr в smoltcp, tcp_congestion, фоллбэк портов mieru и защита fakeip lru.
  - добавить credit guard в masque и wireguard при падении стека (#64).

## 0.2.6

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.5.9` (`ceb31b94`)**:
  - не перебивать ручную стратегию desync эвристиками на cold-старте.
  - добавить udp_fake_payload, udp_out_range и udp_keep_socket в desync (#65).
  - Fix WDTT DialOptions detour propagation, VK cookie auth, chunked HTTP parsing, and srtp_mode/vk_token validation.
  - целочисленный bbr в smoltcp, tcp_congestion, фоллбэк портов mieru и защита fakeip lru.
  - добавить credit guard в masque и wireguard при падении стека (#64).

## 0.2.5

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.5.9` (`ceb31b94`)**:
  - не перебивать ручную стратегию desync эвристиками на cold-старте.
  - добавить udp_fake_payload, udp_out_range и udp_keep_socket в desync (#65).
  - Fix WDTT DialOptions detour propagation, VK cookie auth, chunked HTTP parsing, and srtp_mode/vk_token validation.
  - целочисленный bbr в smoltcp, tcp_congestion, фоллбэк портов mieru и защита fakeip lru.
  - добавить credit guard в masque и wireguard при падении стека (#64).

## 0.2.4

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.5.9` (`b14b18e5`)**:
  - добавить udp_fake_payload, udp_out_range и udp_keep_socket в desync (#65).
  - Fix WDTT DialOptions detour propagation, VK cookie auth, chunked HTTP parsing, and srtp_mode/vk_token validation.
  - целочисленный bbr в smoltcp, tcp_congestion, фоллбэк портов mieru и защита fakeip lru.
  - добавить credit guard в masque и wireguard при падении стека (#64).
  - убрать спин в egress_credit и починить полузакрытые tcp-сессии в туннелях (#64).

## 0.2.3

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.5.9` (`b14b18e5`)**:
  - добавить udp_fake_payload, udp_out_range и udp_keep_socket в desync (#65).
  - Fix WDTT DialOptions detour propagation, VK cookie auth, chunked HTTP parsing, and srtp_mode/vk_token validation.
  - целочисленный bbr в smoltcp, tcp_congestion, фоллбэк портов mieru и защита fakeip lru.
  - добавить credit guard в masque и wireguard при падении стека (#64).
  - убрать спин в egress_credit и починить полузакрытые tcp-сессии в туннелях (#64).

## 0.2.2

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.5.8` (`ea264337`)**:
  - Fix WDTT DialOptions detour propagation, VK cookie auth, chunked HTTP parsing, and srtp_mode/vk_token validation.
  - целочисленный bbr в smoltcp, tcp_congestion, фоллбэк портов mieru и защита fakeip lru.
  - добавить credit guard в masque и wireguard при падении стека (#64).
  - убрать спин в egress_credit и починить полузакрытые tcp-сессии в туннелях (#64).
  - релиз 0.5.7: сквозной ipv6 и fakeipv6, стабильность desync и кэш-узлов, устранение утечек и защита flash.

## 0.2.1

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.5.8` (`ea264337`)**:
  - Fix WDTT DialOptions detour propagation, VK cookie auth, chunked HTTP parsing, and srtp_mode/vk_token validation.
  - целочисленный bbr в smoltcp, tcp_congestion, фоллбэк портов mieru и защита fakeip lru.
  - добавить credit guard в masque и wireguard при падении стека (#64).
  - убрать спин в egress_credit и починить полузакрытые tcp-сессии в туннелях (#64).
  - релиз 0.5.7: сквозной ipv6 и fakeipv6, стабильность desync и кэш-узлов, устранение утечек и защита flash.

## 0.2.0

### Новые возможности и улучшения

- **Подсистема чистого DNS (`DoH` / `DoT` / `UDP`), бенчмарк и тест скорости (`v3` -> `v4`)**:
  - Реализованы встроенные транспорты `DoH` (`RFC 8484` поверх собственного `1-RTT TLS 1.3` потока из `tachyon-core` без новых внешних крейтов), `DoT` (`RFC 7858` с 8-слотовым keep-alive `LruCache`) и нестандартный `UDP` (`:1253`, `:5353`), перехват `IPv4` + `IPv6` `UDP/53` в `TUN`, десинхронизация шифрованного DNS (`desync_doh_dot` через `TlsRec` + `FakeSplit`), раздельная маршрутизация `.ru` / внутренних зон (`split_local_ru`), режимы `Parallel` / `Sequential` failover, `Turbo Cache` и фильтр `FakeIP`.
  - Добавлены ответы `SOA` authority (`RFC 2308`) для `NODATA` / `NXDOMAIN`, синтетический резолв обратных зон `PTR` (`*.in-addr.arpa` / `*.ip6.arpa`), параллельный запрос `A` + `AAAA` (`tokio::join!`) и очистка `ipv4hint` / `ipv6hint` в записях `TYPE 64/65` (`SVCB` / `HTTPS`).
  - Добавлена вкладка **`DNS`** с 2-фазным бенчмарком, авторекомендацией параметров (`compute_dns_recommendation`), многодоменным тестом скорости и быстрым переключением в палитре `Ctrl+K` и `StatusBar`.

- **Сетевой стек `smoltcp` с целочисленным BBR и гибкий тюнинг (`tachyon-core v0.5.7`)**:
  - В `vendor/smoltcp` перенесён целочисленный контроллер перегрузки **`BBR`** и поддержка **`Reno`**, подключено динамическое автотюнинг-окно TCP-сокетов (`set_auto_tune_max`), реальный детектор железа `HardwareProfile::detect()` (ОЗУ / CPU и экспоненциальный учёт RTT) и `WAN TCP_KEEPALIVE`.
  - В `TUN` добавлен `MssClamp` с разбором цепочек заголовков расширения `IPv6` (`RFC 8200` / `RFC 1624`), перенесена гонка адресов `RFC 8305` (`Happy Eyeballs v2`) и настраиваемые `MTU` / `IPv6` с автоматическим перезапуском TUN при изменении.
  - В интерфейсе добавлена панель **`Network Stack & Tuning`** с телеметрией железа и пресетами в один клик (`Turbo 4K` / `Default`), а в `StatusBar` выведен кликабельный индикатор активного `CC`.

- **Потоковая верификация `192 KiB`, `QUIC Initial` десинхронизация и защита от регрессий**:
  - Реализована десинхронизация `QUIC Initial` на чистом Rust (`RFC 9001` / `RFC 9369`), хост-ориентированный быстрый failover (`is_quic_dead_for_target`), адаптация `TTL` при низком `RTT < 15 ms` для близких медиа-узлов и ротация нейтральных `SNI`; отключать `QUIC` по умолчанию для видеопотоков больше не требуется.
  - В Генераторе добавлен режим верификации длинных потоков **`192 KiB`** (`probe_desync_https_stream`), в Конструкторе — выбор эталонного `SNI` из `WHITE_SNI_POOL` и произвольного `Fake Payload (Hex)`.
  - Устранена несовместимость профилей Cloudflare/Discord с `MSG_OOB` (#16, #17) и сторонними `SNI` (#11, #15), исключено удушение высокобитрейтных потоков (`googlevideo.com`) узким окном (#23), добавлены альтернативные порты Cloudflare (`2053, 2083, 2087, 2096, 8443`), изоляция `Discord Voice` UDP (`19294-19344, 50000-50100`, `TTL=3`) и безопасный откат отсутствующих `profile:<id>` в `Auto` вместо `TCP RST`.

## 0.1.6

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.5.7` (`9b0ed3de`)**:
  - релиз 0.5.7: сквозной ipv6 и fakeipv6, стабильность desync и кэш-узлов, устранение утечек и защита flash.
  - исправить разбор ссылок, валидацию и хранение портов mieru.
  - релиз 0.5.6: разбор cps-цепочек amneziawg с +/<c> и плоские поля wireguard endpoint.
  - склеить модули нативного tailscale, статистику пиров, split-dns и откат перезагрузки.
  - переработать локальный движок tailscale на событийный цикл, split-dns, icmp и peerapi.

## 0.1.5

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.5.7` (`9b0ed3de`)**:
  - релиз 0.5.7: сквозной ipv6 и fakeipv6, стабильность desync и кэш-узлов, устранение утечек и защита flash.
  - исправить разбор ссылок, валидацию и хранение портов mieru.
  - релиз 0.5.6: разбор cps-цепочек amneziawg с +/<c> и плоские поля wireguard endpoint.
  - склеить модули нативного tailscale, статистику пиров, split-dns и откат перезагрузки.
  - переработать локальный движок tailscale на событийный цикл, split-dns, icmp и peerapi.

## 0.1.4

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.5.7` (`9b0ed3de`)**:
  - релиз 0.5.7: сквозной ipv6 и fakeipv6, стабильность desync и кэш-узлов, устранение утечек и защита flash.
  - исправить разбор ссылок, валидацию и хранение портов mieru.
  - релиз 0.5.6: разбор cps-цепочек amneziawg с +/<c> и плоские поля wireguard endpoint.
  - склеить модули нативного tailscale, статистику пиров, split-dns и откат перезагрузки.
  - переработать локальный движок tailscale на событийный цикл, split-dns, icmp и peerapi.

## 0.1.3

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.5.6` (`11963e9c`)**:
  - релиз 0.5.6: разбор cps-цепочек amneziawg с +/<c> и плоские поля wireguard endpoint.
  - склеить модули нативного tailscale, статистику пиров, split-dns и откат перезагрузки.
  - переработать локальный движок tailscale на событийный цикл, split-dns, icmp и peerapi.
  - доработать stun, derp, disco, wireguard и exit node в tailscale.
  - обновить control-plane и netmap нативного tailscale (ts2021, followup, backoff и split-dns).

## 0.1.2

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.5.5` (`551f06ed`)**:
  - склеить модули нативного tailscale, статистику пиров, split-dns и откат перезагрузки.
  - переработать локальный движок tailscale на событийный цикл, split-dns, icmp и peerapi.
  - доработать stun, derp, disco, wireguard и exit node в tailscale.
  - обновить control-plane и netmap нативного tailscale (ts2021, followup, backoff и split-dns).
  - релиз 0.5.3: фиксы desync для apple/android tv и ipv6, снижение расхода cpu/ram и записей cache.db.

## 0.1.1

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.5.4` (`551f06ed`)**:
  - склеить модули нативного tailscale, статистику пиров, split-dns и откат перезагрузки.
  - переработать локальный движок tailscale на событийный цикл, split-dns, icmp и peerapi.
  - доработать stun, derp, disco, wireguard и exit node в tailscale.
  - обновить control-plane и netmap нативного tailscale (ts2021, followup, backoff и split-dns).
  - релиз 0.5.3: фиксы desync для apple/android tv и ipv6, снижение расхода cpu/ram и записей cache.db.

## 0.1.0

### Исправления и улучшения

- **Синхронизация ядра десинхронизации с `tachyon-core v0.5.3`**:
  - Перенесены улучшения движка адаптивной доставки трафика из апстрима `tachyon-core v0.5.3`: устойчивая обработка длительных потоковых сессий `HTTP/2` во время пауз буферизации, восстановленный приоритет полноразмерного масштабирования TCP-окна при первичном подборе и увеличенное окно ожидания многосегментных клиентских приветствий `TLS 1.3`.
  - Внедрено двухстековое ускорение установки соединений (`Happy Eyeballs` для `IPv6` и `IPv4` с учётом `DialOptions::fallback_delay`, `parallel`, `domain_strategy` и `connect_timeout`), а также сокращение лишнего копирования входящего трафика `IPv6` на служебные raw-сокеты на Linux.
- **Обновление слоя совместимости `upstream_compat` и кроссплатформенной сборки**:
  - В `upstream_compat` и корневые реэкспорты добавлены модули `dns` (`Strategy`, `DnsServiceStub`, `current()`) и `hardware` (`HardwareProfile::detect()`), реализованы функции `dial_serial`, `dial_fast_fallback` и корректная фильтрация `wscale` при предконнектном сжатии TCP-окна в `connect_tcp_addr_with_window`.
  - В `src/desync/mod.rs` актуализирована инициализация `DialOptions`, а в `src/updater.rs` устранено предупреждение компилятора `unused_mut` на Unix-платформах (`Linux` / `macOS`).

## 0.0.13

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.5.3` (`74422a0e`)**:
  - релиз 0.5.3: фиксы desync для apple/android tv и ipv6, снижение расхода cpu/ram и записей cache.db.
  - релиз 0.5.2: протокол wdtt/csqtt v3, ускорение фейловера urltest и сборка i386_pentium4.
  - релиз 0.5.1: адаптация под железо 64m..2g+, ускорение h2/quic и фикс discord voice в desync.
  - fptn: сериализация YaFF, пулинг SessionID и серверный RealityMode2.
  - учёт активного времени в DesyncWatchdog и платформенные cap-breakers.

## 0.0.12

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.5.3` (`74422a0e`)**:
  - релиз 0.5.3: фиксы desync для apple/android tv и ipv6, снижение расхода cpu/ram и записей cache.db.
  - релиз 0.5.2: протокол wdtt/csqtt v3, ускорение фейловера urltest и сборка i386_pentium4.
  - релиз 0.5.1: адаптация под железо 64m..2g+, ускорение h2/quic и фикс discord voice в desync.
  - fptn: сериализация YaFF, пулинг SessionID и серверный RealityMode2.
  - учёт активного времени в DesyncWatchdog и платформенные cap-breakers.

## 0.0.11

### Исправления и улучшения

- **Автоматическая синхронизация с апстримным движком `tachyon-core v0.5.2` (`6f4ef3f0`)**:
  - релиз 0.5.2: протокол wdtt/csqtt v3, ускорение фейловера urltest и сборка i386_pentium4.
  - релиз 0.5.1: адаптация под железо 64m..2g+, ускорение h2/quic и фикс discord voice в desync.
  - fptn: сериализация YaFF, пулинг SessionID и серверный RealityMode2.
  - учёт активного времени в DesyncWatchdog и платформенные cap-breakers.
  - core-runtime, core-config: adaptive desync 24 recipes, anticheat-safe Windows process lookup, SNI/Host tracking, AmneziaWG 3.1.

## 0.0.10

### Исправления и улучшения

- **Сквозная верификация приёма `> 32 КиБ` в Генераторе, Конструкторе и проверке сервисов (`tachyon-core v0.5.1`)**:
  - Внедрена конвейерная 1-RTT проверка `TLS 1.3` + `HTTP/1.1 keep-alive` на чистом Rust (`X25519` + `SHA256`/`SHA384` + `AES-GCM`/`ChaCha20-Poly1305`) с обязательным чтением более `32 КиБ` (`33 КиБ`) полезных данных после рукопожатия.
  - Рецепты, проходящие `ServerHello`, но обрываемые или замораживаемые промежуточными сетевыми узлами на пороге `16 КиБ`, получают статус `CAP <32K` (`ProbeStatus::Cap16k`) и не закрепляются в качестве рабочих.
- **Discord Voice и индивидуальные параметры `UDP порты` / `UDP TTL` в списках**:
  - В параметры каждого списка (`ListProfile`) и карточки/редактор вкладки **«Списки»** добавлены поля **`UDP порты`** и **`UDP TTL`** с автоматическим обновлением профиля `discord` на диапазоны голосовых медиа-узлов `19294-19344, 50000-50100` и `TTL = 3`.
  - В режиме `Авто` некалиброванный стартовый `TTL` профайлинговых UDP-датаграмм снижен с `6` до безопасного `3` (потолок ступенчатой серии `TTL <= 4`), что предотвращает дохождение подменного `STUN`-пакета до близких голосовых серверов и ошибку несовпадения `SSRC` в `WebRTC`.
- **Поддержка `wsize=1` и `TCP Window Scale` (`scale=1`) для `googlevideo.com`**:
  - Реализовано управление множителем масштабирования окна `TCP Window Scale` (`wscale: 0..14`) и предконнектным сжатием приёмного окна до отправки `SYN` с автоматическим восстановлением штатного окна после `ServerHello`.
  - Актуализирован рецепт `#23` (`MultiDisorder + wsize=1:scale=1` с разрезом `midsld`, `AutoTTL` и клоном без `SNI`), а в Конструктор стратегий добавлены селектор `scale` (`WSopt`) и быстрый пресет `googlevideo (wsize=1:scale=1)`.
- **Сброс кэша `AdaptiveBrain` из интерфейса и защита от пустых записей**:
  - На вкладках **«Авто»**, **«Генератор»** и в палитре команд **`Ctrl+K`** добавлены кнопки **«Сбросить домен»** и **«Сбросить весь кэш»** с немедленной атомарной записью кэша на диск и очисткой счётчиков сбоев домена.
  - Исключено сохранение в постоянный кэш неактивных записей-заглушек (`DesyncMode::None` / `255`) при сбоях сети или аварийном отключении питания.
- **Применение доменных и IP-списков поверх встроенного игрового байпаса**:
  - В фильтр процессов добавлена включённая по умолчанию настройка **«Доменные списки поверх игрового байпаса»** (`lists_override_game_bypass`): основной трафик игровых клиентов и все домены авторизации античитов продолжают идти напрямую (`Прямое`), тогда как обращения к доменам и подсетям из активных списков (например, `cloudfront.net` для загрузки обновлений) обрабатываются по правилам соответствующего списка без десинхронизации всего процесса `.exe`.

## 0.0.9

### Исправления и улучшения

- **Самообучающееся ядро десинхронизации `tachyon-core` (24 TCP и 6 UDP рецептов)**:
  - Матрица адаптивной десинхронизации расширена с 16 до **24 TCP-рецептов** (`#16` `OOB Urgent`, `#17` `Disoob + TlsRec + wsize=64`, `#18` `MultiSplit + SeqOvl=210`, `#19` `FakeSplit sni_del + DataNoAck`, `#20` `MultiDisorder bin_noise`, `#21` `FakeDisorder SYNData + PadEncap`, `#22` `FakeSplit + TlsRec + wsize=64`, `#23` `7-Point MultiDisorder AutoTTL + sni_del`) и с 4 до **6 UDP-рецептов** (24-байтные псевдослучайные датаграммы и многошаговый `TTL 2..5`).
  - Внедрены целочисленный статистический селектор `RecipeStats` (оценка вероятности успеха и `EWMA RTT` без плавающей точки и аллокаций в горячем пути), пассивный профиль сетевого маршрута `IspFingerprint` в `cache.db`, межузловое `/24`-обучение для соседних доменов CDN и проверка эха `SessionID` в `ServerHello` TLS 1.3 для отсева подменных ответов промежуточных сетевых узлов.
- **Стабильность долгоживущих соединений, Discord и Генератора стратегий**:
  - Потоковый релей переведён на единый апстримный сторож `DesyncWatchdog` с вычитанием интервалов простоя (`active_elapsed`) и живым закреплением рецепта на пороге `256 КиБ`, что исключает ложные разрывы простаивающих пулов `HTTP/2 keep-alive` и сессий `Discord Gateway WebSocket`.
  - Штатные короткие транзакции (`REST JSON`, `WebSocket Upgrade`, прикладной ответ `>= 96 Б`) больше не вызывают ложную отбраковку рабочего рецепта на контрольном окне `32 КиБ`.
  - В **Генераторе стратегий** добавлен полный прогон по 24 рецептам с автоматическим поиском нестандартных комбинаций параметров при нулевом результате, а анализатор ответа `ServerHello` корректно распознаёт комбинированные пакеты `TLS 1.3` с записью `0x17 ApplicationData`.
  - В режиме `TUN` реализована отправка `ICMP / ICMPv6 Destination Unreachable (Port Unreachable)` при отключённом `QUIC UDP/443` для мгновенного переключения клиентов на `TCP/TLS` без ожидания сетевого таймаута.
  - Оптимизировано удержание памяти таблицы счётчиков ошибок домена (`shrink_to(256)` после очистки всплесков) и исключены лишние системные вызовы сопоставления процессов в режиме несистемного прокси.

## 0.0.8

### Исправления и улучшения

- **Множественные именованные профили в Генераторе и Конструкторе стратегий**:
  - Поддержка сохранения произвольного числа независимых пользовательских профилей десинхронизации (`NamedCustomProfile`, до 64 профилей) вместо единственного глобального слота: кнопка **`+ В мои профили`** в карточке результатов Генератора и панель **«Мои профили»** в Конструкторе (создание, загрузка, обновление и удаление).
  - Каждый сохранённый профиль (`[Профиль] <Имя>`) можно независимо назначить любому списку доменов/подсетей, отдельному процессу `.exe` или маршруту по умолчанию («Вне списков») с полной обратной совместимостью формата `state.json` и резервных копий JSON.
- **Обновлённый инструментальный интерфейс (компоненты в стиле `gpui-kit`)**:
  - **5 встроенных цветовых тем** в верхней рамке окна (`Graphite`, `Ayu Dark`, `TokyoNight`, `Catppuccin`, `Gruvbox`) с мгновенным переключением токенов поверхности и акцента.
  - **Палитра быстрых команд (`Ctrl+K` / `F1`)**: поиск с клавиатуры по действиям управления, режимам перехвата, темам, всем 16 рецептам и сохранённым пользовательским профилям.
  - **Нижняя приборная строка состояния (`StatusBar`)**: 3 зоны в реальном времени (режим перехвата, Чистый DNS, счётчик верифицированных доменов `32K`, последняя запись журнала, аптайм и скорость `RX/TX`).
  - **Стек неблокирующих уведомлений (`Toast`)**, капсульные переключатели (`Switch`), сортировка столбцов таблицы активных потоков (`Время`, `Процесс`, `Узел`, `Трафик`) и живой текстовый поиск по журналу событий.

## 0.0.7

### Исправления и улучшения

- **Копирование журнала событий и диагностических отчётов**:
  - В шапку вкладки **«Журнал»** (`Event Log`) добавлена кнопка **`Копировать лог`** (`Copy Log`) со статусом подтверждения **`Скопировано ✓`**, формирующая полный срез событий с диагностической шапкой состояния.
  - Строки журнала переведены в выделяемый режим (`selectable`) для произвольного выделения мышью (`Ctrl+C`), снабжены кнопкой копирования отдельной записи и контекстным меню правого клика.
  - В карточку результатов **Генератора стратегий** (`Конструктор`) добавлена кнопка **`Копировать отчёт`** (`Copy Report`), копирующая сводку проверки всех 16 рецептов по выбранному домену.
- **Синхронизация с ядром `tachyon-core v0.4.9`**:
  - Адаптивный селектор `AdaptiveBrain` с поддержкой резервных рецептов (`backup_recipe_id`), ускоренным выходом при зависании на пороге 16 КиБ и стековыми без-аллокационными ключами `InlineKey<96>`.

## 0.0.6

### Исправления и улучшения

- **Скрытие фоновых консольных окон при автообновлении на Windows**:
  - Все дочерние вызовы системных утилит (`curl`, `tar`) при фоновой проверке `GitHub Releases`, скачивании и распаковке обновлений в [`src/updater.rs`](src/updater.rs) переведены на запуск с флагом `CREATE_NO_WINDOW` (`0x0800_0000`), что полностью устраняет кратковременное появление пустого консольного окна в `release`-сборках.
- **Формирование описания релиза в CI**: исключено дублирование истории предыдущих версий из `CHANGELOG.md` при генерации примечаний к релизу в `GitHub Actions`.

## 0.0.5

### Исправления и улучшения

- **Встроенная система автоматического обновления программы (`Auto-Updater`)**:
  - Автоматическая фоновая проверка выхода новых релизов на `GitHub Releases` при запуске программы и кнопка быстрого обновления **`Обновить vX.Y.Z`** (`Update vX.Y.Z`) непосредственно в верхней рамке окна.
  - Раздел **«Обновление программы»** в окне «О программе» с просмотром списка изменений нового релиза, проверкой доступности обновлений в один клик и установкой новой версии без ручного скачивания архивов.
  - Запросы к `GitHub API` и скачивание пакетов обновления автоматически маршрутизируются через активный локальный контур десинхронизации (`SOCKS5 127.0.0.1:<port>`) с резервным переключением на прямое соединение.
  - Обязательная криптографическая сверка контрольной суммы `SHA-256` (реализация FIPS 180-4 на чистом Rust) по файлу `SHA256SUMS` перед атомарной заменой исполняемого файла и автоматическим перезапуском приложения на Windows, Linux и macOS.
- **Синхронизация с ядром `tachyon-core v0.4.8`**: актуализирована привязка к релизу апстримного ядра и отслеживание тегов `core-tag` в автоматическом конвейере релизов.

## 0.0.4

### Исправления и улучшения

- **Синхронизация с апстримным движком `tachyon-core v0.4.7` и релеем десинхронизации**:
  - В потоковый релей (`SOCKS5 / HTTP` и `TUN`) внедрён 500-мс сторож зависаний в окне `32 КиБ` (`cap window`) и при повторных запросах внутри соединения (`mid-stream stall`), а также мгновенное продвижение рецепта в статус `32K OK` на лету без ожидания закрытия сокета.
  - Полная энтропия на проводе в пакетах `tlsspoof` и подменных `ClientHello` / `QUIC Initial`: криптостойкий 16-байтный дайджест `TCP MD5`, сохранение опции `RFC 7323 TSopt`, ненулевой `IPv4 ID` с флагом `DF`, свежие ключи `X25519` / `ML-KEM` на каждый пакет и исключение коллизий пользовательского профиля с рецептом `#0`.
  - Детекция заморозки потока после рукопожатия на объёме `< 32 КиБ` (например, `5402 Б`) с автоматической ротацией альтернативных IP-адресов узла (`resolve_for_dial` + `peer_ip_failures`).
  - Исключены синхронные перезаписи `cache.db` на каждый пакет телеметрии, что снижает нагрузку на процессор и диск при интенсивном трафике.
- **Автоматический выпуск релизов при обновлении ядра `tachyon-core`**: сборочный конвейер `GitHub Actions` теперь автоматически принимает сигнал `repository_dispatch` (`core-updated`) при выходе нового релиза в закрытом репозитории `tachyon-core-src` (а также проверяет обновления по расписанию), инкрементирует версию `tachyon-desync` и собирает релизные пакеты для Windows, Linux и macOS.

## 0.0.3

### Исправления и улучшения

- **Усиленный адаптивный движок десинхронизации (`AdaptiveBrain` в `tachyon-core` / `tachyon-desync`)**:
  - Точная вставка срочного байта `MSG_OOB` (`URG` + `Urgent Pointer`) непосредственно в позицию разреза SNI (`MidSld` / `SniExtPlus1`) вместо смещения `0`.
  - Устранено вырождение рецептов `FakeSplit` (`#0, #2, #5, #7, #14`) и `MultiDisorder` (`#8, #10, #13`) на пользовательских сокетах без `SOCK_RAW` (Windows / macOS): задействованы инжекция `MSG_OOB`, аппаратный `TTL=1` с вызовом `RFC 5681 Fast Retransmit` для внеочередной доставки до 7 сегментов SNI и временное ограничение окна приёма TCP (`wsize = 64`).
  - Детекция тихих обрывов после 16 КБ с зависанием потока до 30 секунд (`report_transfer_outcome`) и мгновенная проверка приёмной очереди сокета на отложенные `TCP RST` / `EOF` сразу после получения `ServerHello`.
- **Защита верифицированных профилей (`32K OK`) от ложного сброса и полное сохранение телеметрии в `cache.db`**:
  - Домены, прошедшие порог `32 KiB`, закрепляются со скользящим окном актуальности 24 часа и не сбрасываются из-за одиночных клиентских отмен загрузки, перемотки потокового видео или закрытия вкладок браузера.
  - Пробные подключения к соседним CDN-узлам без подтверждения `32 KiB` больше не перезаписывают проверенный рецепт родительского домена (`eTLD+1`), а для разных `/24` подсетей одного сервиса сохраняются независимые подсетевые профили.
  - В `cache.db` между перезапусками сохраняются как L1/L2-профили доменов (включая `banned_mask`), так и телеметрия хопов подсетей (`/24`, `/48`) и зафиксированные UDP/QUIC-рецепты.
- **Единый 5-tuple для UDP/QUIC в `TUN` и резервирование IP из Clean DNS**:
  - Профайлинговые UDP-дейтаграммы с малым `TTL` отправляются из того же самого NAT-сокета, что и полезный поток (единый `(src_ip, src_port, dst_ip, dst_port, UDP)`), с немедленным восстановлением рабочего `TTL = 64` и передачей телеметрии в селектор UDP-рецептов.
  - При недоступности основного IP-адреса во время автоподбора выполняется автоматическое переключение на альтернативные IP-адреса из кэша Clean DNS.
- **Адаптивная вёрстка главной вкладки**: список «Закреплённые домены» переведён в полноширинный одноколоночный режим без обрезки длинных имён хостов, а сетка карточек сервисов автоматически перестраивается в один столбец при малой ширине окна.

## 0.0.2

### Исправления и улучшения

- **Совместимость с ядерными античитами и мультиплеерными играми (`RICOCHET` / Call of Duty, `EasyAntiCheat`, `BattlEye`, `Riot Vanguard`, `FACEIT`, `EA AntiCheat`)**: устранена проблема, из-за которой античит `RICOCHET` и защищённые игры не запускались при активном `Tachyon Desync`. Определение процессов-владельцев сетевых сокетов переведено в полностью бесконтактный режим без открытия системных дескрипторов процессов, а трафик античитов, игровых клиентов и серверов авторизации (`Demonware`, `Battle.net`, `Activision`, `EasyAntiCheat`, `BattlEye`, `FACEIT`) автоматически направляется напрямую без модификации пакетов.
- **Сохранение внешнего порта (`Full-Cone NAT`) и стабильная доставка UDP в режиме `TUN`**: устранена смена исходящего порта на каждом UDP-пакете и обрыв входящих UDP-потоков после первого ответа сервера при работе через виртуальный адаптер `TUN`. Игровые сессии, `STUN`, `DTLS`, голосовые каналы и `WebRTC` теперь сохраняют постоянный внешний порт на протяжении всей сессии.
- **Мгновенные ответы `DNS` для записей `AAAA` / `HTTPS` / `SRV`**: устранена задержка `1.6 с` при разрешении доменных имён по протоколу IPv6 и служебным типам DNS-записей в режиме системного перехвата `TUN`.
- **Интерфейс и блок закреплённых доменов**: увеличена рабочая область списка закреплённых доменов на главной вкладке с компактной двухколоночной сеткой и счётчиком доменов в заголовке, убрана дублирующая кнопка выхода из верхней рамки окна, а ссылки в окне «О программе» сделаны напрямую кликабельными без перекрывающих кнопок.

## 0.0.1

### Исправления и улучшения

- **Первый публичный релиз Tachyon Desync (`v0.0.1`) для Windows, Linux и macOS**: автономное кроссплатформенное десктопное приложение для адаптивной доставки трафика, фрагментации TLS-записей и пакетной десинхронизации L3/L4/L7 с нативным аппаратно-ускоренным интерфейсом на базе OpenGL (без WebView2, Electron и браузерных фоновых процессов).
- **Собственная кастомная рамка окна (`Custom Window Frame`) и окно «О программе»**: безрамочное окно с векторными кнопками управления (`Свернуть`, `Развернуть / Восстановить`, `Закрыть`), перетаскиванием за шапку, двойным кликом для разворачивания, захватом изменения размера по 8 граням и углам, а также окном `О программе` (`About`) со ссылкой на официальный репозиторий `https://github.com/Dushnilin/tachyon-desync`.
- **Двуязычный интерфейс (`RU` / `EN`) и свёрнутые по умолчанию категории**: мгновенное переключение между русским и английским языками из заголовка окна с сохранением выбора между перезапусками; блок сервисов и категорий на главной вкладке по умолчанию компактно свёрнут и открывается в один клик.
- **Трёхуровневый адаптивный селектор (`AdaptiveBrain L1–L3`) и гейт 32 КиБ**: автоматический перебор 16 встроенных TCP-рецептов и 4 UDP/QUIC-рецептов с верификацией реального приёма не менее 32 КиБ полезных данных после рукопожатия, памятью лучшего рецепта по домену на 7 суток (`L1`), кэшем подсети `/24` (`L2`), глобальным рейтингом канала (`L3`) и фоновым переобучением при серии сбросов (`TCP RST`).
- **Нативный перехват трафика на Windows, любом Linux и любом macOS (`TUN L3` + `SOCKS5/HTTP`)**:
  - **Windows 10 / 11 (`x86_64`)**: виртуальный L3-адаптер `Wintun` со встроенным драйвером, привязкой исходящих сокетов (`IP_UNICAST_IF`) и сопоставлением сокетов по процессам (`IP Helper API`).
  - **Linux (любой дистрибутив, `x86_64` и `ARM64`)**: системный интерфейс `/dev/net/tun` с маршрутизацией без петель (`SO_MARK = 0x2022`, `ip rule fwmark`), пакеты `.deb` (с автоматической выдачей `cap_net_admin,cap_net_raw+eip`) и универсальные архивы `.tar.gz`, сопоставление сокетов через `/proc/net/{tcp,udp}` и `/proc/<pid>/fd`.
  - **macOS 11+ (Apple Silicon `M1–M4` и Intel `x86_64`)**: ядерный сокет `utun` (`PF_SYSTEM` / `com.apple.net.utun_control`), привязка исходящих сокетов к физическому интерфейсу (`IP_BOUND_IF`), универсальный образ `tachyon-desync-macos-universal.dmg` (`Tachyon Desync.app`) и сопоставление процессов через `lsof` / `ps`.
- **Чистый DNS, локальный `hosts`, авто-калибровка TTL и экспорт профилей**: встроенный резолвер через нестандартные порты (`:1253` / `:5353`) и резервные узлы (`1.1.1.1`, `8.8.8.8`), локальная привязка `домен=IP` без изменения системного файла `hosts`, активный поиск оптимального `Auto-TTL` в диапазоне хопов `2..10`, проверка доступности 6 ключевых сервисов и полный экспорт/импорт конфигурации в один JSON-файл.
