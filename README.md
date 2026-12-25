<div align="center">

<p>
  <a href="README.md"><img src="https://img.shields.io/badge/Язык-Русский-0f172a?style=for-the-badge&logoColor=white" alt="Русский"></a>
  <a href="README.en.md"><img src="https://img.shields.io/badge/Language-English-1e293b?style=for-the-badge&logoColor=white" alt="English"></a>
</p>

<img src="assets/readme/hero-board.svg" width="100%" alt="Tachyon Desync — кроссплатформенный десктопный движок адаптивной десинхронизации пакетов L3/L4/L7">

<p>
  <a href="https://github.com/Dushnilin/tachyon-desync/releases/latest"><img src="https://img.shields.io/badge/release-v0.3.18-38bdf8?style=flat-square&labelColor=0f172a" alt="Release v0.3.18"></a>
  <img src="https://img.shields.io/badge/Rust-2024_Edition-f97316?style=flat-square&logo=rust&logoColor=white&labelColor=0f172a" alt="Rust 2024">
  <img src="https://img.shields.io/badge/UI-Native_OpenGL_(egui)-38bdf8?style=flat-square&labelColor=0f172a" alt="Native OpenGL UI">
  <img src="https://img.shields.io/badge/Capture-Wintun_%7C_utun_%7C_tun_L3_%2B_SOCKS5-10b981?style=flat-square&labelColor=0f172a" alt="Wintun + utun + tun L3 + SOCKS5">
  <img src="https://img.shields.io/badge/OS-Windows_%7C_Linux_%7C_macOS-6366f1?style=flat-square&labelColor=0f172a" alt="Windows | Linux | macOS">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-proprietary%20binary-232325?style=flat-square&labelColor=0f172a" alt="License"></a>
</p>

<p>
  <strong>Нативный кроссплатформенный десктопный комплекс адаптивной доставки трафика, фрагментации TLS-записей и пакетной десинхронизации L3/L4/L7 для Windows, любого Linux и любого macOS.</strong><br>
  Трёхуровневый селектор <code>AdaptiveBrain L1–L3</code> (42 TCP + 6 UDP рецепта) · гейт верификации <code>32 / 192 КиБ</code> · виртуальный адаптер <code>Wintun / utun / tun L3</code> (IPv4 + IPv6) со стеком <code>smoltcp</code> (<code>BBR</code>/<code>CUBIC</code>/<code>Reno</code>) · фильтрация по процессам (PID) · чистый DNS (<code>DoH</code> / <code>DoT</code> / <code>UDP</code> + бенчмарк) · отдельный консольный бинарник <code>tachyon-desync-cli</code> + локальный IPC · авто-калибровка TTL · собственная рамка окна на <code>OpenGL</code>.
</p>

<p>
  <a href="#быстрый-старт-и-готовые-сборки">Быстрый старт</a> ·
  <a href="#ключевые-возможности-и-интерфейс">Возможности</a> ·
  <a href="#конвейер-десинхронизации-и-42-рецепта">Рецепты L1–L3</a> ·
  <a href="#режимы-перехвата-и-маршрутизация-по-процессам">TUN L3 и процессы</a> ·
  <a href="#интерфейс-командной-строки-cli-и-горячие-клавиши">CLI</a> ·
  <a href="#сборка-из-исходного-кода">Сборка</a>
</p>

</div>

<p align="center">
  <img src="assets/readme/metrics-board.svg" width="100%" alt="Ключевые инженерные показатели Tachyon Desync">
</p>

<p align="center">
  <img src="assets/readme/pipeline.svg" width="100%" alt="Архитектура конвейера перехвата и десинхронизации пакетов">
</p>

---

<p align="center">
  <img src="assets/readme/section-overview.svg" width="100%" alt="Ключевые возможности и интерфейс">
</p>

## Ключевые возможности и интерфейс

**Tachyon Desync** объединяет низкоуровневый движок пакетной десинхронизации с компактным графическим интерфейсом в инструментальной графитовой палитре (`Graphite Dark`):

- **Собственная рамка окна (`Custom Window Frame`) и аппаратный рендеринг (`OpenGL / glow`)**: окно рисуется напрямую видеокартой без системных декораций ОС — с векторными кнопками управления (`—`, `□`, `✕`), перетаскиванием за заголовок, разворачиванием по двойному клику, изменением размера за любую из 8 граней, окном **«О программе» (`About`)**, мгновенным переключением языков **`RU` / `EN`** и сворачиванием в системный трей.
- **Трёхуровневый селектор `AdaptiveBrain L1–L3`**:
  - **`L1` (память домена, TTL 7 суток)**: мгновенно применяет проверенный рабочий рецепт для конкретного хоста (`SNI` / `Host`) из энергонезависимого кэша `runtime-state.json`.
  - **`L2` (память подсети `/24`)**: если новый поддомен обращается к уже известной серверной подсети `/24`, автоматически подставляет рецепт этой подсети без лишнего перебора.
  - **`L3` (глобальный рейтинг канала)**: ранжирует все 42 рецепта по целочисленной статистике `RecipeStats` (вероятность успеха + `EWMA RTT`) и пассивному профилю маршрута `IspFingerprint`.
- **Контрольный гейт `32 КиБ` и защита от тихого сброса сессии**: рецепт признаётся рабочим и закрепляется за доменом только после подтверждённой прикладной передачи (как в боевом потоке с живым закреплением на `256 КиБ` и учётом интервалов тишины `active_elapsed`, так и при конвейерной 1-RTT `TLS 1.3` верификации `> 32 КиБ` / `192 КиБ` в Генераторе и Конструкторе). При серии сбросов (`TCP RST`) запускается автоматическое фоновое переобучение.
- **Чистый DNS (`DoH` / `DoT` / `UDP`), бенчмарк и локальный `hosts`**: встроенный резолвер поддерживает `DoH` (`RFC 8484`), `DoT` (`RFC 7858`, keep-alive) с десинхронизацией (`desync_doh_dot`), нестандартные UDP-порты (`77.88.8.8:1253`, `208.67.222.222:5353`), раздельную маршрутизацию локальных/`.ru` доменов (`split_local_ru`), `PTR` `.arpa`, `Turbo Cache`, 2-фазный бенчмарк с авторекомендацией и встроенный редактор `hosts` без изменения системных файлов.
- **Генератор стратегий, авто-калибровка TTL и визуализатор `ClientHello`**:
  - Активный перебор всех 42 рецептов для любого домена в один клик с верификацией чтения `> 32 КиБ` или потоковым зондом `192 КиБ`, измерением задержки (`RTT ms`), глубоким поиском комбинаций и сохранением именованных пользовательских профилей.
  - Поиск минимального рабочего `Auto-TTL` в диапазоне хопов `2..10` до целевого узла без доставки фейкового сегмента конечному серверу.
  - Пошаговая диаграмма нарезки `TLS ClientHello` (`SNI`, `SLD`, `midsld`, `endhost`, 7-точечный `Split`, `TlsRec`, `Fake`) и живой предпросмотр JSON-конфигурации.
- **10 преднастроенных категорий и маршрутизация по процессам**: готовые списки доменов и подсетей с индивидуальными `UDP портами` и `UDP TTL` (YouTube, Discord, Telegram, ИИ-платформы, стриминг, игровые сервисы, разработка, внутренние ресурсы), приоритет списков поверх встроенного игрового байпаса, выбор процессов в один клик и поддержка каскадной пересылки через внешний прокси (`SOCKS5://` или `HTTP://`).

| Вкладка интерфейса | Назначение и инструменты |
| :--- | :--- |
| **`Авто` (`Auto`)** | Сводные карточки (`Активные потоки`, `После десинка`, `Трафик RX/TX`, `Кэш доменов`), 60-секундный график телеметрии, панель **`Network Stack & Tuning`** (`BBR`/`CUBIC`, пресеты `Turbo 4K` / `Default`, автотюнинг буферов и MTU), настройка Чистого DNS и локального `hosts`, проверка 6 сервисов в один клик, панель категорий, таблица закреплённых доменов и сброс кэша `AdaptiveBrain`. |
| **`DNS`** | Настройка транспортов `DoH` / `DoT` / `UDP`, выбор `Parallel`/`Sequential` failover, `Turbo Cache`, `desync_doh_dot`, `split_local_ru`, 2-фазный бенчмарк с автонастройкой (`Применить по завершении`), многодоменный тест скорости и сброс DNS-кэша. |
| **`Потоки` (`Flows`)** | Живой монитор активных и недавних TCP/UDP сессий с отображением процесса, целевого домена/IP, применённого рецепта, счётчиков приёма/отдачи и кнопками быстрой отправки домена в Генератор или в список исключений (`Прямое`). |
| **`Генератор` (`Generator`)** | Автоматический подбор рецепта по 42 стратегиям (`32 / 192 КиБ`), калибровка оптимального `Auto-TTL` (`2..10` хопов), диаграмма разрезов `ClientHello`, именованные профили, сброс кэша и QUIC, сохранение SHA-256 чекпоинта и конструктор (`Split`, `TlsRec`, `Fake`, `Disorder`, `FakedSplit`, `FakedDisorder`, `FirstByte`, `OOB`, `wsize` / `scale`, пул SNI, `Fake Payload Hex`, `IPv6 Ext` / `ip6_routing` / `ah` / `finrst` / `tcb_teardown` / `pastseq` / `ipfrag`, `udp_fake_payload` / `udp_out_range` / `udp_keep_socket`). |
| **`Списки` (`Lists`)** | Управление фильтрацией по процессам и работой списков поверх игрового байпаса, индивидуальная привязка стратегии к процессу, каскадный прокси (`Upstream SOCKS5/HTTP`), экспорт/импорт бэкапа и редактирование 10 списков доменов/CIDR (`UDP порты`, `UDP TTL`). |
| **`Журнал` (`Logs`)** | Сворачиваемый рейтинг 42 рецептов на канале (`L3 Scoreboard`), фильтрация событий по категориям (`desync`, `tun`, `proxy`, `quic`, `probe`, `system`), копирование лога и полного диагностического отчёта (`DiagnosticReport`) в буфер обмена. |

---

<p align="center">
  <img src="assets/readme/section-pipeline.svg" width="100%" alt="Конвейер десинхронизации и 42 рецепта">
</p>

## Конвейер десинхронизации и 42 рецепта

При установке соединения в режиме **`Авто (42 рецепта)`** движок анализирует первое исходящее сообщение (`TLS ClientHello` или `HTTP Request`), вычисляет семантические смещения внутри пакета (`pos 1`, `sni_ext`, `host_start`, `sld_start`, `midsld`, `sld_end`, `host_end`) и применяет один из 42 рецептов TCP или 6 рецептов UDP/QUIC:

| ID | Название рецепта | Техника трансформации на линии |
| :---: | :--- | :--- |
| **`#00`** | `FakeSplit (midsld, MD5 клон ClientHello)` | Дробление TLS-записи + фейковый клон `ClientHello` с заголовком `TCP MD5` (`Opt 19`) и разрезом по `midsld`. |
| **`#01`** | `TlsRec + Split (разрез TLS-записи по SNI без фейка)` | Чистая двухэтапная фрагментация записи TLS и TCP-сегмента по смещению `midsld` без инъекции фейковых пакетов. |
| **`#02`** | `FakeSplit + TlsRec (midsld, PAWS Timestamp, max.ru)` | Фейковый пакет с маскировкой под `max.ru` и сдвигом `TCP Timestamp` (`-600 000` тиков, RFC 7323 PAWS) + разрез по `midsld`. |
| **`#03`** | `FakeDisorder (midsld, MD5, vk.com)` | Внепорядочная отправка сегментов вокруг `midsld` в сопровождении фейка `vk.com` с опцией `TCP MD5`. |
| **`#04`** | `FakeDisorder + TlsRec (midsld, BadSeq -10000, rzd.ru)` | Внепорядочная отправка с дроблением TLS-записи и фейковым пакетом `rzd.ru` со сдвигом `TCP Sequence Number` на `-10 000`. |
| **`#05`** | `IPv6 HopByHop2 + FakeSplit (midsld, fonts.google.com)` | Заголовки расширения IPv6 (`Hop-by-Hop × 2`) + фейк `fonts.google.com` и разрез по `midsld`. |
| **`#06`** | `MultiSplit [2, sni_ext, host, midsld] + TlsRec` | Четырёхточечная нарезка `ClientHello` в сочетании с фрагментацией TLS-записи без фейковых пакетов. |
| **`#07`** | `FakeSplit AutoTTL (по границе SNI, gosuslugi.ru)` | Автоматический расчёт минимального `TTL` по дистанции хопов + разрез по границе `SNI` с шаблоном `gosuslugi.ru`. |
| **`#08`** | `MultiDisorder [2, sni_ext, host, midsld] (MD5, vk.com)` | Многоточечная внепорядочная отправка 4 сегментов `ClientHello` с `TCP MD5` и декой-профилем `vk.com`. |
| **`#09`** | `Disorder (1-й байт AutoTTL + ретрансмит)` | Изоляция стартового байта TLS с `AutoTTL` и внеочередной доставкой основного сегмента по `RFC 5681`. |
| **`#10`** | `7-Point MultiDisorder (Md5BadAck + rndsni)` | Семиточечная внепорядочная нарезка с комбинированным `Md5BadAck` и случайным `SNI` в подменном пакете. |
| **`#11`** | `HostFakeSplit Disorder (in-band срез хоста, Md5BadAck, rzd.ru)` | Изоляция целевого хоста между двумя подменными сегментами `rzd.ru` (`Md5BadAck`) с внепорядочной подачей. |
| **`#12`** | `FakeDisorder (BadAck -66000 + PadEncap + seqovl=8)` | Смещение `ACK` на `-66 000`, инкапсуляция заполнения `PadEncap` и перекрытие последовательности `seqovl=8`. |
| **`#13`** | `7-Point MultiDisorder (BadSeq+BadAck+BadSum, ozon.ru)` | Семиточечный `MultiDisorder` с тройной модификацией заголовка L4 (`BadSeq + BadAck + BadSum`) и шаблоном `ozon.ru`. |
| **`#14`** | `FakeSplit DataNoAck (PSH без ACK + sniext+1 + seqovl=12)` | Сегмент без флага `ACK` (`DataNoAck`), разрез `sniext+1` и перекрытие `seqovl=12` с шаблоном `aws.amazon.com`. |
| **`#15`** | `HostFakeSplit Disorder (AutoTTL, шаблон max.ru)` | Комбинация `HostFakeSplit` и `Disorder` с адаптивным `AutoTTL` и подменным профилем `max.ru`. |
| **`#16`** | `OOB Urgent (MSG_OOB + срочный указатель на midsld)` | Чистая вставка срочного байта `TCP MSG_OOB` (`URG`) непосредственно в позицию разреза `midsld` без фейков. |
| **`#17`** | `Disoob + TlsRec (внеочередной MSG_OOB на host+1 + wsize=64)` | Сочетание внепорядочной подачи, срочного байта `MSG_OOB` на `host+1`, дробления TLS-записи и сжатия окна `wsize=64`. |
| **`#18`** | `MultiSplit + SeqOvl=210 (перекрытие сегментов без фейков)` | Многоточечная сегментация с перекрытием последовательности `seqovl=210` без инжекции подменных пакетов. |
| **`#19`** | `FakeSplit sni_del (клон без SNI + DataNoAck + seqovl=16)` | Структурно идентичный клон `ClientHello` с вырезанным расширением `SNI`, `DataNoAck`, `sniext+1` и `seqovl=16`. |
| **`#20`** | `MultiDisorder bin_noise (бинарный декой + тройной L4)` | Нестандартный бинарный декой `0x0F0F0F0F` вне сигнатур TLS в сочетании с `BadSeq + BadAck + BadSum`. |
| **`#21`** | `FakeDisorder SYNData (декой в SYN + Md5BadAck + PadEncap)` | Инжекция полезной нагрузки на фазе `SYN` (`Linux SOCK_RAW`) либо `PadEncap + seqovl=10` с `Md5BadAck`. |
| **`#22`** | `FakeSplit + TlsRec + wsize=64 (host+1, BadSum, ya.ru)` | Сжатие приёмного окна `wsize=64` на рукопожатии + дробление TLS-записи и разрез `host+1` с `BadSum`. |
| **`#23`** | `MultiDisorder + wsize=1:scale=1 (midsld, AutoTTL + sni_del)` | Внепорядочная нарезка по `midsld` с предконнектным окном `wsize=1`, `TCP Window Scale = 1`, `AutoTTL` и клоном без `SNI`. |
| **`#24`** | `FakeDisorder + IPFrag (midsld, Md5BadAck, max.ru)` | Обратная IP-фрагментация (`ipfrag`) в сочетании с `FakeDisorder`, `Md5BadAck` и профилем `max.ru`. |
| **`#25`** | `5-Seg HostFakeSplit (Md5BadAck, vk.com)` | Пятисегментный `HostFakeSplit` с пред- и пост-декоями `vk.com` и `Md5BadAck`. |
| **`#26`** | `FakeDisorder FinRst + PadEncap (midsld)` | Подменный пакет `Md5BadAck` с ограниченным по хопам `FIN\|RST\|ACK`-декоем сброса состояния и инкапсуляцией `PadEncap`. |
| **`#27`** | `IPv6 DestOpt2 + FakeDisorder + TlsRec (fonts.google.com)` | Двойной заголовок расширения IPv6 `Destination Options` с `FakeDisorder`, `TlsRec` и шаблоном `fonts.google.com`. |
| **`#28`** | `NoFake MultiDisorder` | Чистая многоточечная внепорядочная сегментация без инъекции подменных пакетов. |
| **`#29`** | `NoFake 7-Point MultiDisorder + DataPhase` | Семиточечный `MultiDisorder` без фейков с прогревом фазы данных. |
| **`#30`** | `NoFake 7-Point MultiSplit + SeqOvl=5` | Семиточечная сегментация с коротким перекрытием TLS-заголовка (`seqovl=5`) без фейков. |
| **`#31`** | `BadSum@2x4 + 7-Point MultiDisorder + DataPhase` | Дозированный `BadSum` на позиции `2` (`×4`) в сочетании с семиточечным `MultiDisorder` и фазой данных. |
| **`#32`** | `BadSum@2x2 + 7-Point MultiDisorder + DataPhase` | Сниженная доза `BadSum@2` (`×2`) с семиточечным `MultiDisorder` и прогревом фазы данных. |
| **`#33`** | `NoFake MultiDisorder + wsize=1:scale=6` | Чистый `MultiDisorder` с предконнектным окном `wsize=1`, `Window Scale = 6` для контроля окна ответа. |
| **`#34`** | `SendEcho x2 + NoFake MultiDisorder` | Повторная подача двух исходных сырых сегментов на `seq=0` с чистым `MultiDisorder`. |
| **`#35`** | `FakedSplit + SeqOvl=384 + TlsRec (MD5, vk.com)` | Режим `FakedSplit` с глубоким перекрытием `seqovl=384`, дроблением TLS-записи и `TCP MD5`. |
| **`#36`** | `FakedDisorder + SeqOvl=512 + Md5BadAck + DataPhase` | Режим `FakedDisorder` с перекрытием `seqovl=512`, `Md5BadAck` и прогревом фазы данных. |
| **`#37`** | `FirstByte (1B PSH=0 + SNI split + DataPhase)` | Отправка стартового байта с паузой, разрез по `SNI` и прогрев фазы данных без raw-сокетов. |
| **`#38`** | `TcbTeardown + 7-Point MultiDisorder + DataPhase` | Предстартовый сброс транзитного состояния (`RST + FIN\|ACK`) с семиточечным `MultiDisorder`. |
| **`#39`** | `FakeSplit + PastSeq x2 (gosuslugi.ru)` | `FakeSplit` с двукратным декоем `PastSeq` (устойчив к фильтрации опции `TCP MD5`). |
| **`#40`** | `FakeDisorder + TlsRec + wsize=1:scale=6 + SeqOvl=64` | Профиль для `TLS 1.2`: `TlsRec`, `wsize=1:scale=6`, `seqovl=64` и `Md5BadAck`. |
| **`#41`** | `IPFrag + BadSum@2x4 + FakeDisorder + DataPhase` | Комбинация обратной IP-фрагментации (`ipfrag`), `BadSum@2×4`, `FakeDisorder` и фазы данных. |

Для протокола **UDP / QUIC** и голосовых датаграмм автоматически применяются 6 специализированных рецептов (`#0..#5`: серии подменных датаграмм `QUIC Initial`, псевдослучайные 24-байтные `opaque`-пакеты с выравниванием `udplen`, заголовки `IPv6 HopByHop` и многошаговый `TTL 2..5`), а для браузерного трафика поддерживается мгновенный перевод `QUIC UDP/443 -> TCP/TLS` через `ICMP Port Unreachable`.

---

## Режимы перехвата и маршрутизация по процессам

`Tachyon Desync` поддерживает 3 режима работы на **Windows, любом дистрибутиве Linux и любой версии macOS** (переключаются на лету из шапки окна):

| Платформа | Режим `Адаптер TUN (L3)` | Системный прокси (`:7897`) | Определение процессов (PID) и Автозапуск |
| :--- | :--- | :--- | :--- |
| **Windows 10 / 11** (`x86_64`) | Встроенный драйвер **`Wintun`** (`10.255.0.1/24`), маршруты `0.0.0.0/1` и `128.0.0.0/1`, привязка исходящих сокетов через `IP_UNICAST_IF`. | Автоматическая настройка `WinINet` (`HKCU\...\Internet Settings`) с исключением локальных подсетей. | Таблицы `GetExtendedTcpTable` / `GetExtendedUdpTable` (`iphlpapi.dll`), реестр `HKCU\...\Run`, системный трей `Shell_NotifyIconW`, повышение привилегий через `UAC`. |
| **Linux (любой дистрибутив)** (`x86_64`, `aarch64`) | Ядерный интерфейс **`/dev/net/tun`** (`10.255.0.1/24`), защита от петель через `SO_MARK = 0x2022` и таблицу маршрутизации `ip rule fwmark 0x2022 lookup 202`. | Настройка системного прокси окружения рабочего стола через `gsettings` (`127.0.0.1:7897`). | Чтение сокетов из `/proc/net/{tcp,tcp6,udp,udp6}` и дескрипторов `/proc/<pid>/fd`, XDG-автозапуск `~/.config/autostart/tachyon-desync.desktop`, запрос прав через `pkexec` / `CAP_NET_ADMIN`. |
| **macOS 11+** (`Apple Silicon M1–M4`, `Intel x86_64`) | Системный сокет **`utun`** (`PF_SYSTEM` / `com.apple.net.utun_control`), маршруты `0.0.0.0/1` и `128.0.0.0/1`, привязка исходящих сокетов к физическому интерфейсу через `IP_BOUND_IF`. | Автоматическая настройка `networksetup` (`Wi-Fi` / `Ethernet` -> `127.0.0.1:7897`). | Сопоставление открытых портов и процессов через `lsof -nP` и `ps`, агент автозапуска `~/Library/LaunchAgents/io.tachyon.desync.plist`, запрос прав через `osascript`. |

---

<p align="center">
  <img src="assets/readme/section-releases.svg" width="100%" alt="Быстрый старт и готовые сборки">
</p>

## Быстрый старт и готовые сборки

Скачайте подходящую сборку со страницы **[GitHub Releases](https://github.com/Dushnilin/tachyon-desync/releases/latest)**:

| Операционная система | Архитектура | Файл релиза | Примечание по установке и запуску |
| :--- | :--- | :--- | :--- |
| **Windows 10 / 11** | `x86_64` | `tachyon-desync-windows-amd64.msi`<br>`tachyon-desync-windows-amd64.exe`<br>`tachyon-desync-cli-windows-amd64.exe`<br>`tachyon-desync-cli-windows-amd64.zip`<br>`tachyon-desync-windows-amd64.zip` | Инсталлятор `.msi` (устанавливает GUI + CLI), автономный GUI `.exe` со встроенным `Wintun`, отдельный консольный `tachyon-desync-cli.exe` и готовый CLI-архив `tachyon-desync-cli-windows-amd64.zip` (с `.bat`-скриптами и документацией `CLI.md`). Для режима `TUN` запустите от имени Администратора (или нажмите **`UAC`** в шапке окна). |
| **Linux (Ubuntu / Debian / Mint / Kali)** | `x86_64`<br>`ARM64` | `tachyon-desync_amd64.deb`<br>`tachyon-desync_arm64.deb` | Установка: `sudo dpkg -i tachyon-desync_amd64.deb`. Устанавливает `/usr/bin/tachyon-desync` и `/usr/bin/tachyon-desync-cli`, автоматически назначает `cap_net_admin,cap_net_raw+eip` и добавляет ярлык в меню приложений. |
| **Linux (Любой дистрибутив / серверы без GUI)** | `x86_64`<br>`ARM64` | `tachyon-desync-linux-amd64.tar.gz`<br>`tachyon-desync-linux-arm64.tar.gz`<br>`tachyon-desync-cli-linux-amd64.tar.gz`<br>`tachyon-desync-cli-linux-arm64.tar.gz` | Архивы `tachyon-desync-cli-*` собраны без GUI-зависимостей (X11/Wayland/OpenGL) для серверов и скриптов и включают готовые `.sh`-скрипты, пример юнита `systemd` и документацию `CLI.md`. Выдайте права: `sudo setcap cap_net_admin,cap_net_raw+eip ./tachyon-desync-cli`. |
| **macOS 11+ (Universal: Apple Silicon & Intel)** | `Universal` (`M1–M4` + `x86_64`) | `tachyon-desync-macos-universal.dmg` | Откройте `.dmg` и перетащите **`Tachyon Desync.app`** в папку `/Applications` (внутри пакета доступны `tachyon-desync` и `tachyon-desync-cli`). |
| **macOS 11+ (Отдельные бинарники GUI и CLI)** | `ARM64` (`M1–M4`)<br>`Intel` (`x86_64`) | `tachyon-desync-macos-arm64.tar.gz`<br>`tachyon-desync-macos-amd64.tar.gz`<br>`tachyon-desync-cli-macos-arm64.tar.gz`<br>`tachyon-desync-cli-macos-amd64.tar.gz` | Архивы с нативными исполняемыми файлами GUI и облегчённого CLI (`tachyon-desync-cli-*` дополнительно включают готовые `.sh`-скрипты, пример `launchd` и документацию `CLI.md`). |

### Интерфейс командной строки (`tachyon-desync-cli`) и горячие клавиши

Для работы в терминале, скриптах и на серверах без графической оболочки поставляется отдельный консольный бинарник **`tachyon-desync-cli`** (без зависимостей `eframe`/OpenGL/X11/Wayland и с нативной консольной подсистемой Windows). Те же команды поддерживаются и в основном бинарнике `tachyon-desync` (с поддержкой `--json`).

Полный справочник всех команд, флагов, кодов выхода и сценариев автоматизации доступен в **[docs/CLI.md](docs/CLI.md)**, а готовые сценарии запуска и шаблоны системных служб (`*.bat`, `*.sh`, `systemd`, `launchd`) — в каталоге `scripts/cli/` (также входят в платформенные архивы `tachyon-desync-cli-*`):

```bash
# Справка, версия и список 42 рецептов
tachyon-desync-cli --help
tachyon-desync-cli --version --json
tachyon-desync-cli recipes

# Консольный демон (headless) с режимом, портом и загрузкой чекпоинта
tachyon-desync-cli run --mode tun --port 7897 --checkpoint adaptive_cp.json

# Диагностика маршрута, бинарный поиск TTL и расширенные зонды (PQ / TLS 1.2 / QUIC / 192 КиБ)
tachyon-desync-cli diagnose youtube.com
tachyon-desync-cli ttl youtube.com --binary
tachyon-desync-cli probe youtube.com --sweep --192k --pq-hello --ttl
tachyon-desync-cli probe discord.com --quic
tachyon-desync-cli dns bench --apply
tachyon-desync-cli doctor

# Управление процессом, списками и обученной базой AdaptiveBrain (Control-IPC + оффлайн)
tachyon-desync-cli status
tachyon-desync-cli flows
tachyon-desync-cli domains
tachyon-desync-cli pin example.com 35
tachyon-desync-cli unpin example.com
tachyon-desync-cli unban example.com
tachyon-desync-cli relearn example.com
tachyon-desync-cli quic-reset youtube.com
tachyon-desync-cli lists sync
tachyon-desync-cli toggle
tachyon-desync-cli stop --exit

# Чекпоинты адаптивки (SHA-256) и экспорт/импорт конфигурации
tachyon-desync-cli checkpoint export adaptive_cp.json
tachyon-desync-cli checkpoint import adaptive_cp.json --if-empty
tachyon-desync-cli config export backup-state.json
tachyon-desync --minimized
```

- **`Ctrl + Alt + D`** — глобальная комбинация клавиш для мгновенного запуска или остановки перехвата из любого окна.
- **Файлы состояния и конфигурации** сохраняются в системном каталоге данных (`%LOCALAPPDATA%\TachyonDesync` на Windows, `~/.config/tachyon-desync` на Linux/macOS):
  - `state.json` — схема `v4`: режим перехвата, настройки `DNS` (`DoH`/`DoT`/`UDP`), сетевого стека (`BBR`/`MTU`/`IPv6`), списки доменов/подсетей, процессы и пользовательские профили;
  - `adaptive_cache.json` — обученная память `AdaptiveBrain` (`L1` домены, `L2` подсети `/24`, `L3` рейтинг рецептов);
  - `.control.json` — эфемерный порт и токен локального Control-IPC (удаляется при выходе).

---

## Сборка из исходного кода

Требуется установленный тулчейн **Rust 1.85+** (`2024 Edition`):

```bash
# Сборка и запуск тестов (Windows / Linux / macOS)
cargo test -- --test-threads=1
cargo build --release

# Сборка только облегчённого консольного бинарника без GUI-зависимостей
cargo build --release --no-default-features --bin tachyon-desync-cli
```

На Linux (Ubuntu / Debian) перед сборкой установите заголовки графической подсистемы:

```bash
sudo apt-get install -y pkg-config libx11-dev libxcb-render0-dev libxcb-shape0-dev \
  libxcb-xfixes0-dev libxkbcommon-dev libwayland-dev libgl1-mesa-dev libegl1-mesa-dev
```

---

## Экосистема Tachyon

- **[Dushnilin/tachyon-desync](https://github.com/Dushnilin/tachyon-desync)** — десктопный комплекс адаптивной пакетной десинхронизации L3/L4/L7 (`Windows` / `Linux` / `macOS`).
- **[Dushnilin/tachyon-core](https://github.com/Dushnilin/tachyon-core)** — высокопроизводительное прокси-ядро на чистом Rust для маршрутизаторов OpenWrt и серверов Linux.
- **[Dushnilin/tachyon-lists](https://github.com/Dushnilin/tachyon-lists)** — автоматически обновляемые списки доменов и IP-подсетей маршрутизации.

---

## Поддержать разработку

Если Tachyon помогает в работе, вы можете поддержать развитие проекта:

- **Boosty:** [boosty.to/tachyon](https://boosty.to/tachyon)
- **СБП (Ozon Банк):** [finance.ozon.ru/apps/sbp/ozonbankpay/019af2ed-d158-77a9-a698-2805a5e61be5](https://finance.ozon.ru/apps/sbp/ozonbankpay/019af2ed-d158-77a9-a698-2805a5e61be5)
- **Карты РФ и СБП (CloudTips):** [pay.cloudtips.ru/p/449c5ef9](https://pay.cloudtips.ru/p/449c5ef9)
- **Bitcoin (BTC):** `bc1q9ehdv7y9g948jejyflkq7xmau3tytgunxgh35h`
- **Ethereum (ETH / ERC-20):** `0x6CB7a4547eD62EF64990D5C6B5D9fdA58EB223E6`
- **TON:** `UQDPhLRjMz5KltDLACAT3YXXHDVEtIDOHky2i33ZIOtsMEoR`
- **Solana (SOL):** `3csTGaNeU9KjhCKHEKAU3XLS5UfVjEeBVhXihpsETZwh`

---

## Лицензия и правовая информация

Программное обеспечение **Tachyon Desync** распространяется в виде готовых исполняемых сборок на условиях проприетарной лицензии **[TACHYON DESYNC BINARY LICENSE v1.0](LICENSE)** (`Copyright (c) 2026 Dushnilin. All rights reserved.`):

- Разрешается бесплатная загрузка, установка и использование неизменённых официальных бинарных сборок в личных некоммерческих целях и во внутренней сетевой инфраструктуре.
- **Запрещается** копирование, переупаковка, повторное распространение в составе сторонних сборок или пакетов, коммерческое использование, продажа, декомпиляция, модификация, создание производных продуктов или удаление уведомлений об авторских правах без предварительного письменного разрешения правообладателя.

**Отказ от ответственности:**

1. **Назначение программного обеспечения.** `Tachyon Desync` является универсальным техническим средством диагностики сетевых соединений, адаптивной доставки пакетов, маршрутизации сетевого трафика и обеспечения информационной безопасности.
2. **Соблюдение законодательства.** Программное обеспечение не создавалось, не предназначено и не распространяется для целей нарушения законодательства Российской Федерации (включая ФЗ № 149-ФЗ «Об информации, информационных технологиях и о защите информации») или законодательства любой иной юрисдикции, а равно для неправомерного получения доступа к информационным ресурсам, доступ к которым ограничен в соответствии с законом.
3. **Использование на собственный страх и риск.** Автор и правообладатель не предоставляют никаких прокси/VPN-серверов, узлов связи, подписок, ключей доступа или услуг связи. Программное обеспечение поставляется по принципу «КАК ЕСТЬ» (`AS IS`). Любая установка, настройка и эксплуатация программы осуществляются пользователем исключительно по собственной инициативе, на свой страх и риск и под свою полную единоличную ответственность. Правообладатель не несёт ответственности за действия пользователя, выбранные им конфигурации и любые последствия использования программного обеспечения.
