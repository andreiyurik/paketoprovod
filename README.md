# Пакетопровод (`paketoprovod`)

> **«Через этот дуршлаг ни один SYN не проскочит незамеченным»**

Образовательная сетевая станция и анализатор трафика на базе роутера **GL.iNet Beryl AX (GL-MT3000, OpenWrt ARM64)** + **USB 2.0 флешки**, интегрированная с **Wireshark** и **OpenCode + REA (Reverse Engineer Anything)**.

---

## Архитектура стенда

Чтобы домашний интернет не страдал от экспериментов, роутер делится на две зоны:
* **Основная сеть (`192.168.8.0/24`)** — работает как обычно.
* **Лабораторная зона `Beryl-Lab` (`br-lab`, `10.77.0.1/24`)** — отдельный Wi-Fi SSID для подопытных устройств (смартфона, ноутбука, VM), где мы включаем запись дампов, эмуляцию потерь пакетов (`tc netem`), трассировку ядра (`nftables nftrace`) и прозрачную дешифровку TLS (`PolarProxy`).

```text
[Подопытное устройство]
        │  Wi-Fi: Beryl-Lab (10.77.0.0/24)
        ▼
┌──────────────────────────────────────────────────────────┐
│ GL.iNet Beryl AX (MT7981B ARM64, 512 MB RAM)             │
│                                                          │
│  br-lab (10.77.0.1)                                      │
│    ├── tcpdump (кольцевой буфер) ──► /mnt/lab/pcap_raw/  │
│    ├── dnsmasq (лог DNS + DHCP)  ──► syslog + save-logs  │
│    ├── tc netem (delay/jitter/loss)                      │
│    ├── nftables nftrace (рентген цепочек ядра и NAT)     │
│    └── nftables redirect TCP 443 + block UDP 443 (QUIC)  │
│             │                                            │
│             ▼                                            │
│        PolarProxy (:10443) ──► /mnt/lab/pcap_decrypted/  │
│             │                  + Live stream (:57012)    │
└─────────────┼────────────────────────────────────────────┘
              │
              ▼  SSH / PCAP-over-IP / SCP
┌──────────────────────────────────────────────────────────┐
│ Рабочая станция (Linux)                                  │
│  ├── Wireshark / TShark (живой просмотр и графы потоков) │
│  ├── editcap (вшивание SSLKEYLOGFILE в .pcapng)          │
│  └── OpenCode + REA (inspect_pcap_capture / packet_...)  │
└──────────────────────────────────────────────────────────┘
```

---

## Структура репозитория

* `router/setup-usb-storage.sh` — форматирование USB 2.0 флешки в `ext4` с `noatime,commit=30` (чтобы флешка не тормозила и не изнашивалась) и автомонтирование в `/mnt/lab`.
* `router/setup-lab-network.sh` — создание изолированного моста `br-lab` (`10.77.0.1/24`), точки доступа `Beryl-Lab`, DHCP-сервера и детального лога DNS/DHCP.
* `router/install-polarproxy.sh` — загрузка статического ARM64-бинарника `PolarProxy` в `/mnt/lab/bin/PolarProxy`.
* `router/lab-ctl` — единый пульт управления режимами лаборатории на роутере (`/usr/bin/lab-ctl`).
* `host/paketoprovod-host` — скрипт для твоего ПК (деплой на роутер, живой стрим в Wireshark, скачивание дампов, вшивание `SSLKEYLOGFILE` в `.pcapng`).
* `labs/` — практикум из 6 пошаговых лабораторных работ (от L2 ARP/DHCP до дешифровки TLS 1.3 и QUIC).

---

## Быстрый старт

### 1. Деплой скриптов на Beryl AX
```sh
sh host/paketoprovod-host deploy root@192.168.8.1
```

### 2. Первичная инициализация флешки и учебной сети на роутере
```sh
ssh root@192.168.8.1 "sh /root/paketoprovod/setup-usb-storage.sh /dev/sda1"
ssh root@192.168.8.1 "sh /root/paketoprovod/setup-lab-network.sh Beryl-Lab paketoprovod123"
ssh root@192.168.8.1 "sh /root/paketoprovod/install-polarproxy.sh"
```

### 3. Управление режимами (`lab-ctl` на роутере)

| Команда | Что делает |
| :--- | :--- |
| `lab-ctl status` | Показывает статус `tcpdump`, `PolarProxy`, правил `nftables`, `tc netem` и место на USB-флешке |
| `lab-ctl passive [ip]` | Включает пассивную запись сырого трафика с `br-lab` в `/mnt/lab/pcap_raw/` (кольцевой буфер 12×25 МБ) |
| `lab-ctl mitm [ip]` | Включает запись сырого трафика + прозрачную дешифровку HTTPS через `PolarProxy` (с блокировкой QUIC UDP 443) |
| `lab-ctl chaos 120 30 4` | Эмулирует задержку `120±30 мс` и потерю `4%` пакетов на `br-lab` через `tc netem` |
| `lab-ctl chaos-off` | Отключает эмуляцию плохой сети |
| `lab-ctl trace-on [ip]` | Включает ядерную трассировку пакетов `nftrace` для просмотра через `nft monitor trace` |
| `lab-ctl stop` | Останавливает все захваты и полностью очищает временные правила `nftables` и `tc netem` |

### 4. Работа с ПК (`host/paketoprovod-host`)

| Команда | Что делает |
| :--- | :--- |
| `sh host/paketoprovod-host live-raw` | Открывает Wireshark на ПК с живым потоком сырого трафика с интерфейса `br-lab` по SSH |
| `sh host/paketoprovod-host live-decrypted` | Открывает Wireshark на ПК с живым потоком **уже расшифрованного HTTPS** от `PolarProxy` (порт `57012`) |
| `sh host/paketoprovod-host pull` | Скачивает все дампы (`raw`, `decrypted`, `dns_dhcp.log`) с флешки роутера в `./captures/<timestamp>/` |
| `sh host/paketoprovod-host inject-keys <raw.pcap> <sslkeys.log>` | Вшивает ключи `SSLKEYLOGFILE` внутрь `.pcapng` для дешифровки TLS 1.3 и HTTP/3 (QUIC) без MITM |

---

## Визуализатор (`agent/` + `ui/` + `router/ucode/`)

Живая диаграмма обмена пакетами в браузере: ARP, DHCP (DORA и отпечаток Option 55), DNS, рукопожатие и закрытие TCP (с опциями MSS/WScale/SACK). У каждого пакета есть пояснение и все поля.

* `agent/` — демон `paketod` на Rust: читает `br-lab` через `AF_PACKET` (или pcap, или встроенный демо-сценарий), разбирает протоколы и отдаёт события по WebSocket `/ws` и статику UI.
* `ui/` — Svelte 5 + Vite, статическая сборка.
* `router/ucode/` — rpcd-плагин на ucode: `ubus call paketoprovod chaos '{"delay":120,"jitter":25,"loss":3}'` и остальные режимы `lab-ctl` с валидацией аргументов.

В интерфейсе: стрелки сгруппированы по «разговорам» (DHCP, DNS, TCP-сессия) с номерами шагов, у каждого термина есть кнопка `?`, во вкладке «Лаборатория» переключаются режимы и двигаются ползунки задержки, джиттера и потерь (в демо потери показываются красным пунктиром с повторной отправкой). Есть светлая и тёмная темы, интерфейс подстраивается под телефон.

**Режим учителя (этап 4).** Кнопка «Учитель» в шапке показывает ответы к текстовым и тестовым шагам миссий, позволяет пропустить шаг и сбросить прогресс; «Проектор» увеличивает шрифт для показа классу. Прогресс хранится в браузере ученика (localStorage), общего журнала нет.

**Миссии (этап 3).** «Плохая связь» (потери, повторные отправки, джиттер) и «Подмена сертификата» (издатель сертификата меняется на Paketoprovod Lab CA в режиме расшифровки; включение режима требует подтверждения). Сертификат виден в TLS 1.2 (в TLS 1.3 он зашифрован).

**Миссии (этап 2).** Добавлены «Открытка» (HTTP: пароль виден в пакете) и «Запечатанный конверт» (TLS: SNI, версия, размер зашифрованных данных). Агент разбирает открытую часть TLS-рукопожатия и HTTP/1.x, но не собирает сегменты (очень длинный ClientHello без SNI в первом сегменте покажет прочерк) и пока не разбирает сертификаты.

**Миссии (этап 1).** Вкладка «Миссии» ведёт школьника или студента по трём заданиям: «Родиться в сети» (DHCP: адрес, шлюз, DNS), «Что такое шлюз» (конверт в конверте: MAC шлюза против IP сайта) и «Телефонная книга» (DNS). Ответы проверяются по живому трафику устройства, поэтому их нельзя выучить. У каждого шага три подсказки, нужный пакет и поле подсвечиваются. Переключатель «Просто / Подробно» меняет тон объяснений и подсказок `?`. У каждого пакета есть вид «Слои» (Ethernet, IP, TCP/UDP/ICMP, содержимое) и шестнадцатеричный дамп с подсветкой слоёв.

API агента (включается флагом `--control`, в `--demo` всегда симуляция): `GET /api/state`, `POST /api/chaos {delay,jitter,loss}`, `POST /api/chaos/off`, `POST /api/mode {mode: passive|mitm|stop, confirm}` (для `mitm` обязательно `confirm: true`). Команды выполняются через `lab-ctl` без shell, значения проверяются. Доступ без пароля: порт 8077 доступен только из основной сети, зона `lab` его не открывает.

**Учебная страница для миссии «Открытка».** Агент с флагом `--portal 10.77.0.1:8080` (по умолчанию выключен, в `router/init.d/paketod` включён) отдаёт по обычному HTTP фальшивую форму «Школьный портал». Слушает только адрес лаборатории, на WAN не выходит; порт 8080, потому что порт 80 на роутере занят веб-интерфейсом (`0.0.0.0:80`). Правило файрвола `lab_allow_portal` ставит `router/setup-lab-network.sh`. Открыть с телефона в `Beryl-Lab`: `http://10.77.0.1:8080/`, придумать логин и пароль и нажать «Войти»; пакет `HTTP POST` появится в Пакетопроводе. Безопасность: страница просит вводить только придуманные данные, поле пароля текстовое с `autocomplete="off"`; тело запроса сервер не сохраняет и не пишет в логи, отвечает фиксированной страницей, лимит тела 4 КиБ, разрешены только GET и POST. Адрес принимается только loopback или частный (RFC1918), `0.0.0.0` и публичные отклоняются; одновременно не больше 32 соединений, каждое живёт не дольше 8 с. Перед установкой проверьте, что 8080 свободен: `netstat -ltn | grep 8080`. Сменить порт: правьте `--portal` в `router/init.d/paketod`, порт в `setup-lab-network.sh` (`lab_allow_portal`) и `PORTAL_URL` в `ui/src/lab.js`. Для запуска страницы локально: `--portal 127.0.0.1:8085`.

Попробовать без роутера:
```sh
(cd ui && npm install && npm run build)
(cd agent && cargo run --release -- --demo --ui ../ui/dist)
```
Открыть `http://127.0.0.1:8077/`.

Сборка под роутер и деплой:
```sh
sh agent/build-router.sh
sh host/paketoprovod-host deploy-visualizer root@192.168.8.1
```
Интерфейс будет на `http://192.168.8.1:8077/` (из основной сети: зона `lab` порт 8077 не открывает).

**MITM и PolarProxy.** PolarProxy — glibc-бинарь (82 МБ), на OpenWrt (musl, без gcompat в репозиториях) он не запускается: проверено на OpenWrt 25.12.6 aarch64 (`not found`). Поэтому PolarProxy запускают на компьютере: `PolarProxy -p 10443,80,443 -x polarproxy_root_ca.cer --terminate --pcapoverip 57012`, а на роутере записывают его адрес: `echo 192.168.8.50 > /mnt/lab/proxy_host`. Тогда `lab-ctl mitm` перенаправляет HTTPS из зоны `lab` на `адрес:10443` (DNAT и masquerade) и временно открывает один порт для этого адреса; `lab-ctl passive` и `lab-ctl stop` всё убирают. Без файла `proxy_host` используется локальный PolarProxy (нужна glibc-система). Перед включением `lab-ctl mitm` проверяет, что прокси принимает соединения (локальный слушает на не-loopback адресе, удалённый отвечает на `nc`); иначе правила не ставятся и команда завершается с ошибкой. Остановка или перезапуск службы `/etc/init.d/paketod` возвращает лабораторию в пассивный режим: снимает netem, правила nft и процессы, запущенные `lab-ctl` (не дольше 20 секунд).

Пакеты на роутере: `tc-full` и `kmod-netem` (для «хаоса»), `ip-full` не нужен. WebSocket принимает только запросы с тем же Origin, что и адрес страницы.

Проверка без железа: образ OpenWrt x86-64 в QEMU/KVM, клиент в сетевом пространстве имён на `br-lab` (`ip netns` + veth), бинарь собирается как `RUSTFLAGS="-C target-feature=+crt-static" cargo build --release --target x86_64-unknown-linux-gnu`. Так проверены DHCP от dnsmasq, правила fw4 зоны `lab`, живой захват ARP/ICMP/DNS/TCP/HTTP/TLS, ucode-плагин в rpcd и netem (RTT вырос на заданные 100 мс). Wi-Fi проверен через эмулятор радио `mac80211_hwsim` (точка доступа Beryl-Lab из `setup-lab-network.sh`, WPA2, DHCP, трафик виден агенту); сборка aarch64-musl собирается скриптом `agent/build-router.sh` (статический бинарь, линковка `rust-lld`). Не проверены запуск aarch64-бинаря и PolarProxy.

---

## Практикум (Лабораторные работы)

1. **[Лаба 1 (L2/L3): Рождение устройства в сети](labs/01-l2-arp-dhcp-wifi.md)** — ARP Probe, DHCP 4-way handshake, DHCP Fingerprinting (Option 55), ICMPv6 SLAAC/NDP.
2. **[Лаба 2 (DNS): Классический DNS против DoT, DoH и ECH](labs/02-dns-vs-doh-ech.md)** — сравнение UDP 53, TCP 853, DoH и записей `TYPE65 HTTPS` (SVCB + Encrypted Client Hello).
3. **[Лаба 3 (L3/Firewall): Рентген ядра Linux и NAT](labs/03-nftables-nat-xray.md)** — живая трассировка `nft monitor trace` по цепочкам `prerouting → forward → postrouting (masquerade)`.
4. **[Лаба 4 (L4): Физика TCP и QUIC под обстрелом (`tc netem`)](labs/04-tcp-physics-and-chaos.md)** — Window Scaling, Fast Retransmit, Duplicate ACK, SACK и сравнение устойчивости HTTP/2 (TCP) и HTTP/3 (QUIC) при потерях пакетов.
5. **[Лаба 5 (L7 Passive): Дешифровка TLS 1.3 и QUIC без сертификатов (`SSLKEYLOGFILE`)](labs/05-tls-decryption-sslkeylog.md)** — захват на роутере + инъекция ключей `editcap --inject-secrets` в `.pcapng`.
6. **[Лаба 6 (L7 Active MITM): Прозрачная дешифровка HTTPS на роутере (`PolarProxy`)](labs/06-transparent-mitm-polarproxy.md)** — блокировка QUIC, редирект TCP 443, сравнение шифрованного и расшифрованного PCAP бок о бок и детектирование Certificate Pinning.
