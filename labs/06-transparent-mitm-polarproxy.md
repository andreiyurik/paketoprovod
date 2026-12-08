# Лабораторная работа 6 (L7 Active MITM): Прозрачная дешифровка HTTPS на роутере (`PolarProxy`)

## Цель
Изучить, как работает прозрачный TLS-перехват (SSL Inspection / Transparent MITM) на сетевом шлюзе, зачем при этом блокируется UDP 443 (QUIC), какие приложения доверяют системному Root CA, а какие защищены с помощью **Certificate Pinning**.

## Шаг 1. Включаем режим MITM на роутере
(Предварительно убедись, что PolarProxy установлен на флешку через `/root/paketoprovod/install-polarproxy.sh`).
```sh
ssh root@192.168.8.1 "lab-ctl mitm"
```
Что сделал `lab-ctl mitm`:
1. Запустил `tcpdump` для записи сырого шифрованного трафика в `/mnt/lab/pcap_raw/`.
2. Запустил `PolarProxy` на порту `10443`, который пишет расшифрованный L7-трафик в `/mnt/lab/pcap_decrypted/` и раздаёт его в реальном времени на порт `57012`.
3. Создал таблицу `nftables inet paketoprovod`:
   * Заблокировал (`reject`) `UDP 443` из `br-lab`, чтобы клиенты не уходили в QUIC, а автоматически переключались на `TCP 443`.
   * Завернул весь транзитный `TCP 443` из `br-lab` на локальный порт роутера `:10443`.

## Шаг 2. Установка учебного Root CA на тестовое устройство
1. С устройства, подключённого к `Beryl-Lab`, открой в браузере:
   `http://10.77.0.1:10080/polarproxy.cer`
2. Добавь этот сертификат в доверенные корневые центры сертификации (только на учебном устройстве или в отдельном профиле браузера!).

## Шаг 3. Смотрим расшифрованный HTTPS в реальном времени
На основном компьютере запусти:
```sh
sh host/paketoprovod-host live-decrypted 192.168.8.1
```
Откроется Wireshark, подключённый к порту `57012` роутера. Открой любой HTTPS-сайт на тестовом устройстве — в Wireshark сразу появятся расшифрованные `HTTP/1.1` и `HTTP/2` запросы, JSON-ответы API, заголовки и куки!

## Шаг 4. Сравнение `raw` и `decrypted` + поиск Certificate Pinning
1. Останови стенд и скачай оба дампа:
   ```sh
   ssh root@192.168.8.1 "lab-ctl stop"
   sh host/paketoprovod-host pull root@192.168.8.1
   ```
2. В папке `captures/<timestamp>/raw/` найди `TLS Alert (Unknown CA / Certificate Unknown)` — это приложения, которые используют **Certificate Pinning** (вшитый список сертификатов) и отказались принимать сертификат роутера:
   ```
   tls.alert_message
   ```
3. В папке `captures/<timestamp>/decrypted/` изучи расшифрованные HTTP-потоки вместе с **REA** в OpenCode (`inspect_packet_capture` / `inspect_pcap_capture`).
