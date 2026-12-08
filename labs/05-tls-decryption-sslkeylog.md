# Лабораторная работа 5 (L7 Passive): Дешифровка TLS 1.3 и HTTP/3 (QUIC) без MITM (`SSLKEYLOGFILE`)

## Цель
Расшифровать современный трафик TLS 1.3 и QUIC (HTTP/3) в Wireshark и REA **без установки корневых сертификатов и без вмешательства в соединение**, используя экспорт эфемерных ключей сессии (`SSLKEYLOGFILE`) и их вшивание внутрь `.pcapng`.

## Как это работает
В TLS 1.3 ключи шифрования создаются через протокол Диффи-Хеллмана (ECDHE) отдельно для каждой сессии. Если клиентское приложение (браузер, `curl`, Python, Node.js) записывает эти сессионные секреты (`CLIENT_HANDSHAKE_TRAFFIC_SECRET`, `CLIENT_TRAFFIC_SECRET_0`, `SERVER_TRAFFIC_SECRET_0`) в текстовый файл `SSLKEYLOGFILE`, то дамп, записанный роутером, можно полностью расшифровать постфактум.

## Шаг 1. Запускаем пассивный захват на Beryl AX
```sh
ssh root@192.168.8.1 "lab-ctl passive"
```

## Шаг 2. Выполняем HTTPS-запросы с записью ключей на клиенте
На компьютере/ноутбуке в сети `Beryl-Lab`:
```sh
export SSLKEYLOGFILE="$PWD/sslkeys.log"
curl -s https://httpbin.org/headers > /dev/null
```
*(Либо запусти браузер из этого же терминала: `SSLKEYLOGFILE="$PWD/sslkeys.log" chromium --user-data-dir=/tmp/lab-profile`).*

## Шаг 3. Стягиваем дамп с роутера и вшиваем в него ключи
```sh
ssh root@192.168.8.1 "lab-ctl stop"
sh host/paketoprovod-host pull root@192.168.8.1
sh host/paketoprovod-host inject-keys captures/<timestamp>/raw/wire_*.pcap ./sslkeys.log captures/<timestamp>/decrypted_tls13.pcapng
```

## Что происходит внутри `inject-keys`
Утилита `editcap --inject-secrets tls,sslkeys.log` добавляет секцию **DSB (Decryption Secrets Block)** прямо в заголовок файла `.pcapng`.
Теперь при открытии `decrypted_tls13.pcapng` в Wireshark на любом компьютере по фильтрам:
```
http2 or http3 or http or websocket
```
ты видишь полностью расшифрованные заголовки и тело ответов поверх TLS 1.3 и QUIC!
