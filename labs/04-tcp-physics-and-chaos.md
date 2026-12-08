# Лабораторная работа 4 (L4): Физика TCP и QUIC под обстрелом (`tc netem`)

## Цель
Изучить, как протоколы TCP и QUIC (HTTP/3) реагируют на задержку (latency), джиттер (разброс задержки, приводящий к перемешиванию порядка пакетов) и потерю пакетов (packet loss). Увидеть в Wireshark механизмы **Fast Retransmit**, **Duplicate ACK**, **SACK (Selective Acknowledgment)** и **TCP Window Scaling**.

## Шаг 1. Включаем захват и «плохую сеть» на роутере
Добавляем на интерфейс `br-lab` задержку `120 мс ± 30 мс` и потерю `4%` пакетов:
```sh
ssh root@192.168.8.1 "lab-ctl passive"
ssh root@192.168.8.1 "lab-ctl chaos 120 30 4"
```

## Шаг 2. Генерируем нагрузку по HTTP/2 (TCP) и HTTP/3 (QUIC)
С устройства в `Beryl-Lab` скачиваем тестовый файл сначала строго по TCP (HTTP/2), затем по QUIC (HTTP/3):
```sh
curl --http2 -o /dev/null https://speed.cloudflare.com/__down?bytes=5000000
curl --http3 -o /dev/null https://speed.cloudflare.com/__down?bytes=5000000
```

## Шаг 3. Выключаем шторм и забираем дамп
```sh
ssh root@192.168.8.1 "lab-ctl chaos-off"
ssh root@192.168.8.1 "lab-ctl stop"
sh host/paketoprovod-host pull root@192.168.8.1
```

## Что искать в Wireshark
* Все аномалии TCP (ретрансмиты, дублирующиеся ACK, пакеты не по порядку):
  ```
  tcp.analysis.flags
  ```
* Только быстрые повторные передачи и SACK:
  ```
  tcp.analysis.fast_retransmission or tcp.analysis.retransmission
  ```
* График окна приёма и пропускной способности в Wireshark:
  Меню **Statistics → TCP Stream Graphs → Stevens' Time-Sequence Graph** и **Window Scaling**.

## Разбор через REA в OpenCode
Попроси агента:
> «Используй REA `inspect_packet_capture` на свежем дампе: посчитай количество пакетов с `tcp.analysis.retransmission`, `tcp.analysis.duplicate_ack` и `tcp.analysis.out_of_order`, а также покажи, какие параметры `SACK_PERM` и `WS` (Window Scale) были согласованы в `SYN` / `SYN-ACK`».
