# Лабораторная работа 1 (L2/L3): Рождение устройства в сети (ARP, DHCP, ICMPv6)

## Цель
Увидеть с нуля, какие пакеты генерирует устройство в первые 5 секунд после подключения к Wi-Fi `Beryl-Lab`, как оно получает IP-адрес и почему MAC-адрес устройства никогда не покидает пределы локального сегмента `br-lab`.

## Подготовка на роутере
```sh
ssh root@192.168.8.1 "lab-ctl passive"
```
Или запусти живой стрим в Wireshark на ПК:
```sh
sh host/paketoprovod-host live-raw root@192.168.8.1 br-lab
```

## Действие
1. Отключи Wi-Fi на телефоне или тестовом ноутбуке.
2. Подключись к сети `Beryl-Lab` (пароль по умолчанию `paketoprovod123`).
3. Подожди 10 секунд и останови захват:
   ```sh
   ssh root@192.168.8.1 "lab-ctl stop"
   sh host/paketoprovod-host pull root@192.168.8.1
   ```

## Что искать в Wireshark (Display Filters)
* Полный цикл DHCP (Discover → Offer → Request → ACK):
  ```
  dhcp or bootp
  ```
* Проверка уникальности IP (Gratuitous ARP / ARP Probe) и поиск шлюза `10.77.0.1`:
  ```
  arp
  ```
* Автоконфигурация IPv6 (Router Solicitation / Neighbor Solicitation / DAD):
  ```
  icmpv6
  ```

## Вопросы для самопроверки и разбора через REA в OpenCode
1. Какой IP-адрес был у клиента в заголовке IPv4 в момент отправки `DHCP Discover` (`0.0.0.0` → `255.255.255.255`)?
2. Какие DHCP Options (Option 53, 50, 55, 60, 12) передало устройство? Можно ли по списку `Parameter Request List (Option 55)` угадать ОС устройства (DHCP Fingerprinting)?
3. Попроси агента в OpenCode:
   > «Открой свежий дамп из `captures/.../raw/` через REA `inspect_packet_capture`, найди все DHCP и ARP пакеты и покажи, какое имя хоста и список DHCP-опций прислало устройство».
