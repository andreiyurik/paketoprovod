# Лабораторная работа 2 (DNS): Классический DNS против DoT, DoH и Encrypted Client Hello (ECH)

## Цель
Сравнить, что видит владелец роутера (или провайдер), когда устройство использует обычный DNS (UDP 53), DNS-over-TLS (TCP 853), DNS-over-HTTPS (TCP/UDP 443) и современные DNS-записи типа `HTTPS` (Type 65 / SVCB с ключами ECH).

## Подготовка
1. Запусти пассивный захват на роутере:
   ```sh
   ssh root@192.168.8.1 "lab-ctl passive"
   ```
2. В отдельном окне открой живой лог `dnsmasq` на роутере:
   ```sh
   ssh root@192.168.8.1 "tail -f /mnt/lab/logs/dns_dhcp.log"
   ```

## Эксперимент
С устройства, подключённого к `Beryl-Lab`, выполни три вида запросов:
1. **Обычный DNS через роутер (`10.77.0.1`):**
   ```sh
   dig @10.77.0.1 cloudflare.com A
   dig @10.77.0.1 cloudflare.com HTTPS
   ```
2. **DNS-over-TLS (порт 853 напрямую к `1.1.1.1`):**
   ```sh
   kdig -d @1.1.1.1 +tls-ca +tls-host=cloudflare-dns.com example.com
   ```
3. **DNS-over-HTTPS (через `curl --doh-url`):**
   ```sh
   curl -v --doh-url https://cloudflare-dns.com/dns-query https://example.com
   ```

## Что искать в Wireshark
* Все классические DNS-запросы и ответы:
  ```
  dns
  ```
* Записи `HTTPS` (Type 65), в которых браузер сразу узнаёт поддержку HTTP/3 (`alpn="h3,h2"`) и публичный ключ `echconfig`:
  ```
  dns.qry.type == 65
  ```
* DNS-over-TLS:
  ```
  tcp.port == 853
  ```

## Разбор через REA в OpenCode
Стяни дамп (`sh host/paketoprovod-host pull`) и попроси агента:
> «Проанализируй дамп через REA `inspect_pcap_capture`: выведи сводку всех DNS-запросов, ответов и TLS SNI. Какие домены были видны в TLS SNI, даже когда DNS шёл мимо роутера через DoH?»
