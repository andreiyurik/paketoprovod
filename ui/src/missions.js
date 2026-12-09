const field = (event, name) => event.fields.find((f) => f.name === name)?.value;
const layerField = (event, layer, name) =>
  event.layers?.find((l) => l.name === layer)?.fields.find((f) => f.name === name)?.value;

function findLast(events, predicate) {
  for (let i = events.length - 1; i >= 0; i--) if (predicate(events[i])) return events[i];
  return null;
}

const dhcpAck = (events) => findLast(events, (e) => e.proto === 'DHCP' && field(e, 'message') === 'ACK');
const gatewayIp = (events) => {
  const ack = dhcpAck(events);
  return ack ? field(ack, 'router') : null;
};
const arpReplyFrom = (events, ip) =>
  findLast(events, (e) => e.proto === 'ARP' && field(e, 'operation') === 'reply' && field(e, 'sender_ip') === ip);
const echoRequest = (events, predicate) =>
  findLast(events, (e) => e.proto === 'ICMP' && field(e, 'type') === 'echo request' && predicate(layerField(e, 'IPv4', 'dst_ip')));
const internetPing = (events) => echoRequest(events, (ip) => ip && !ip.startsWith('10.') && !ip.startsWith('192.168.'));
const neighborPing = (events) => {
  const gateway = gatewayIp(events);
  return echoRequest(events, (ip) => ip && ip.startsWith('10.77.0.') && ip !== gateway);
};
const dnsQuery = (events) => findLast(events, (e) => e.proto === 'DNS' && e.label.endsWith('?'));
const dnsAnswer = (events) =>
  findLast(events, (e) => e.proto === 'DNS' && e.fields.some((f) => f.name === 'answer' && f.value.startsWith('A ')));

const NOT_KNOWN_HERE = 'MAC самого сервера (в этой сети его не знает никто)';

export const MISSIONS = [
  {
    id: 'born',
    icon: '🪪',
    title: 'Родиться в сети',
    summary: 'DHCP: как устройство получает адрес, шлюз и DNS',
    story: {
      simple:
        'Когда телефон подключается к Wi-Fi, у него ничего нет: ни адреса, ни понимания, куда отправлять письма. Он кричит на всю сеть «помогите!», и роутер выдаёт ему «паспорт»: твой адрес, адрес ворот наружу (шлюз) и адрес телефонной книги (DNS).',
      detailed:
        'DHCP работает по схеме DORA: Discover, Offer, Request, Ack. Пока адреса нет, клиент отправляет broadcast с 0.0.0.0. В ответе сервер передаёт IP, маску, шлюз по умолчанию (option 3), DNS (option 6) и время аренды (option 51).'
    },
    steps: [
      {
        kind: 'observe',
        text: 'Подключите телефон к Wi-Fi «Beryl-Lab». В демо-режиме всё произойдёт само: дождитесь пакетов.',
        focus: { proto: 'DHCP', text: 'DISCOVER' },
        done: (events) => events.some((e) => e.proto === 'DHCP' && field(e, 'message') === 'DISCOVER')
      },
      {
        kind: 'text',
        text: 'Какой IP-адрес выдал вам роутер? Посмотрите пакет DHCP ACK.',
        focus: { proto: 'DHCP', text: 'ACK', field: 'your_ip' },
        expected: (events) => dhcpAck(events) && field(dhcpAck(events), 'your_ip'),
        hints: ['Откройте пакет DHCP ACK (шаг ④).', 'Ищите поле your_ip.', 'Адрес начинается с 10.77.0.'],
        why: 'Это ваш адрес в лаборатории. Пока аренда не закончится, он закреплён за вашим устройством.'
      },
      {
        kind: 'text',
        text: 'Какой адрес у шлюза (поле router)? Через него пакеты уходят в интернет.',
        focus: { proto: 'DHCP', text: 'ACK', field: 'router' },
        expected: (events) => gatewayIp(events),
        hints: ['Всё в том же пакете DHCP ACK.', 'Поле router.', 'Обычно это адрес самого роутера, оканчивающийся на .1'],
        why: 'Шлюз — это ворота из вашей сети во внешний мир. Всё, что адресовано не соседям, устройство отдаёт шлюзу.'
      },
      {
        kind: 'text',
        text: 'Какой DNS-сервер назначен (поле dns_servers)?',
        focus: { proto: 'DHCP', text: 'ACK', field: 'dns_servers' },
        expected: (events) => dhcpAck(events) && field(dhcpAck(events), 'dns_servers'),
        hints: ['Поле dns_servers в пакете DHCP ACK.', 'Это тоже адрес из вашей сети.'],
        why: 'DNS — телефонная книга: по имени сайта находит его адрес. Здесь роутер сам выступает «справочной» и пересылает вопросы дальше.'
      },
      {
        kind: 'choice',
        text: 'На сколько выдан адрес (lease_time)?',
        focus: { proto: 'DHCP', text: 'ACK', field: 'lease_time' },
        options: () => ['1 час', '1 день', 'навсегда'],
        correct: (events) => {
          const ack = dhcpAck(events);
          const secs = ack && parseInt(field(ack, 'lease_time'), 10);
          return secs ? (secs >= 86400 ? '1 день' : '1 час') : null;
        },
        hints: ['Поле lease_time, значение в секундах.', '3600 секунд — это сколько минут?'],
        why: 'Аренда не вечная: устройство должно продлевать её. Так сеть не теряет адреса, когда телефоны уходят.'
      }
    ]
  },
  {
    id: 'gateway',
    icon: '🚪',
    title: 'Что такое шлюз',
    summary: 'Конверт в конверте: почему пинг в интернет идёт «к роутеру»',
    story: {
      simple:
        'Письмо в сети лежит в двух конвертах. На внешнем написан адрес ближайшего получателя (MAC), на внутреннем настоящий адрес (IP). Соседу письмо отдают прямо. А всё остальное отдают воротам — шлюзу, и он уже сам решает, как довезти.',
      detailed:
        'Ethernet-кадр адресуется по MAC в пределах одного L2-сегмента, IP-пакет внутри хранит конечный адрес. Для адреса вне подсети хост делает ARP на шлюз и шлёт кадр с MAC шлюза, а IP назначения остаётся прежним. Шлюз маршрутизирует дальше.'
    },
    steps: [
      {
        kind: 'observe',
        text: 'Устройство спрашивает «чей MAC у шлюза?». Дождитесь ARP-запроса про адрес шлюза.',
        focus: { proto: 'ARP', text: 'Who has' },
        done: (events) => {
          const gateway = gatewayIp(events);
          return !!gateway && events.some((e) => e.proto === 'ARP' && e.label.includes(`Who has ${gateway}?`));
        }
      },
      {
        kind: 'text',
        text: 'Найдите ARP-ответ шлюза. Какой у него MAC-адрес?',
        focus: { proto: 'ARP', text: 'is at', field: 'sender_mac' },
        expected: (events) => {
          const reply = arpReplyFrom(events, gatewayIp(events));
          return reply && field(reply, 'sender_mac');
        },
        hints: ['Ищите ARP-ответ вида «10.77.0.1 is at …».', 'Поле sender_mac.'],
        why: 'Запомните этот MAC: он нам скоро пригодится.'
      },
      {
        kind: 'observe',
        text: 'Теперь устройство «пингует» сайт в интернете. Дождитесь Echo request на внешний адрес.',
        focus: { proto: 'ICMP', text: 'Echo request' },
        done: (events) => !!internetPing(events)
      },
      {
        kind: 'choice',
        text: 'Откройте этот пинг и посмотрите слои. На какой MAC физически отправлен пакет, хотя IP-адрес назначения в интернете?',
        focus: { proto: 'ICMP', text: 'Echo request' },
        options: (events) => {
          const gateway = arpReplyFrom(events, gatewayIp(events));
          const neighbor = neighborPing(events);
          const gatewayMac = gateway && field(gateway, 'sender_mac');
          const neighborMac = neighbor && layerField(neighbor, 'Ethernet', 'dst_mac');
          return gatewayMac && neighborMac ? [neighborMac, gatewayMac, NOT_KNOWN_HERE] : null;
        },
        correct: (events) => {
          const ping = internetPing(events);
          return ping && layerField(ping, 'Ethernet', 'dst_mac');
        },
        hints: ['Откройте слой Ethernet: поле dst_mac.', 'Сравните с MAC шлюза из ARP-ответа.'],
        why: 'Внешний конверт адресован шлюзу, внутренний (IP) — сайту. Шлюз сам перепаковывает письмо дальше. Вот что значит «шлюз по умолчанию».'
      },
      {
        kind: 'observe',
        text: 'А теперь пинг соседа по сети. Дождитесь Echo request на адрес 10.77.0.x.',
        focus: { proto: 'ICMP', text: 'Echo request' },
        done: (events) => !!neighborPing(events)
      },
      {
        kind: 'choice',
        text: 'На какой MAC ушёл пинг соседа?',
        focus: { proto: 'ICMP', text: 'Echo request' },
        options: (events) => {
          const gateway = arpReplyFrom(events, gatewayIp(events));
          const neighbor = neighborPing(events);
          const gatewayMac = gateway && field(gateway, 'sender_mac');
          const neighborMac = neighbor && layerField(neighbor, 'Ethernet', 'dst_mac');
          return gatewayMac && neighborMac ? [gatewayMac, NOT_KNOWN_HERE, neighborMac] : null;
        },
        correct: (events) => {
          const ping = neighborPing(events);
          return ping && layerField(ping, 'Ethernet', 'dst_mac');
        },
        hints: ['Снова слой Ethernet, поле dst_mac.', 'Сосед живёт в вашей подсети, значит, ворота не нужны.'],
        why: 'Соседу письмо отдают напрямую: внешний и внутренний адрес указывают на одного получателя. Шлюз нужен только для всего, что за пределами вашей сети.'
      }
    ]
  },
  {
    id: 'phonebook',
    icon: '📖',
    title: 'Телефонная книга',
    summary: 'DNS: как имя сайта превращается в адрес и кто это видит',
    story: {
      simple:
        'Компьютеры не понимают «example.org», им нужны числа. Поэтому перед любым сайтом телефон звонит в «справочную» (DNS) и спрашивает адрес. Эти вопросы обычно летят открытым текстом, как открытка.',
      detailed:
        'Классический DNS идёт по UDP 53 без шифрования. Запрос содержит имя и тип записи, ответ содержит записи с TTL. Любой узел на пути (Wi-Fi, провайдер) видит имена, которые вы запрашиваете. DoT и DoH шифруют этот обмен.'
    },
    steps: [
      {
        kind: 'observe',
        text: 'Откройте любой сайт. Дождитесь DNS-запроса.',
        focus: { proto: 'DNS', text: '?' },
        done: (events) => !!dnsQuery(events)
      },
      {
        kind: 'text',
        text: 'Какое имя сайта запрашивало устройство?',
        focus: { proto: 'DNS', text: '?', field: 'qname' },
        expected: (events) => dnsQuery(events) && field(dnsQuery(events), 'qname'),
        hints: ['Откройте DNS-запрос.', 'Поле qname.'],
        why: 'Имя сайта передано открытым текстом. Это видно, даже если сам сайт работает по HTTPS.'
      },
      {
        kind: 'text',
        text: 'Какой IP-адрес вернула «справочная»?',
        focus: { proto: 'DNS', text: '→', field: 'answer' },
        expected: (events) => {
          const answer = dnsAnswer(events);
          const record = answer && answer.fields.find((f) => f.name === 'answer' && f.value.startsWith('A '));
          return record && record.value.slice(2);
        },
        hints: ['Откройте ответ DNS (стрелка влево).', 'Поле answer, запись типа A.'],
        why: 'Теперь телефон знает число и может установить соединение с сервером.'
      },
      {
        kind: 'choice',
        text: 'Кто мог бы прочитать этот DNS-запрос?',
        focus: { proto: 'DNS', text: '?' },
        options: () => [
          'Только роутер',
          'Любой, кто видит трафик сети: роутер, провайдер, владелец Wi-Fi',
          'Никто, DNS всегда зашифрован'
        ],
        correct: () => 'Любой, кто видит трафик сети: роутер, провайдер, владелец Wi-Fi',
        hints: ['Вы только что прочитали запрос сами, просто глядя на сеть.', 'Шифрования здесь нет.'],
        why: 'Поэтому есть DNS-over-HTTPS (DoH): он прячет вопросы внутри обычного HTTPS. Минус — теперь про ваши сайты знает DoH-провайдер, а не провайдер интернета. Это компромисс, а не волшебство.'
      }
    ]
  }
];
