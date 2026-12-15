import { PORTAL_URL } from './lab.js';
import { KINDS, KIND_GROUPS, isClientHello, isDnsQuery, isHttpRequest, isRetransmission, isServerHello, isTcpSyn } from './kinds.js';

const field = (event, name) => event.fields.find((f) => f.name === name)?.value;
const layerField = (event, layer, name) =>
  event.layers?.find((l) => l.name === layer)?.fields.find((f) => f.name === name)?.value;

function findLast(events, predicate) {
  for (let i = events.length - 1; i >= 0; i--) if (predicate(events[i])) return events[i];
  return null;
}

const dhcpAck = (events) => findLast(events, (e) => e.kind === KINDS.DHCP_ACK);
const gatewayIp = (events) => {
  const ack = dhcpAck(events);
  return ack ? field(ack, 'router') : null;
};
const arpReplyFrom = (events, ip) =>
  findLast(events, (e) => e.kind === KINDS.ARP_REPLY && field(e, 'sender_ip') === ip);
const echoRequest = (events, predicate) =>
  findLast(events, (e) => e.kind === KINDS.ICMP_ECHO_REQUEST && predicate(layerField(e, 'IPv4', 'dst_ip')));
const internetPing = (events) => echoRequest(events, (ip) => ip && !ip.startsWith('10.') && !ip.startsWith('192.168.'));
const neighborPing = (events) => {
  const gateway = gatewayIp(events);
  return echoRequest(events, (ip) => ip && ip.startsWith('10.77.0.') && ip !== gateway);
};
const dnsQuery = (events) => findLast(events, isDnsQuery);
const dnsAnswer = (events) =>
  findLast(events, (e) => e.kind === KINDS.DNS_ANSWER && e.fields.some((f) => f.name === 'answer' && f.value.startsWith('A ')));

const httpLogin = (events) =>
  findLast(events, (e) => isHttpRequest(e) && field(e, 'method') === 'POST' && !!field(e, 'body'));
const formValue = (event, name) => {
  const body = event && field(event, 'body');
  const pair = body && body.split('&').find((p) => p.startsWith(`${name}=`));
  return pair ? pair.slice(name.length + 1) : null;
};
const clientHello = (events) => findLast(events, isClientHello);
const certificate = (events) => findLast(events, (e) => e.proto === 'TLS' && e.fields.some((f) => f.name === 'cert_issuer'));
const RETRANSMIT_WINDOW_MS = 15000;
const RECENT_WINDOW_MS = 30000;
const retransmitted = (events) => {
  const lastSeen = new Map();
  const newest = events.length ? events[events.length - 1].ts_ms : 0;
  return events.some((e) => {
    if (newest - e.ts_ms > RECENT_WINDOW_MS) return false;
    if (isRetransmission(e)) return true;
    if (!isTcpSyn(e) || field(e, 'flags') !== 'SYN') return false;
    const key = `${e.src}:${field(e, 'src_port')}:${field(e, 'seq')}`;
    const previous = lastSeen.get(key);
    lastSeen.set(key, e.ts_ms);
    return previous !== undefined && e.ts_ms - previous < RETRANSMIT_WINDOW_MS;
  });
};

const seenValues = (events, predicate, name) => [
  ...new Set(events.filter(predicate).map((e) => field(e, name)).filter(Boolean))
];
const helloNames = (events) => seenValues(events, isClientHello, 'sni');
const negotiatedVersions = (events) =>
  seenValues(events, isServerHello, 'tls_version');
const issuers = (events, only) =>
  seenValues(events, (e) => e.proto === 'TLS' && e.fields.some((f) => f.name === 'cert_issuer'), 'cert_issuer').filter(
    (name) => !only || name.includes(only)
  );

const NOT_KNOWN_HERE = 'MAC самого сервера (в этой сети его не знает никто)';

export const eventsForStep = (step, live, known) => (step.recent ? live : known);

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
        focus: { kinds: KIND_GROUPS.dhcpDiscover },
        done: (events) => events.some((e) => e.kind === KINDS.DHCP_DISCOVER)
      },
      {
        kind: 'text',
        text: 'Какой IP-адрес выдал вам роутер? Посмотрите пакет DHCP ACK.',
        focus: { kinds: KIND_GROUPS.dhcpAck, field: 'your_ip' },
        expected: (events) => dhcpAck(events) && field(dhcpAck(events), 'your_ip'),
        hints: ['Откройте пакет DHCP ACK (шаг ④).', 'Ищите поле your_ip.', 'Адрес начинается с 10.77.0.'],
        why: 'Это ваш адрес в лаборатории. Пока аренда не закончится, он закреплён за вашим устройством.'
      },
      {
        kind: 'text',
        text: 'Какой адрес у шлюза (поле router)? Через него пакеты уходят в интернет.',
        focus: { kinds: KIND_GROUPS.dhcpAck, field: 'router' },
        expected: (events) => gatewayIp(events),
        hints: ['Всё в том же пакете DHCP ACK.', 'Поле router.', 'Обычно это адрес самого роутера, оканчивающийся на .1'],
        why: 'Шлюз — это ворота из вашей сети во внешний мир. Всё, что адресовано не соседям, устройство отдаёт шлюзу.'
      },
      {
        kind: 'text',
        text: 'Какой DNS-сервер назначен (поле dns_servers)?',
        focus: { kinds: KIND_GROUPS.dhcpAck, field: 'dns_servers' },
        expected: (events) => dhcpAck(events) && field(dhcpAck(events), 'dns_servers'),
        hints: ['Поле dns_servers в пакете DHCP ACK.', 'Это тоже адрес из вашей сети.'],
        why: 'DNS — телефонная книга: по имени сайта находит его адрес. Здесь роутер сам выступает «справочной» и пересылает вопросы дальше.'
      },
      {
        kind: 'choice',
        text: 'На сколько выдан адрес (lease_time)?',
        focus: { kinds: KIND_GROUPS.dhcpAck, field: 'lease_time' },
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
        focus: { kinds: KIND_GROUPS.arpRequest },
        done: (events) => {
          const gateway = gatewayIp(events);
          return !!gateway && events.some((e) => e.kind === KINDS.ARP_REQUEST && field(e, 'target_ip') === gateway);
        }
      },
      {
        kind: 'text',
        text: 'Найдите ARP-ответ шлюза. Какой у него MAC-адрес?',
        focus: { kinds: KIND_GROUPS.arpReply, field: 'sender_mac' },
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
        focus: { kinds: KIND_GROUPS.echoRequest },
        done: (events) => !!internetPing(events)
      },
      {
        kind: 'choice',
        text: 'Откройте этот пинг и посмотрите слои. На какой MAC физически отправлен пакет, хотя IP-адрес назначения в интернете?',
        focus: { kinds: KIND_GROUPS.echoRequest },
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
        focus: { kinds: KIND_GROUPS.echoRequest },
        done: (events) => !!neighborPing(events)
      },
      {
        kind: 'choice',
        text: 'На какой MAC ушёл пинг соседа?',
        focus: { kinds: KIND_GROUPS.echoRequest },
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
        focus: { kinds: KIND_GROUPS.dnsQuery },
        done: (events) => !!dnsQuery(events)
      },
      {
        kind: 'text',
        text: 'Какое имя сайта запрашивало устройство?',
        focus: { kinds: KIND_GROUPS.dnsQuery, field: 'qname' },
        expected: (events) => dnsQuery(events) && field(dnsQuery(events), 'qname'),
        hints: ['Откройте DNS-запрос.', 'Поле qname.'],
        why: 'Имя сайта передано открытым текстом. Это видно, даже если сам сайт работает по HTTPS.'
      },
      {
        kind: 'text',
        text: 'Какой IP-адрес вернула «справочная»?',
        focus: { kinds: KIND_GROUPS.dnsAnswer, field: 'answer' },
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
        focus: { kinds: KIND_GROUPS.dnsQuery },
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
  },
  {
    id: 'postcard',
    icon: '📮',
    title: 'Открытка',
    summary: 'HTTP: что видит тот, кто слушает сеть в кафе',
    story: {
      simple:
        'Представьте, что вы отправляете письмо без конверта: открыткой. Любой почтальон, сосед по очереди или человек за соседним столиком в кафе может прочитать текст. Так работает обычный HTTP.',
      detailed:
        'HTTP передаёт запросы и ответы без шифрования. Любой узел на пути (общий Wi-Fi, провайдер, взломанный роутер) может прочитать адрес страницы, cookie и данные форм и при желании изменить ответ. Здесь вы сами станете этим «шпионом в кафе».'
    },
    steps: [
      {
        kind: 'observe',
        text: `С телефона в Wi-Fi Beryl-Lab откройте учебную страницу ${PORTAL_URL} (именно http, не https), придумайте логин и пароль (настоящие нельзя!) и нажмите «Войти». В демо форма отправится сама. Дождитесь пакета HTTP POST.`,
        hints: [`Адрес страницы: ${PORTAL_URL}`,'Если браузер сам переходит на https, допишите http:// вручную.'],
        focus: { kinds: KIND_GROUPS.httpPost },
        done: (events) => !!httpLogin(events)
      },
      {
        kind: 'text',
        text: 'Какое имя пользователя ввёл человек? Найдите его в теле запроса (body).',
        focus: { kinds: KIND_GROUPS.httpPost, field: 'body' },
        expected: (events) => formValue(httpLogin(events), 'user'),
        hints: ['Откройте пакет HTTP POST.', 'Поле body содержит пары имя=значение.', 'Ищите user=…'],
        why: 'Вы прочитали это, просто глядя на сеть. Никакого взлома не потребовалось.'
      },
      {
        kind: 'text',
        text: 'А какой у него пароль?',
        focus: { kinds: KIND_GROUPS.httpPost, field: 'body' },
        expected: (events) => formValue(httpLogin(events), 'password'),
        hints: ['Тот же пакет, поле body.', 'Ищите password=…'],
        why: 'Пароль лежит открытым текстом. Поэтому нельзя вводить пароли на сайтах с HTTP, особенно в общем Wi-Fi.'
      },
      {
        kind: 'choice',
        text: 'Кто на пути мог бы прочитать этот пароль?',
        focus: { kinds: KIND_GROUPS.httpPost },
        options: () => [
          'Только сам сайт',
          'Любой, кто видит трафик: роутер, провайдер, сосед по Wi-Fi',
          'Никто, пароли всегда скрыты'
        ],
        correct: () => 'Любой, кто видит трафик: роутер, провайдер, сосед по Wi-Fi',
        hints: ['Вы только что сделали это сами.'],
        why: 'Отсюда правило: чувствительные данные только по HTTPS. Следующая миссия покажет, что видно в этом случае.'
      }
    ]
  },
  {
    id: 'envelope',
    icon: '✉️',
    title: 'Запечатанный конверт',
    summary: 'HTTPS: что скрыто и что всё-таки видно',
    story: {
      simple:
        'HTTPS кладёт письмо в запечатанный конверт. Содержимое не прочитать. Но на конверте остаются адрес получателя и размер. Давайте посмотрим, что именно видно.',
      detailed:
        'TLS шифрует данные приложения, но рукопожатие начинается открыто: ClientHello содержит версию, шифры и имя сайта (SNI). После обмена ключами видны только размеры и время записей. Метаданные остаются: кто, к кому, когда и сколько.'
    },
    steps: [
      {
        kind: 'observe',
        text: 'Откройте сайт по HTTPS. Дождитесь пакета TLS ClientHello.',
        focus: { kinds: KIND_GROUPS.clientHello },
        done: (events) => !!clientHello(events)
      },
      {
        kind: 'text',
        text: 'Какой сайт открывает телефон? Имя видно открытым текстом в поле sni.',
        focus: { kinds: KIND_GROUPS.clientHello, field: 'sni' },
        expected: (events) => helloNames(events),
        hints: ['Откройте пакет ClientHello.', 'Поле sni.'],
        why: 'Даже при HTTPS наблюдатель знает, какие сайты вы посещаете (но не какие страницы и что на них).'
      },
      {
        kind: 'text',
        text: 'Какая версия TLS согласована? Посмотрите ServerHello.',
        focus: { kinds: KIND_GROUPS.serverHello, field: 'tls_version' },
        expected: (events) => negotiatedVersions(events),
        hints: ['Откройте пакет ServerHello.', 'Поле tls_version.'],
        why: 'Чем новее версия, тем меньше открытых данных и тем надёжнее шифры.'
      },
      {
        kind: 'choice',
        text: 'Откройте пакет Application Data и слой TLS. Что вы видите в ASCII-столбце?',
        focus: { kinds: KIND_GROUPS.tlsData },
        options: () => [
          'Читаемый текст страницы',
          'Случайную кашу из байтов: содержимое зашифровано',
          'Только пароль'
        ],
        correct: () => 'Случайную кашу из байтов: содержимое зашифровано',
        hints: ['Сравните с пакетом HTTP POST из прошлой миссии.'],
        why: 'Шпион в кафе видит лишь, что вы разговариваете с example.org, и сколько данных передано. Содержимое защищено.'
      },
      {
        kind: 'text',
        text: 'Сколько байт зашифрованных данных в самом большом пакете Application Data?',
        focus: { kinds: KIND_GROUPS.tlsData, field: 'encrypted_bytes' },
        expected: (events) => {
          const sizes = events
            .filter((e) => e.kind === KINDS.TLS_APPLICATION_DATA)
            .map((e) => Number(field(e, 'encrypted_bytes')));
          return sizes.length ? String(Math.max(...sizes)) : null;
        },
        hints: ['Поле encrypted_bytes в каждом пакете Application Data.', 'Сравните размеры и выберите большее.'],
        why: 'Размер и время утекают даже при шифровании. По ним иногда угадывают, какое видео или страницу открыл человек.'
      }
    ]
  },
  {
    id: 'badlink',
    icon: '📶',
    title: 'Плохая связь',
    summary: 'Потери и задержка: почему интернет «тормозит»',
    story: {
      simple:
        'Представьте почтальона, который иногда теряет письма. Отправитель ждёт расписку, а её нет, и он отправляет письмо ещё раз, но теперь ждёт дольше. Так сеть с потерями становится медленной.',
      detailed:
        'TCP подтверждает каждый сегмент. Если подтверждения нет до таймаута (RTO), сегмент отправляется заново, а RTO удваивается (экспоненциальный backoff). Поэтому даже 5 % потерь заметно замедляют соединение, а задержка и джиттер ломают звонки и игры.'
    },
    steps: [
      {
        kind: 'observe',
        text: 'Откройте вкладку «Лаборатория» и нажмите «Плохой Wi-Fi». Нужны потери не меньше 5 %: «Мобильная сеть» и «Спутник» не подойдут (или поставьте потери от 5 % вручную).',
        focus: null,
        hints: ['Потери (loss) должны быть не меньше 5 %.', 'Пресет «Плохой Wi-Fi» даёт ровно 5 %, у «Мобильной сети» 2 %, у «Спутника» 1 %.'],
        done: (events, lab) => !!lab && lab.chaos.loss >= 5
      },
      {
        kind: 'observe',
        text: 'Подождите: на диаграмме появятся повторные отправки (красный пунктир, подпись «повтор N»). Это телефон повторяет своё письмо, потому что ответ роутера потерялся по дороге. Сам потерянный пакет не виден. Если повторов долго нет, нажмите «Плохой Wi-Fi» ещё раз или поднимите потери.',
        focus: null,
        hints: ['Ищите стрелки с пунктиром и подписью «повтор 1», «повтор 2».', 'Если долго нет повторов, подождите ещё: при 5 % потерь они бывают не в каждом рукопожатии.'],
        recent: true,
        done: (events, lab) => !!lab && lab.chaos.loss >= 5 && retransmitted(events)
      },
      {
        kind: 'choice',
        text: 'Что делает отправитель, когда расписка не пришла?',
        focus: null,
        options: () => [
          'Сдаётся и закрывает соединение сразу',
          'Отправляет пакет снова и каждый раз ждёт дольше',
          'Отправляет пакет снова, но с той же паузой'
        ],
        correct: () => 'Отправляет пакет снова и каждый раз ждёт дольше',
        hints: ['Посмотрите на метки «повтор 1», «повтор 2» и на паузы между ними.'],
        why: 'Пауза удваивается: 1 с, 2 с, 4 с. Поэтому при плохой связи страницы не просто грузятся чуть дольше, а «замирают».'
      },
      {
        kind: 'choice',
        text: 'Почему видеозвонок страдает от джиттера, даже если потерь нет?',
        focus: null,
        options: () => [
          'Пакеты приходят в разное время, и звук рвётся',
          'Из-за джиттера пакеты шифруются хуже',
          'Джиттер меняет IP-адрес'
        ],
        correct: () => 'Пакеты приходят в разное время, и звук рвётся',
        hints: ['Джиттер — это разброс задержки.'],
        why: 'Звонку нужны пакеты ровно по расписанию. Нестабильная задержка хуже, чем стабильно большая.'
      },
      {
        kind: 'observe',
        text: 'Верните нормальную сеть: пресет «Идеально».',
        focus: null,
        done: (events, lab) => !!lab && lab.chaos.loss === 0 && lab.chaos.delay === 0
      }
    ]
  },
  {
    id: 'forgedcert',
    icon: '🎭',
    title: 'Подмена сертификата',
    summary: 'MITM: кто стоит между вами и сайтом',
    story: {
      simple:
        'Сертификат — это паспорт сайта. Его выдаёт организация, которой доверяет ваше устройство. Что будет, если между вами и сайтом встанет «переводчик» со своим паспортом? Мы проверим это в своей учебной сети и только со своим устройством.',
      detailed:
        'При MITM прокси завершает TLS на себе и выдаёт клиенту сертификат, подписанный собственным центром (здесь: Paketoprovod Lab CA). Устройство примет его без предупреждений только если этот центр установлен в доверенные. Так работают корпоративные прокси и отладчики, и так же действует атакующий, если убедить пользователя установить чужой корневой сертификат.'
    },
    steps: [
      {
        kind: 'observe',
        text: 'Откройте сайт по HTTPS. Дождитесь пакета TLS Certificate (в TLS 1.2 он передаётся открыто).',
        focus: { kinds: KIND_GROUPS.certificate },
        done: (events) => !!certificate(events)
      },
      {
        kind: 'text',
        text: 'Кто выдал сертификат этому сайту? Посмотрите поле cert_issuer.',
        focus: { kinds: KIND_GROUPS.certificate, field: 'cert_issuer' },
        expected: (events) => issuers(events),
        hints: ['Откройте пакет TLS Certificate.', 'Поле cert_issuer.'],
        why: 'Это «паспортный стол», подписавший паспорт сайта. Ваше устройство доверяет ему заранее.'
      },
      {
        kind: 'observe',
        text: 'Вкладка «Лаборатория»: включите режим «Расшифровка» (только для своего устройства!) и дождитесь нового сертификата.',
        focus: { kinds: KIND_GROUPS.certificate },
        recent: true,
        done: (events, lab) => {
          const cert = certificate(events);
          return !!lab && lab.mode === 'mitm' && !!cert && field(cert, 'cert_issuer').includes('Lab CA');
        }
      },
      {
        kind: 'text',
        text: 'Кто теперь указан в cert_issuer?',
        focus: { kinds: KIND_GROUPS.certificate, field: 'cert_issuer' },
        expected: (events) => issuers(events, 'Lab CA'),
        hints: ['Откройте самый свежий пакет Certificate.', 'Поле cert_issuer изменилось.'],
        why: 'Сайт тот же, а «паспортный стол» другой: паспорт подписал наш учебный центр. Сертификат подменён.'
      },
      {
        kind: 'choice',
        text: 'Почему обычный браузер обычно покажет предупреждение при такой подмене?',
        focus: null,
        options: () => [
          'Устройство не доверяет центру Lab CA, пока его не установили вручную',
          'Браузер не умеет читать сертификаты',
          'Подпись у сайта слишком длинная'
        ],
        correct: () => 'Устройство не доверяет центру Lab CA, пока его не установили вручную',
        hints: ['Вспомните: доверие к центрам выдачи заложено в устройстве заранее.'],
        why: 'Поэтому никогда не устанавливайте чужие корневые сертификаты и не игнорируйте предупреждения браузера. А MITM на своём устройстве — отличный способ увидеть, что происходит внутри HTTPS.'
      },
      {
        kind: 'observe',
        text: 'Верните режим «Пассив».',
        focus: null,
        done: (events, lab) => !!lab && lab.mode === 'passive'
      }
    ]
  }
];
