import test from 'node:test';
import assert from 'node:assert/strict';
import { createPins, combine, evictedOnly, KIND_CAPS, TOTAL_CAP } from '../src/pins.js';
import { MISSIONS, eventsForStep } from '../src/missions.js';
import { KINDS } from '../src/kinds.js';

const f = (name, value) => ({ name, value });
const LIVE_SIZE = 600;
const CLIENT_MAC = 'aa:bb:cc:00:00:01';
const GATEWAY_MAC = '02:00:00:77:00:01';
const NEIGHBOR_MAC = 'ca:fe:00:00:00:02';
const idle = { mode: 'passive', chaos: { delay: 0, jitter: 0, loss: 0 } };
const lossy = { mode: 'passive', chaos: { delay: 0, jitter: 0, loss: 20 } };
const mitm = { mode: 'mitm', chaos: { delay: 0, jitter: 0, loss: 0 } };

const dhcp = (message, extra = []) => ({
  proto: 'DHCP',
  kind: KINDS[`DHCP_${message}`] ?? KINDS.DHCP_OTHER,
  label: `DHCP ${message}`,
  fields: [f('message', message), f('client_mac', CLIENT_MAC), ...extra]
});
const ack = (mac = CLIENT_MAC, ip = '10.77.0.101') => ({
  proto: 'DHCP',
  kind: KINDS.DHCP_ACK,
  label: 'DHCP ACK',
  fields: [
    f('message', 'ACK'),
    f('client_mac', mac),
    f('your_ip', ip),
    f('router', '10.77.0.1'),
    f('dns_servers', '10.77.0.1'),
    f('lease_time', '3600')
  ]
});
const ping = (ip, mac) => ({
  proto: 'ICMP',
  kind: KINDS.ICMP_ECHO_REQUEST,
  label: `Echo request → ${ip}`,
  fields: [f('type', 'echo request')],
  layers: [
    { name: 'Ethernet', fields: [f('dst_mac', mac)] },
    { name: 'IPv4', fields: [f('dst_ip', ip)] }
  ]
});
const dnsQ = (name) => ({ proto: 'DNS', kind: KINDS.DNS_QUERY, label: `${name} A?`, fields: [f('qname', name)] });
const dnsA = (name, ip) => ({ proto: 'DNS', kind: KINDS.DNS_ANSWER, label: `${name} → ${ip}`, fields: [f('qname', name), f('answer', `A ${ip}`)] });
const hello = (sni) => ({ proto: 'TLS', kind: KINDS.TLS_CLIENT_HELLO, label: `ClientHello → ${sni}`, fields: [f('sni', sni), f('tls_stage', 'hello')] });
const serverHello = (version) => ({
  proto: 'TLS',
  kind: KINDS.TLS_SERVER_HELLO,
  label: `ServerHello (${version})`,
  fields: [f('tls_version', version), f('tls_stage', 'hello')]
});
const cert = (issuer) => ({ proto: 'TLS', kind: KINDS.TLS_CERTIFICATE, label: `Certificate: bank.test ← ${issuer}`, fields: [f('cert_issuer', issuer)] });
const appData = (bytes) => ({
  proto: 'TLS',
  kind: KINDS.TLS_APPLICATION_DATA,
  label: `Application Data 🔒 ${bytes} Б`,
  fields: [f('encrypted_bytes', String(bytes)), f('tls_stage', 'data')]
});
const noise = (n) => ({ proto: 'TCP', kind: KINDS.TCP_HANDSHAKE_ACK, label: `ACK ${n}`, fields: [f('flags', 'ACK'), f('seq', String(n))] });

const scenario = () => [
  dhcp('DISCOVER', [f('hostname', 'phone')]),
  dhcp('OFFER'),
  dhcp('REQUEST'),
  ack(),
  ack('aa:bb:cc:00:00:02', '10.77.0.102'),
  ack(CLIENT_MAC, '10.77.0.103'),
  { proto: 'ARP', kind: KINDS.ARP_REQUEST, label: 'Who has 10.77.0.1? Tell 10.77.0.101', fields: [f('operation', 'request'), f('sender_ip', '10.77.0.101')] },
  {
    proto: 'ARP',
    kind: KINDS.ARP_REPLY,
    label: '10.77.0.1 is at 02:00:00:77:00:01',
    fields: [f('operation', 'reply'), f('sender_ip', '10.77.0.1'), f('sender_mac', GATEWAY_MAC)]
  },
  ping('93.184.216.34', GATEWAY_MAC),
  ping('10.77.0.150', NEIGHBOR_MAC),
  dnsQ('example.org'),
  dnsA('example.org', '93.184.216.34'),
  {
    proto: 'HTTP',
    kind: KINDS.HTTP_REQUEST,
    label: 'POST /login',
    src: '10.77.0.101',
    dst: '93.184.216.34',
    fields: [f('method', 'POST'), f('body', 'user=ann&password=hunter2')]
  },
  hello('example.org'),
  serverHello('TLS 1.2'),
  serverHello('TLS 1.3'),
  cert('Trusted Root CA'),
  cert('Paketoprovod Lab CA'),
  appData(96),
  appData(1200)
];

function session(events) {
  const pins = createPins();
  const live = [];
  let id = 0;
  const push = (event) => {
    const stamped = { ...event, id: ++id, ts_ms: id * 10 };
    live.push(stamped);
    pins.add(stamped);
    if (live.length > LIVE_SIZE) live.shift();
  };
  events.forEach(push);
  return { live, pins, push };
}

const withFlood = (s, count) => {
  for (let i = 0; i < count; i++) s.push(noise(i));
  return combine(s.pins.list(), s.live);
};

const normalize = (value) => JSON.stringify(value ?? null);

test('req_pin_001_eviction_keeps_latest_dhcp_ack', () => {
  const s = session([ack(CLIENT_MAC, '10.77.0.101'), ack(CLIENT_MAC, '10.77.0.102')]);
  const all = withFlood(s, 2000);
  assert.equal(s.live.some((e) => e.proto === 'DHCP'), false);
  const latest = all.filter((e) => e.proto === 'DHCP');
  assert.equal(latest.length, 1);
  assert.equal(latest[0].fields.find((x) => x.name === 'your_ip').value, '10.77.0.102');
});

test('req_pin_002_flood_of_unique_names_does_not_evict_dhcp_ack_or_exceed_caps', () => {
  const s = session([ack()]);
  for (let i = 0; i < 5000; i++) {
    s.push(dnsQ(`h${i}.example`));
    s.push(dnsA(`h${i}.example`, '1.2.3.4'));
    s.push(hello(`s${i}.example`));
    s.push(ping(`10.77.0.${i % 250}`, NEIGHBOR_MAC));
  }
  const pinned = s.pins.list();
  assert.ok(pinned.some((e) => e.proto === 'DHCP' && e.label === 'DHCP ACK'));
  assert.ok(pinned.filter((e) => e.proto === 'DNS' && e.label.endsWith('?')).length <= KIND_CAPS.dnsQuery);
  assert.ok(pinned.filter((e) => e.proto === 'DNS' && !e.label.endsWith('?')).length <= KIND_CAPS.dnsAnswer);
  assert.ok(s.pins.size() <= TOTAL_CAP);
});

test('req_pin_003_combined_view_is_time_ordered_and_duplicate_free', () => {
  const s = session(scenario());
  const all = withFlood(s, 700);
  const ids = all.map((e) => e.id);
  assert.deepEqual(ids, [...ids].sort((a, b) => a - b));
  assert.equal(new Set(ids).size, ids.length);
  assert.ok(all.length > s.live.length);
  const evicted = evictedOnly(s.pins.list(), s.live);
  assert.ok(evicted.every((e) => !s.live.some((l) => l.id === e.id)));
  assert.equal(all.length, evicted.length + s.live.length);
});

test('req_pin_004_clear_empties_pins', () => {
  const s = session(scenario());
  assert.ok(s.pins.size() > 0);
  s.pins.clear();
  assert.equal(s.pins.size(), 0);
  assert.deepEqual(s.pins.list(), []);
});

test('req_pin_005_every_text_and_choice_step_matches_ground_truth_after_2000_unrelated_events', () => {
  const truth = session(scenario()).live;
  const flooded = session(scenario());
  const after = withFlood(flooded, 2000);
  let checked = 0;
  for (const mission of MISSIONS) {
    for (const step of mission.steps) {
      const label = `${mission.id} ${step.text}`;
      if (step.kind === 'text') {
        assert.equal(normalize(step.expected(after)), normalize(step.expected(truth)), label);
        assert.notEqual(normalize(step.expected(after)), 'null', label);
        checked++;
      } else if (step.kind === 'choice') {
        assert.equal(normalize(step.correct(after)), normalize(step.correct(truth)), label);
        assert.equal(normalize(step.options(after)), normalize(step.options(truth)), label);
        assert.notEqual(normalize(step.correct(after)), 'null', label);
        checked++;
      }
    }
  }
  assert.ok(checked >= 20);
  assert.ok(after.length > flooded.live.length);
});

test('req_pin_006_stale_pinned_drops_do_not_satisfy_badlink_step', () => {
  const step = MISSIONS.find((m) => m.id === 'badlink').steps[1];
  const s = session([{ proto: 'TCP', kind: KINDS.TCP_SYN, label: 'SYN', dropped: true, fields: [f('flags', 'SYN')] }]);
  const known = withFlood(s, 3000);
  assert.equal(step.done(known, lossy), false);
  assert.equal(step.done(eventsForStep(step, s.live, known), lossy), false);
});

test('req_pin_007_pinned_lab_ca_cert_does_not_satisfy_forgedcert_mitm_step', () => {
  const step = MISSIONS.find((m) => m.id === 'forgedcert').steps[2];
  const s = session([cert('Paketoprovod Lab CA')]);
  const known = withFlood(s, 1000);
  assert.equal(step.done(known, mitm), true);
  assert.equal(step.done(eventsForStep(step, s.live, known), mitm), false);
});

test('req_pin_008_ack_is_not_evicted_by_dhcp_mac_flood', () => {
  const s = session([ack()]);
  for (let i = 0; i < 1000; i++) s.push({ proto: 'DHCP', kind: KINDS.DHCP_DISCOVER, label: 'DHCP DISCOVER', fields: [f('message', 'DISCOVER'), f('client_mac', `mac-${i}`)] });
  assert.ok(s.pins.list().some((e) => e.label === 'DHCP ACK'));
  assert.ok(s.pins.size() <= TOTAL_CAP);
});

test('req_pin_009_oversized_keys_are_clipped', () => {
  const pins = createPins();
  pins.add({ id: 1, proto: 'DNS', kind: KINDS.DNS_QUERY, label: 'x A?', fields: [f('qname', 'a'.repeat(100000))] });
  pins.add({ id: 2, proto: 'DNS', kind: KINDS.DNS_QUERY, label: 'x A?', fields: [f('qname', `${'a'.repeat(100000)}b`)] });
  assert.equal(pins.size(), 1);
});

test('req_pin_010_forged_arp_replies_do_not_evict_gateway_arp_reply', () => {
  const s = session([ack(), { proto: 'ARP', kind: KINDS.ARP_REPLY, label: '10.77.0.1 is at gw', fields: [f('operation', 'reply'), f('sender_ip', '10.77.0.1'), f('sender_mac', GATEWAY_MAC)] }]);
  for (let i = 0; i < 100; i++) {
    s.push({ proto: 'ARP', kind: KINDS.ARP_REPLY, label: `fake ${i}`, fields: [f('operation', 'reply'), f('sender_ip', `10.77.1.${i}`), f('sender_mac', `de:ad:00:00:00:${i}`)] });
  }
  assert.ok(s.pins.list().some((e) => e.label === '10.77.0.1 is at gw'));
  assert.ok(s.pins.list().filter((e) => e.proto === 'ARP' && e.fields.some((x) => x.value === 'reply')).length <= KIND_CAPS.arpReply);
});

test('req_pin_011_forged_dhcp_acks_keep_gateway_arp_reply_and_newest_ack', () => {
  const s = session([ack(), { proto: 'ARP', kind: KINDS.ARP_REPLY, label: '10.77.0.1 is at gw', fields: [f('operation', 'reply'), f('sender_ip', '10.77.0.1'), f('sender_mac', GATEWAY_MAC)] }]);
  for (let i = 0; i < 100; i++) s.push(ack(`de:ad:00:00:00:${i}`, `10.77.2.${i}`));
  const pinned = s.pins.list();
  assert.ok(pinned.some((e) => e.label === '10.77.0.1 is at gw'));
  assert.ok(pinned.some((e) => e.fields.some((x) => x.value === 'de:ad:00:00:00:99')));
  assert.ok(pinned.filter((e) => e.label === 'DHCP ACK').length <= KIND_CAPS.dhcpAck);
});

test('req_pin_012_equal_sized_tls_data_does_not_churn_pins', () => {
  const pins = createPins();
  assert.equal(pins.add({ id: 1, ...appData(500) }), true);
  assert.equal(pins.add({ id: 2, ...appData(500) }), false);
  assert.equal(pins.add({ id: 3, ...appData(600) }), true);
});
