import test from 'node:test';
import assert from 'node:assert/strict';
import { buildLetter, segments, RANDOM_PRINTABLE_PERCENT } from '../src/letter.js';

const hexOf = (bytes) => bytes.map((b) => b.toString(16).padStart(2, '0')).join('');
const utf8 = (text) => [...new TextEncoder().encode(text)];
const prefix = new Array(54).fill(0);

function http(headText, bodyBytes, bodyField) {
  const bytes = [...prefix, ...utf8(`${headText}\r\n\r\n`), ...bodyBytes];
  return {
    proto: 'HTTP',
    fields: bodyField === undefined ? [] : [{ name: 'body', value: bodyField }],
    layers: [
      { name: 'Ethernet', start: 0, end: 14, fields: [] },
      { name: 'HTTP', start: 54, end: bytes.length, fields: [] }
    ],
    hex: hexOf(bytes)
  };
}

function post(body) {
  return http('POST /login HTTP/1.1\r\nHost: bank.test', utf8(body), body);
}

function hotWords(event) {
  const letter = buildLetter(event);
  return segments(letter.text, letter.highlights).filter((s) => s.hot).map((s) => s.text);
}

function tlsRecord(type, bodyLength, fill = (i) => (i * 97 + 13) % 256, extra = []) {
  const body = Array.from({ length: bodyLength }, (_, i) => fill(i));
  const bytes = [...prefix, type, 3, 3, bodyLength >> 8, bodyLength & 255, ...body, ...extra];
  return {
    proto: 'TLS',
    fields: [],
    layers: [{ name: 'TLS', start: 54, end: bytes.length, fields: [] }],
    hex: hexOf(bytes)
  };
}

test('req_letter_001_http_post_is_text_with_password', () => {
  const event = post('user=anna&password=hunter2');
  const letter = buildLetter(event);
  assert.equal(letter.kind, 'text');
  assert.equal(letter.percent, 100);
  assert.equal(letter.truncated, false);
  assert.deepEqual(hotWords(event), ['hunter2']);
});

test('req_letter_001_password_one_does_not_light_up_http_version', () => {
  assert.deepEqual(hotWords(post('user=anna&password=1')), ['1']);
});

test('req_letter_001_password_with_equals_sign_is_fully_highlighted', () => {
  assert.deepEqual(hotWords(post('user=anna&pwd=a=b=c&x=1')), ['a=b=c']);
});

test('req_letter_001_non_password_field_is_not_highlighted', () => {
  assert.deepEqual(hotWords(post('user=anna&passport=zzz')), []);
});

test('req_letter_001_http_utf8_cyrillic_counts_as_readable', () => {
  const letter = buildLetter(http('HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8', utf8('Привет, мир! Это страница.')));
  assert.equal(letter.kind, 'text');
  assert.equal(letter.percent, 100);
  assert.match(letter.text, /Привет, мир/);
});

test('req_letter_001_http_gzip_body_is_binary_not_noise_not_cipher', () => {
  const gz = [0x1f, 0x8b, 0x08, 0x00, ...Array.from({ length: 80 }, (_, i) => (i * 37 + 200) % 256).map((b) => (b >= 0x20 && b < 0x7f ? b + 0x80 : b))];
  const letter = buildLetter(http('HTTP/1.1 200 OK\r\nContent-Encoding: gzip', gz));
  assert.equal(letter.proto, 'HTTP');
  assert.notEqual(letter.kind, 'cipher');
  assert.equal(letter.binary, true);
  assert.equal(letter.encoding, 'gzip');
  assert.ok(letter.percent < 90);
});

test('req_letter_001_tls_application_data_is_cipher_with_header', () => {
  const letter = buildLetter(tlsRecord(0x17, 96));
  assert.equal(letter.kind, 'cipher');
  assert.equal(letter.header.version, 'TLS 1.2');
  assert.equal(letter.header.length, 96);
  assert.equal(letter.body.length, 96);
  assert.equal(letter.moreRecords, false);
});

test('req_letter_001_tls_client_hello_is_not_cipher', () => {
  const letter = buildLetter(tlsRecord(0x16, 60, (i) => 0x20 + (i % 50)));
  assert.equal(letter.kind, 'mixed');
  assert.equal(letter.handshake, true);
});

test('req_letter_001_tls_alert_is_signal_without_percentage', () => {
  const letter = buildLetter(tlsRecord(0x15, 2, () => 1));
  assert.equal(letter.kind, 'signal');
  assert.equal(letter.percent, null);
  const ccs = buildLetter(tlsRecord(0x14, 1, () => 1));
  assert.equal(ccs.kind, 'signal');
});

test('req_letter_001_two_records_in_one_segment_cut_body_by_length', () => {
  const second = [0x17, 3, 3, 0, 4, 1, 2, 3, 4];
  const letter = buildLetter(tlsRecord(0x17, 10, () => 0x41, second));
  assert.equal(letter.body.length, 10);
  assert.ok(letter.body.every((b) => b === 0x41));
  assert.equal(letter.moreRecords, true);
});

test('req_letter_001_truncated_capture_reports_real_length', () => {
  const event = tlsRecord(0x17, 200, (i) => i);
  event.layers[0].end = 54 + 1205;
  const letter = buildLetter(event);
  assert.equal(letter.truncated, true);
  assert.equal(letter.capturedLength, 205);
  assert.equal(letter.realLength, 1205);
  assert.equal(letter.body.length, 200);
});

test('req_letter_001_no_content_layer_gives_null', () => {
  const arp = {
    proto: 'ARP',
    fields: [],
    layers: [{ name: 'Ethernet', start: 0, end: 14, fields: [] }, { name: 'ARP', start: 14, end: 42, fields: [] }],
    hex: hexOf(new Array(42).fill(1))
  };
  assert.equal(buildLetter(arp), null);
  assert.equal(buildLetter({ proto: 'ICMP', fields: [], layers: [], hex: '' }), null);
  assert.equal(buildLetter(null), null);
});

test('req_letter_001_dns_and_dhcp_payload_give_null', () => {
  const bytes = Array.from({ length: 60 }, (_, i) => (i * 5) % 256);
  for (const proto of ['DNS', 'DHCP']) {
    const event = {
      proto,
      fields: [],
      layers: [{ name: 'UDP', start: 34, end: 42, fields: [] }, { name: 'Payload', start: 42, end: 54 + 60, fields: [] }],
      hex: hexOf([...prefix, ...bytes])
    };
    assert.equal(buildLetter(event), null);
  }
});

test('req_letter_001_malformed_or_short_hex_does_not_throw', () => {
  const layers = [{ name: 'TLS', start: 54, end: 80, fields: [] }];
  assert.equal(buildLetter({ proto: 'TLS', fields: [], layers, hex: 'zz' }), null);
  assert.equal(buildLetter({ proto: 'TLS', fields: [], layers, hex: hexOf(prefix) }), null);
  const short = buildLetter({ proto: 'TLS', fields: [], layers, hex: hexOf([...prefix, 0x17, 3]) });
  assert.equal(short.header, null);
  assert.equal(short.kind, 'mixed');
  assert.equal(buildLetter({ proto: 'TLS', fields: [], layers: [{ name: 'TLS' }], hex: 'ab' }), null);
});

test('req_letter_001_random_printable_share_is_38_percent', () => {
  assert.equal(RANDOM_PRINTABLE_PERCENT, 38);
});
