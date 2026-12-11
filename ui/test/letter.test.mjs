import test from 'node:test';
import assert from 'node:assert/strict';
import { buildLetter, passwordValues, renderText, tileColor, RANDOM_PRINTABLE_PERCENT } from '../src/letter.js';

const hexOf = (bytes) => bytes.map((b) => b.toString(16).padStart(2, '0')).join('');
const ascii = (text) => [...text].map((c) => c.charCodeAt(0));
const prefix = new Array(54).fill(0);

function httpPost() {
  const body = 'user=anna&password=hunter2';
  const text = `POST /login HTTP/1.1\r\nHost: bank.test\r\n\r\n${body}`;
  const bytes = [...prefix, ...ascii(text)];
  return {
    proto: 'HTTP',
    fields: [
      { name: 'method', value: 'POST' },
      { name: 'body', value: body }
    ],
    layers: [
      { name: 'Ethernet', start: 0, end: 14, fields: [] },
      { name: 'TCP', start: 34, end: 54, fields: [] },
      { name: 'HTTP', start: 54, end: bytes.length, fields: [] }
    ],
    hex: hexOf(bytes)
  };
}

function tlsRecord(type, bodyLength, fill, stage) {
  const body = Array.from({ length: bodyLength }, (_, i) => fill(i));
  const bytes = [...prefix, type, 3, 3, bodyLength >> 8, bodyLength & 255, ...body];
  return {
    proto: 'TLS',
    fields: [{ name: 'tls_stage', value: stage }],
    layers: [{ name: 'TLS', start: 54, end: bytes.length, fields: [] }],
    hex: hexOf(bytes)
  };
}

test('req_letter_001_http_post_is_text_with_password', () => {
  const event = httpPost();
  const letter = buildLetter(event);
  assert.equal(letter.kind, 'text');
  assert.equal(letter.percent, 100);
  assert.equal(letter.truncated, false);
  assert.deepEqual(passwordValues(event), ['hunter2']);
  assert.match(renderText(letter.bytes), /POST \/login/);
});

test('req_letter_001_non_printable_bytes_become_dots', () => {
  assert.equal(renderText([0x41, 0x00, 0xff, 0x0a]), 'A··\n');
});

test('req_letter_001_tls_application_data_is_cipher_with_header', () => {
  const event = tlsRecord(0x17, 96, (i) => (i * 97 + 13) % 256, 'data');
  const letter = buildLetter(event);
  assert.equal(letter.kind, 'cipher');
  assert.equal(letter.header.contentTypeName, 'данные приложения');
  assert.equal(letter.header.version, 'TLS 1.2');
  assert.equal(letter.header.length, 96);
  assert.equal(letter.body.length, 96);
  assert.equal(letter.handshake, false);
});

test('req_letter_001_tls_client_hello_is_not_cipher', () => {
  const event = tlsRecord(0x16, 60, (i) => 0x20 + (i % 50), 'hello');
  const letter = buildLetter(event);
  assert.notEqual(letter.kind, 'cipher');
  assert.equal(letter.handshake, true);
  assert.equal(letter.header.contentTypeName, 'рукопожатие');
});

test('req_letter_001_truncated_capture_reports_real_length', () => {
  const event = tlsRecord(0x17, 200, (i) => i, 'data');
  event.layers[0].end = 54 + 1205;
  const letter = buildLetter(event);
  assert.equal(letter.truncated, true);
  assert.equal(letter.capturedLength, 205);
  assert.equal(letter.realLength, 1205);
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

test('req_letter_001_malformed_or_short_hex_does_not_throw', () => {
  const layers = [{ name: 'TLS', start: 54, end: 80, fields: [] }];
  assert.equal(buildLetter({ proto: 'TLS', fields: [], layers, hex: 'zz' }), null);
  assert.equal(buildLetter({ proto: 'TLS', fields: [], layers, hex: hexOf(prefix) }), null);
  const short = buildLetter({ proto: 'TLS', fields: [], layers, hex: hexOf([...prefix, 0x17, 3]) });
  assert.equal(short.header, null);
  assert.equal(short.kind, 'mixed');
  assert.equal(buildLetter({ proto: 'TLS', fields: [], layers: [{ name: 'TLS' }], hex: 'ab' }), null);
});

test('req_letter_001_password_field_name_pattern', () => {
  const event = { fields: [{ name: 'body', value: 'a=1&PWD=x&Passwd=y&passport=z&pass=w' }] };
  assert.deepEqual(passwordValues(event), ['x', 'y', 'w']);
});

test('req_letter_001_random_printable_share_is_38_percent', () => {
  assert.equal(RANDOM_PRINTABLE_PERCENT, 38);
});

test('req_letter_001_tile_color_is_deterministic', () => {
  assert.equal(tileColor(7), tileColor(7));
  assert.notEqual(tileColor(7), tileColor(8));
});
