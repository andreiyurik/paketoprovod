import test from 'node:test';
import assert from 'node:assert/strict';
import { summarizeObserver } from '../src/observer.js';

const f = (name, value) => ({ name, value });
const flow = (srcIp, srcPort, dstIp, dstPort) => [
  { name: 'IPv4', fields: [f('src_ip', srcIp), f('dst_ip', dstIp)] },
  { name: 'TCP', fields: [f('src_port', srcPort), f('dst_port', dstPort)] }
];
const dnsQuery = (name, ts) => ({ proto: 'DNS', label: `${name} A?`, ts_ms: ts, fields: [f('qname', name)] });
const hello = (name, ts) => ({
  proto: 'TLS',
  label: `ClientHello → ${name}`,
  ts_ms: ts,
  fields: [f('sni', name), f('tls_version', 'TLS 1.3'), f('tls_stage', 'client_hello')],
  layers: flow('10.77.0.101', '51514', '93.184.216.34', '443')
});
const data = (bytes, ts) => ({
  proto: 'TLS',
  label: `Application Data ${bytes}`,
  ts_ms: ts,
  fields: [f('encrypted_bytes', String(bytes)), f('tls_stage', 'data')],
  layers: flow('93.184.216.34', '443', '10.77.0.101', '51514')
});
const cert = (issuer, ts) => ({
  proto: 'TLS',
  label: 'Certificate',
  ts_ms: ts,
  fields: [f('cert_issuer', issuer), f('cert_subject', 'example.org'), f('tls_stage', 'cert')],
  layers: flow('93.184.216.34', '443', '10.77.0.101', '51514')
});
const post = (body) => ({
  proto: 'HTTP',
  label: 'HTTP POST /login',
  ts_ms: 5,
  fields: [f('method', 'POST'), f('path', '/login'), f('host', 'school-portal.test'), f('cookie', 'sid=abc'), f('body', body)]
});

test('req_obs_001_empty_events_give_empty_summary', () => {
  const summary = summarizeObserver([]);
  assert.equal(summary.empty, true);
  assert.deepEqual(summary.dns, []);
  assert.deepEqual(summary.sites, []);
  assert.deepEqual(summary.http, []);
  assert.equal(summary.mitmIssuer, null);
});

test('req_obs_002_dns_questions_counted_with_first_time', () => {
  const summary = summarizeObserver([
    dnsQuery('example.org', 10),
    dnsQuery('example.org', 20),
    { proto: 'DNS', label: 'example.org → A 1.2.3.4', ts_ms: 15, fields: [f('qname', 'example.org')] }
  ]);
  assert.deepEqual(summary.dns, [{ name: 'example.org', count: 2, firstTs: 10 }]);
  assert.equal(summary.empty, false);
});

test('req_obs_003_sni_site_collects_encrypted_packets_and_bytes_by_flow', () => {
  const summary = summarizeObserver([hello('example.org', 1), data(96, 2), data(1200, 3)]);
  assert.equal(summary.sites.length, 1);
  assert.equal(summary.sites[0].name, 'example.org');
  assert.equal(summary.sites[0].dataPackets, 2);
  assert.equal(summary.sites[0].dataBytes, 1296);
  assert.equal(summary.sites[0].dstIp, '93.184.216.34');
  assert.equal(summary.mitmIssuer, null);
});

test('req_obs_004_http_password_flagged_and_cookie_kept', () => {
  const summary = summarizeObserver([post('user=anna&password=qwerty123')]);
  assert.equal(summary.hasPassword, true);
  const [request] = summary.http;
  assert.equal(request.host, 'school-portal.test');
  assert.equal(request.path, '/login');
  assert.equal(request.cookie, 'sid=abc');
  assert.deepEqual(request.form, [
    { name: 'user', value: 'anna', secret: false },
    { name: 'password', value: 'qwerty123', secret: true }
  ]);
});

test('req_obs_005_http_without_password_not_flagged', () => {
  const summary = summarizeObserver([post('q=cats')]);
  assert.equal(summary.hasPassword, false);
});

test('req_obs_006_lab_ca_issuer_marks_mitm', () => {
  const summary = summarizeObserver([hello('example.org', 1), cert('Paketoprovod Lab CA', 2)]);
  assert.equal(summary.mitmIssuer, 'Paketoprovod Lab CA');
  assert.equal(summary.sites[0].mitm, true);
});

test('req_obs_007_trusted_issuer_is_not_mitm', () => {
  const summary = summarizeObserver([hello('example.org', 1), cert('Trusted Root CA', 2)]);
  assert.equal(summary.mitmIssuer, null);
  assert.equal(summary.sites[0].mitm, false);
});

test('req_obs_008_data_without_flow_layers_is_not_attributed', () => {
  const orphan = { proto: 'TLS', label: 'Application Data', ts_ms: 3, fields: [f('encrypted_bytes', '50'), f('tls_stage', 'data')] };
  const summary = summarizeObserver([hello('example.org', 1), orphan]);
  assert.equal(summary.sites[0].dataPackets, 0);
});
