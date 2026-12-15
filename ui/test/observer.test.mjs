import test from 'node:test';
import assert from 'node:assert/strict';
import { summarizeObserver } from '../src/observer.js';
import { KINDS } from '../src/kinds.js';

const f = (name, value) => ({ name, value });
const flow = (srcIp, srcPort, dstIp, dstPort) => [
  { name: 'IPv4', fields: [f('src_ip', srcIp), f('dst_ip', dstIp)] },
  { name: 'TCP', fields: [f('src_port', srcPort), f('dst_port', dstPort)] }
];
const dnsQuery = (name, ts) => ({ proto: 'DNS', kind: KINDS.DNS_QUERY, label: `${name} A?`, ts_ms: ts, fields: [f('qname', name)] });
const hello = (name, ts, srcPort = '51514') => ({
  proto: 'TLS',
  kind: KINDS.TLS_CLIENT_HELLO,
  label: `ClientHello → ${name}`,
  ts_ms: ts,
  fields: [f('sni', name), f('tls_version', 'TLS 1.3'), f('tls_stage', 'hello')],
  layers: flow('10.77.0.101', srcPort, '93.184.216.34', '443')
});
const serverHello = (version, ts) => ({
  proto: 'TLS',
  kind: KINDS.TLS_SERVER_HELLO,
  label: `ServerHello (${version})`,
  ts_ms: ts,
  fields: [f('tls_version', version), f('cipher', 'TLS_AES_256_GCM_SHA384'), f('tls_stage', 'hello')],
  layers: flow('93.184.216.34', '443', '10.77.0.101', '51514')
});
const data = (bytes, ts, dstPort = '51514') => ({
  proto: 'TLS',
  kind: KINDS.TLS_APPLICATION_DATA,
  label: `Application Data 🔒 ${bytes} Б`,
  ts_ms: ts,
  fields: [f('encrypted_bytes', String(bytes)), f('tls_stage', 'data')],
  layers: flow('93.184.216.34', '443', '10.77.0.101', dstPort)
});
const cert = (issuer, ts) => ({
  proto: 'TLS',
  kind: KINDS.TLS_CERTIFICATE,
  label: 'Certificate',
  ts_ms: ts,
  fields: [f('cert_issuer', issuer), f('cert_subject', 'example.org'), f('tls_stage', 'cert')],
  layers: flow('93.184.216.34', '443', '10.77.0.101', '51514')
});
const post = (body) => ({
  proto: 'HTTP',
  kind: KINDS.HTTP_REQUEST,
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
    { proto: 'DNS', kind: KINDS.DNS_ANSWER, label: 'example.org → A 1.2.3.4', ts_ms: 15, fields: [f('qname', 'example.org')] }
  ]);
  assert.deepEqual(summary.dns, [{ name: 'example.org', count: 2, firstTs: 10 }]);
  assert.equal(summary.empty, false);
});

test('req_obs_019_retransmitted_dns_attempts_are_not_counted', () => {
  const retry = { ...dnsQuery('example.org', 20), fields: [f('qname', 'example.org'), f('attempt', '2')] };
  const summary = summarizeObserver([dnsQuery('example.org', 10), retry]);
  assert.deepEqual(summary.dns, [{ name: 'example.org', count: 1, firstTs: 10 }]);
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
  const orphan = { proto: 'TLS', kind: KINDS.TLS_APPLICATION_DATA, label: 'Application Data', ts_ms: 3, fields: [f('encrypted_bytes', '50'), f('tls_stage', 'data')] };
  const summary = summarizeObserver([hello('example.org', 1), orphan]);
  assert.equal(summary.sites[0].dataPackets, 0);
});

test('req_obs_009_missing_sni_dash_is_hidden_flow_not_a_site_named_dash', () => {
  const summary = summarizeObserver([hello('—', 1), data(100, 2)]);
  assert.equal(summary.sites.length, 1);
  assert.equal(summary.sites[0].name, null);
  assert.equal(summary.sites[0].hidden, true);
  assert.equal(summary.sites[0].dstIp, '93.184.216.34');
  assert.equal(summary.sites[0].dataBytes, 100);
});

test('req_obs_010_port_reuse_starts_new_entry', () => {
  const summary = summarizeObserver([hello('a.test', 1), data(10, 2), hello('b.test', 3), data(20, 4)]);
  assert.deepEqual(summary.sites.map((s) => [s.name, s.dataBytes]), [['a.test', 10], ['b.test', 20]]);
});

test('req_obs_011_flow_without_client_hello_goes_to_unnamed_entry_by_ip', () => {
  const summary = summarizeObserver([data(50, 1, '40000'), data(70, 2, '40001')]);
  assert.equal(summary.sites.length, 1);
  assert.equal(summary.sites[0].unnamed, true);
  assert.equal(summary.sites[0].dstIp, '93.184.216.34');
  assert.equal(summary.sites[0].dataBytes, 120);
});

test('req_obs_012_passport_and_bypass_not_flagged_but_passwd_and_pwd_are', () => {
  assert.equal(summarizeObserver([post('passport=123&bypass=1')]).hasPassword, false);
  assert.equal(summarizeObserver([post('PASSWD=x')]).hasPassword, true);
  assert.equal(summarizeObserver([post('pwd=x')]).hasPassword, true);
  assert.equal(summarizeObserver([post('Pass=x')]).hasPassword, true);
});

test('req_obs_013_malformed_percent_encoding_does_not_throw', () => {
  const summary = summarizeObserver([post('password=100%&user=a%20b')]);
  assert.equal(summary.http[0].form[0].value, '100%');
  assert.equal(summary.http[0].form[1].value, 'a b');
  assert.equal(summary.hasPassword, true);
});

test('req_obs_014_lab_decrypt_mode_sets_proxy_reads_without_issuer', () => {
  assert.equal(summarizeObserver([hello('a.test', 1)], { mode: 'mitm' }).labProxyReads, true);
  assert.equal(summarizeObserver([hello('a.test', 1)], { mode: 'passive' }).labProxyReads, false);
  assert.equal(summarizeObserver([hello('a.test', 1)]).labProxyReads, false);
});

test('req_obs_015_server_hello_gives_negotiated_version_else_offered_kept', () => {
  const withServer = summarizeObserver([hello('a.test', 1), serverHello('TLS 1.3', 2)]);
  assert.equal(withServer.sites[0].negotiatedVersion, 'TLS 1.3');
  const without = summarizeObserver([hello('a.test', 1)]);
  assert.equal(without.sites[0].negotiatedVersion, null);
  assert.equal(without.sites[0].offeredVersion, 'TLS 1.3');
});

test('req_obs_016_same_name_and_ip_aggregate_into_one_group_with_connection_count', () => {
  const summary = summarizeObserver([hello('a.test', 1), data(10, 2), hello('a.test', 3, '51515'), data(20, 4, '51515')]);
  assert.equal(summary.sites.length, 2);
  assert.equal(summary.siteGroups.length, 1);
  assert.equal(summary.siteGroups[0].connections, 2);
  assert.equal(summary.siteGroups[0].dataPackets, 2);
  assert.equal(summary.siteGroups[0].dataBytes, 30);
});

test('req_obs_017_unnamed_flows_stay_separate_per_ip', () => {
  const other = { ...data(5, 3), layers: flow('1.1.1.1', '443', '10.77.0.101', '40000') };
  const summary = summarizeObserver([data(5, 1), other]);
  assert.equal(summary.siteGroups.length, 2);
});

const helloFragment = (ts) => ({
  proto: 'TLS',
  kind: KINDS.TLS_CLIENT_HELLO_FRAGMENT,
  label: 'Начало ClientHello: продолжение в следующем сегменте',
  ts_ms: ts,
  fields: [f('tls_stage', 'hello_fragment')],
  layers: flow('10.77.0.101', '51514', '93.184.216.34', '443')
});

test('req_obs_018_hello_fragment_is_not_a_hello_without_name_and_completed_hello_is_found', () => {
  const completed = { ...hello('example.org', 2), fields: [...hello('example.org', 2).fields, f('reassembled', '2')] };
  const summary = summarizeObserver([helloFragment(1), completed, serverHello('TLS 1.3', 3), data(100, 4)]);
  assert.equal(summary.sites.length, 1);
  assert.equal(summary.sites[0].name, 'example.org');
  assert.equal(summary.sites[0].hidden, false);
});

test('req_obs_020_retransmitted_client_hello_does_not_create_second_flow', () => {
  const again = { ...hello('example.org', 5), fields: [...hello('example.org', 5).fields, f('attempt', '2')] };
  const summary = summarizeObserver([hello('example.org', 1), again]);
  assert.equal(summary.sites.length, 1);
});
