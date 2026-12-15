import test from 'node:test';
import assert from 'node:assert/strict';
import { MISSIONS } from '../src/missions.js';
import { KINDS } from '../src/kinds.js';

const f = (name, value) => ({ name, value });
const step = (missionId, index) => MISSIONS.find((m) => m.id === missionId).steps[index];
const idle = { mode: 'passive', chaos: { delay: 0, jitter: 0, loss: 0 } };
const lossy = { mode: 'passive', chaos: { delay: 200, jitter: 100, loss: 20 } };
const mitm = { mode: 'mitm', chaos: { delay: 0, jitter: 0, loss: 0 } };
const dropped = (ts) => ({ proto: 'TCP', kind: KINDS.TCP_SYN, label: 'SYN', ts_ms: ts, dropped: true, fields: [f('flags', 'SYN')] });
const fresh = (ts) => ({ proto: 'DNS', kind: KINDS.DNS_QUERY, label: 'example.org A?', ts_ms: ts, fields: [f('qname', 'example.org')] });
const cert = (issuer, ts) => ({
  proto: 'TLS',
  kind: KINDS.TLS_CERTIFICATE,
  label: `Certificate: bank.test ← ${issuer}`,
  ts_ms: ts,
  fields: [f('cert_issuer', issuer)]
});

test('req_mis_001_stale_drops_do_not_complete_retransmit_step', () => {
  const events = [dropped(1000), fresh(100000)];
  assert.equal(step('badlink', 1).done(events, lossy), false);
});

test('req_mis_002_recent_drops_complete_retransmit_step_under_loss', () => {
  const events = [fresh(100000), dropped(110000)];
  assert.equal(step('badlink', 1).done(events, lossy), true);
});

test('req_mis_003_retransmit_step_needs_loss_enabled', () => {
  const events = [fresh(100000), dropped(110000)];
  assert.equal(step('badlink', 1).done(events, idle), false);
  assert.equal(step('badlink', 1).done(events, null), false);
});

test('req_mis_004_forged_cert_step_needs_mitm_mode', () => {
  const events = [cert('Paketoprovod Lab CA', 1000)];
  assert.equal(step('forgedcert', 2).done(events, idle), false);
  assert.equal(step('forgedcert', 2).done(events, mitm), true);
});

test('req_mis_005_forged_cert_step_ignores_older_lab_ca_when_latest_is_trusted', () => {
  const events = [cert('Paketoprovod Lab CA', 1000), cert('Trusted Root CA', 2000)];
  assert.equal(step('forgedcert', 2).done(events, mitm), false);
});

test('req_mis_006_e2e_guard_refuses_non_simulated_agent', async () => {
  const { assertSimulated } = await import('./e2eGuard.mjs');
  assert.throws(() => assertSimulated({ simulated: false, mode: 'passive' }), /simulated/);
  assert.throws(() => assertSimulated(undefined), /simulated/);
  assert.doesNotThrow(() => assertSimulated({ simulated: true }));
});

test('req_mis_007_badlink_step_says_five_percent_loss_needed', () => {
  const text = step('badlink', 0).text;
  assert.match(text, /5 %/);
  assert.match(text, /Мобильная сеть/);
  assert.ok(step('badlink', 0).hints.length > 0);
});

const syn = (ts, attempt) => ({
  proto: 'TCP',
  kind: KINDS.TCP_SYN,
  label: attempt ? `SYN :51514→:443 (повтор ${attempt - 1})` : 'SYN :51514→:443',
  src: '10.77.0.101',
  dst: '93.184.216.34',
  ts_ms: ts,
  dropped: false,
  fields: [f('flags', 'SYN'), f('src_port', '51514'), f('dst_port', '443'), f('seq', '1000'), ...(attempt ? [f('attempt', String(attempt))] : [])],
  layers: [],
  hex: ''
});

test('req_mis_010_attempt_marked_event_completes_retransmit_step_under_loss', () => {
  assert.equal(step('badlink', 1).done([syn(100000), syn(101000, 2)], lossy), true);
});

test('req_mis_011_first_attempt_alone_does_not_complete_retransmit_step', () => {
  assert.equal(step('badlink', 1).done([syn(100000)], lossy), false);
  assert.equal(step('badlink', 1).done([syn(100000, 1)], lossy), false);
});

test('req_mis_012_duplicate_syn_inference_still_works_for_older_agents', () => {
  const first = syn(100000);
  const again = { ...syn(101000), fields: first.fields };
  assert.equal(step('badlink', 1).done([first, again], lossy), true);
});

test('req_mis_013_attempt_marked_event_needs_loss_configured', () => {
  assert.equal(step('badlink', 1).done([syn(100000), syn(101000, 2)], idle), false);
});
