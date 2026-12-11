import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { FIELD_NAMES, fieldLabel } from '../src/fieldNames.js';

const agentFile = (name) =>
  readFileSync(fileURLToPath(new URL(`../../agent/src/${name}`, import.meta.url)), 'utf8');

const emitted = new Set();
for (const file of ['parse.rs', 'demo.rs', 'capture.rs']) {
  const source = agentFile(file);
  for (const match of source.matchAll(/\bfield\(\s*"([a-z_0-9]+)"/g)) emitted.add(match[1]);
  for (const match of source.matchAll(/Field\s*\{\s*name:\s*"([a-z_0-9]+)"/g)) emitted.add(match[1]);
}

test('req_fld_001_every_emitted_field_has_a_label', () => {
  assert.ok(emitted.size > 40);
  const missing = [...emitted].filter((name) => !FIELD_NAMES[name]);
  assert.deepEqual(missing, []);
});

test('req_fld_002_labels_are_nonempty_strings', () => {
  for (const [name, label] of Object.entries(FIELD_NAMES)) {
    assert.equal(typeof label, 'string', name);
    assert.ok(label.trim().length > 0, name);
  }
});

test('req_fld_003_unknown_name_falls_back_to_raw_name', () => {
  assert.equal(fieldLabel('no_such_field'), 'no_such_field');
  assert.equal(fieldLabel('your_ip'), FIELD_NAMES.your_ip);
});
