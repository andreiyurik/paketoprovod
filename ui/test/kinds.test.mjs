import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { KINDS, KIND_VALUES, hasMissingKind } from '../src/kinds.js';

const contract = JSON.parse(readFileSync(new URL('../../agent/kinds.json', import.meta.url), 'utf8'));

test('req_kind_001_kinds_js_equals_agent_kinds_json', () => {
  assert.deepEqual(KIND_VALUES, contract);
  assert.deepEqual(Object.values(KINDS), contract);
});

test('req_kind_002_constant_names_are_upper_snake_of_values', () => {
  for (const [name, value] of Object.entries(KINDS)) assert.equal(name, value.toUpperCase());
});

test('req_kind_003_events_without_kind_are_detected', () => {
  assert.equal(hasMissingKind([]), false);
  assert.equal(hasMissingKind([{ kind: KINDS.DNS_QUERY }]), false);
  assert.equal(hasMissingKind([{ kind: KINDS.DNS_QUERY }, { proto: 'DNS', label: 'x A?' }]), true);
});
