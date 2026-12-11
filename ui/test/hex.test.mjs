import test from 'node:test';
import assert from 'node:assert/strict';
import { rowSizeFor, buildRows, byteCounts, bytesNote } from '../src/hex.js';

const layers = [{ start: 0, end: 2 }, { start: 2, end: 20 }];
const hex = '41424344'.repeat(5);

test('req_bytes_001_row_size_follows_width', () => {
  assert.equal(rowSizeFor(260), 8);
  assert.equal(rowSizeFor(600), 16);
});

test('req_bytes_001_rows_for_row_size', () => {
  const eight = buildRows(hex, layers, 8);
  assert.equal(eight.length, 3);
  assert.equal(eight[1].offset, '0008');
  assert.equal(eight[2].cells.length, 4);
  assert.equal(eight[0].cells[0].layer, 0);
  assert.equal(eight[0].cells[2].layer, 1);
  assert.equal(eight[0].cells[0].ch, 'A');
  const sixteen = buildRows(hex, layers, 16);
  assert.equal(sixteen.length, 2);
  assert.equal(sixteen[1].offset, '0010');
});

test('req_bytes_001_truncation_numbers', () => {
  assert.deepEqual(byteCounts(hex, [{ start: 0, end: 300 }]), { shown: 20, total: 300, truncated: true });
  assert.equal(bytesNote(byteCounts(hex, [{ start: 0, end: 300 }])), 'показано 20 из 300 байт');
  assert.equal(bytesNote(byteCounts(hex, [])), 'показано 20 байт');
  assert.equal(byteCounts(hex, layers).truncated, false);
});
