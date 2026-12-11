import test from 'node:test';
import assert from 'node:assert/strict';
import { rowSizeFor, rowWidthCh, SCROLLBAR_ROOM_PX, buildRows, byteCounts, bytesNote } from '../src/hex.js';

const layers = [{ start: 0, end: 2 }, { start: 2, end: 20 }];
const hex = '41424344'.repeat(5);

test('req_bytes_001_row_size_follows_width', () => {
  const ch = 6.6;
  assert.equal(rowSizeFor(0, ch), 0);
  assert.equal(rowSizeFor(500, 0), 0);
  assert.equal(rowSizeFor(600, ch), 16);
  assert.equal(rowSizeFor(Math.ceil(rowWidthCh(16) * ch) + SCROLLBAR_ROOM_PX, ch), 16);
  assert.equal(rowSizeFor(Math.ceil(rowWidthCh(16) * ch) + SCROLLBAR_ROOM_PX - 1, ch), 8);
  assert.equal(rowSizeFor(Math.ceil(rowWidthCh(8) * ch) + SCROLLBAR_ROOM_PX - 1, ch), 4);
  assert.equal(rowSizeFor(100, ch), 4);
});

test('req_bytes_001_row_fits_at_219px', () => {
  for (const ch of [6, 6.6, 7]) {
    const size = rowSizeFor(219, ch);
    assert.ok(rowWidthCh(size) * ch + SCROLLBAR_ROOM_PX <= 219 || size === 4);
  }
  assert.equal(rowSizeFor(219, 6.6), 4);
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
