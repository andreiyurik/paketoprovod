import test from 'node:test';
import assert from 'node:assert/strict';
import { rankFor, earnedCount, nextMissionId } from '../src/rank.js';

const ids = ['a', 'b', 'c', 'd', 'e', 'f', 'g'];

test('req_rank_001_rank_thresholds', () => {
  const names = [0, 1, 2, 3, 4, 5, 6, 7].map((n) => rankFor(n).name);
  assert.deepEqual(names, [
    'Новичок', 'Наблюдатель', 'Наблюдатель', 'Сетевой сыщик', 'Сетевой сыщик', 'Инженер', 'Инженер', 'Хранитель сети'
  ]);
});

test('req_rank_002_skipped_missions_are_not_earned', () => {
  const progress = { a: { step: 2, done: true }, b: { step: 2, done: true, skipped: true }, c: { step: 1, done: false } };
  assert.equal(earnedCount(progress, ids), 1);
});

test('req_rank_003_next_mission_follows_list_order', () => {
  const progress = { a: { step: 2, done: true }, b: { step: 1, done: false } };
  assert.equal(nextMissionId(progress, ids), 'b');
  const all = Object.fromEntries(ids.map((id) => [id, { step: 1, done: true }]));
  assert.equal(nextMissionId(all, ids), null);
});

test("req_rank_004_sticky_earned_flag_survives_replay", () => {
  assert.equal(earnedCount({ a: { step: 0, done: false, earned: true } }, ids), 1);
});

test("req_rank_005_earned_flag_overrides_skipped_replay", () => {
  assert.equal(earnedCount({ a: { step: 2, done: true, skipped: true, earned: true } }, ids), 1);
});
