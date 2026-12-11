import { isEarnedEntry } from './rank.js';

const KEY = 'paketoprovod.progress';

function load() {
  try {
    return JSON.parse(localStorage.getItem(KEY)) ?? {};
  } catch {
    return {};
  }
}

function save() {
  try {
    localStorage.setItem(KEY, JSON.stringify(progress));
  } catch {
    return;
  }
}

export const progress = $state(load());

export const currentStep = (id) => progress[id]?.step ?? 0;
export const isDone = (id) => progress[id]?.done === true;

export const isEarned = (id) => isEarnedEntry(progress[id]);

export function advance(id, total, skipped = false) {
  const step = currentStep(id) + 1;
  const done = step >= total;
  const wasSkipped = progress[id]?.skipped === true || skipped;
  const earned = isEarned(id) || (done && !wasSkipped);
  const entry = { step, done };
  if (wasSkipped) entry.skipped = true;
  if (earned) entry.earned = true;
  progress[id] = entry;
  save();
}

export function resetAll() {
  for (const id of Object.keys(progress)) delete progress[id];
  save();
}

export function resetMission(id) {
  const keepBadge = isEarned(id);
  delete progress[id];
  if (keepBadge) progress[id] = { step: 0, done: false, earned: true };
  save();
}
