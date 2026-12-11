const KEY = 'paketoprovod.progress';

function load() {
  try {
    return JSON.parse(localStorage.getItem(KEY)) ?? {};
  } catch {
    return {};
  }
}

function save() {
  localStorage.setItem(KEY, JSON.stringify(progress));
}

export const progress = $state(load());

export const currentStep = (id) => progress[id]?.step ?? 0;
export const isDone = (id) => progress[id]?.done === true;

export const isEarned = (id) => progress[id]?.done === true && progress[id]?.skipped !== true;

export function advance(id, total, skipped = false) {
  const step = currentStep(id) + 1;
  const wasSkipped = progress[id]?.skipped === true || skipped;
  progress[id] = wasSkipped ? { step, done: step >= total, skipped: true } : { step, done: step >= total };
  save();
}

export function resetAll() {
  for (const id of Object.keys(progress)) delete progress[id];
  save();
}

export function resetMission(id) {
  delete progress[id];
  save();
}
