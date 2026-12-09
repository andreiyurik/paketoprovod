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

export function advance(id, total) {
  const step = currentStep(id) + 1;
  progress[id] = { step, done: step >= total };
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
