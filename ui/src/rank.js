export const RANKS = [
  { from: 0, name: 'Новичок' },
  { from: 1, name: 'Наблюдатель' },
  { from: 3, name: 'Сетевой сыщик' },
  { from: 5, name: 'Инженер' },
  { from: 7, name: 'Хранитель сети' }
];

export function rankFor(earnedTotal) {
  let result = RANKS[0];
  for (const rank of RANKS) if (earnedTotal >= rank.from) result = rank;
  return result;
}

export const isEarnedEntry = (entry) => entry?.earned === true || (entry?.done === true && entry?.skipped !== true);

export function earnedCount(progress, missionIds) {
  return missionIds.filter((id) => isEarnedEntry(progress[id])).length;
}

export function nextMissionId(progress, missionIds) {
  return missionIds.find((id) => progress[id]?.done !== true) ?? null;
}
