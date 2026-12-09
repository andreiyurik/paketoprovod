const KEY = 'paketoprovod.level';

export const settings = $state({
  level: localStorage.getItem(KEY) === 'detailed' ? 'detailed' : 'simple'
});

export function toggleLevel() {
  settings.level = settings.level === 'simple' ? 'detailed' : 'simple';
  localStorage.setItem(KEY, settings.level);
}

export const task = $state({ title: '', text: '' });
