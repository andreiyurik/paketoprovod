const LEVEL_KEY = 'paketoprovod.level';
const TEACHER_KEY = 'paketoprovod.teacher';
const BYTES_KEY = 'paketoprovod.bytesOpen';
const PROJECTOR_KEY = 'paketoprovod.projector';

function readBytesOpen() {
  try {
    const value = localStorage.getItem(BYTES_KEY);
    return value === '1' ? true : value === '0' ? false : null;
  } catch {
    return null;
  }
}

export const settings = $state({
  level: localStorage.getItem(LEVEL_KEY) === 'detailed' ? 'detailed' : 'simple',
  teacher: localStorage.getItem(TEACHER_KEY) === '1',
  projector: localStorage.getItem(PROJECTOR_KEY) === '1',
  bytesOpen: readBytesOpen()
});

export function setLevel(level) {
  settings.level = level === 'detailed' ? 'detailed' : 'simple';
  try {
    localStorage.setItem(LEVEL_KEY, settings.level);
  } catch {
    return;
  }
}

export function setBytesOpen(open) {
  settings.bytesOpen = open;
  try {
    localStorage.setItem(BYTES_KEY, open ? '1' : '0');
  } catch {
    return;
  }
}

export function toggleLevel() {
  settings.level = settings.level === 'simple' ? 'detailed' : 'simple';
  localStorage.setItem(LEVEL_KEY, settings.level);
}

export function toggleTeacher() {
  settings.teacher = !settings.teacher;
  localStorage.setItem(TEACHER_KEY, settings.teacher ? '1' : '0');
}

export function toggleProjector() {
  settings.projector = !settings.projector;
  localStorage.setItem(PROJECTOR_KEY, settings.projector ? '1' : '0');
}

export const task = $state({ title: '', text: '' });
