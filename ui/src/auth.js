const KEY = 'paketoprovod.teacher-token';

export function createAuth(storage) {
  function read() {
    try {
      return storage?.getItem(KEY) ?? '';
    } catch {
      return '';
    }
  }

  function save(token) {
    try {
      storage?.setItem(KEY, token);
      return true;
    } catch {
      return false;
    }
  }

  function forget() {
    try {
      storage?.removeItem(KEY);
    } catch {
      return;
    }
  }

  return {
    get: read,
    save,
    forget,
    headers(extra = {}) {
      const token = read();
      return token ? { ...extra, authorization: `Bearer ${token}` } : { ...extra };
    }
  };
}

export function sessionAuth() {
  try {
    return createAuth(globalThis.sessionStorage);
  } catch {
    return createAuth(null);
  }
}

export function describeFailure(status, fallback) {
  if (status === 401) return 'Неверный пароль учителя';
  if (status === 429) return 'Слишком много неверных попыток с этого устройства: подождите 30 секунд';
  if (status === 503) return 'Пароль учителя на роутере не создан: файл /etc/paketoprovod/api_token';
  return fallback;
}
