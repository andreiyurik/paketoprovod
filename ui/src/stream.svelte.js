import { createPins } from './pins.js';
import { sessionAuth, describeFailure } from './auth.js';

const MAX_EVENTS = 600;
let sequence = 0;

const auth = sessionAuth();

class CallError extends Error {
  constructor(message, status) {
    super(message);
    this.status = status;
  }
}

async function call(path, body, post = body !== undefined) {
  const response = await fetch(path, {
    method: post ? 'POST' : 'GET',
    headers: auth.headers({ 'content-type': 'application/json' }),
    body: body === undefined ? undefined : JSON.stringify(body)
  });
  if (response.status === 204) return null;
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new CallError(describeFailure(response.status, data.error ?? response.statusText), response.status);
  return data;
}

export function createStream() {
  const state = $state({
    events: [],
    pinned: [],
    connected: false,
    paused: false,
    lab: { mode: 'passive', chaos: { delay: 0, jitter: 0, loss: 0 }, simulated: false, control: false, proxy: 'none', degraded: false, chaos_unknown: false, control_error: null, auth_required: false },
    hasToken: auth.get() !== '',
    error: ''
  });
  const pins = createPins();
  let socket;
  let timer;

  async function refreshLab() {
    try {
      state.lab = await call('/api/state');
    } catch {
      state.error = 'нет связи с агентом';
    }
  }

  async function apply(path, body) {
    try {
      state.lab = await call(path, body, true);
      state.error = '';
    } catch (err) {
      if (err.status === 401) {
        auth.forget();
        state.hasToken = false;
      }
      state.error = err.message;
    }
  }

  async function login(token) {
    const previous = auth.get();
    if (!auth.save(token.trim())) {
      state.error = 'Браузер не даёт сохранить пароль в этой вкладке';
      return;
    }
    try {
      await call('/api/auth/check', {}, true);
      state.hasToken = true;
      state.error = '';
    } catch (err) {
      previous ? auth.save(previous) : auth.forget();
      state.hasToken = previous !== '';
      state.error = err.message;
    }
  }

  function logout() {
    auth.forget();
    state.hasToken = false;
    state.error = '';
  }

  function connect() {
    const scheme = location.protocol === 'https:' ? 'wss' : 'ws';
    socket = new WebSocket(`${scheme}://${location.host}/ws`);
    socket.onopen = () => {
      state.connected = true;
      refreshLab();
    };
    socket.onclose = () => {
      state.connected = false;
      timer = setTimeout(connect, 1500);
    };
    socket.onmessage = (message) => {
      if (state.paused) return;
      const event = JSON.parse(message.data);
      event.id = ++sequence;
      state.events.push(event);
      if (pins.add(event)) state.pinned = pins.list();
      if (state.events.length > MAX_EVENTS) state.events.shift();
    };
  }

  connect();

  const healthTimer = setInterval(() => {
    if (state.lab.mode === 'mitm') refreshLab();
  }, 5000);

  return {
    state,
    clear: () => {
      state.events.length = 0;
      pins.clear();
      state.pinned = [];
    },
    login,
    logout,
    setChaos: (chaos) => apply('/api/chaos', chaos),
    setMode: (mode, confirm = false) => apply('/api/mode', { mode, confirm }),
    close: () => {
      clearTimeout(timer);
      clearInterval(healthTimer);
      socket?.close();
    }
  };
}
