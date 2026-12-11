import { createPins } from './pins.js';

const MAX_EVENTS = 600;
let sequence = 0;

async function call(path, body) {
  const response = await fetch(path, {
    method: body === undefined ? 'GET' : 'POST',
    headers: { 'content-type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body)
  });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error ?? response.statusText);
  return data;
}

export function createStream() {
  const state = $state({
    events: [],
    pinned: [],
    connected: false,
    paused: false,
    lab: { mode: 'passive', chaos: { delay: 0, jitter: 0, loss: 0 }, simulated: false, control: false, proxy: 'none', degraded: false, chaos_unknown: false, control_error: null },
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
      state.lab = await call(path, body);
      state.error = '';
    } catch (err) {
      state.error = err.message;
    }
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
    setChaos: (chaos) => apply('/api/chaos', chaos),
    setMode: (mode, confirm = false) => apply('/api/mode', { mode, confirm }),
    close: () => {
      clearTimeout(timer);
      clearInterval(healthTimer);
      socket?.close();
    }
  };
}
