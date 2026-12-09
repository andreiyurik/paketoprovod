const MAX_EVENTS = 300;

export function createStream() {
  const state = $state({ events: [], connected: false, paused: false });
  let socket;
  let timer;

  function connect() {
    const scheme = location.protocol === 'https:' ? 'wss' : 'ws';
    socket = new WebSocket(`${scheme}://${location.host}/ws`);
    socket.onopen = () => (state.connected = true);
    socket.onclose = () => {
      state.connected = false;
      timer = setTimeout(connect, 1500);
    };
    socket.onmessage = (message) => {
      if (state.paused) return;
      const event = JSON.parse(message.data);
      event.id = crypto.randomUUID();
      state.events.push(event);
      if (state.events.length > MAX_EVENTS) state.events.shift();
    };
  }

  connect();

  return {
    state,
    clear: () => (state.events.length = 0),
    close: () => {
      clearTimeout(timer);
      socket?.close();
    }
  };
}
