const CONTENT_LAYERS = ['HTTP', 'TLS', 'Payload'];
const PRINTABLE_VALUES = 95 + 3;
export const RANDOM_PRINTABLE_PERCENT = Math.round((PRINTABLE_VALUES / 256) * 100);

const RECORD_TYPES = {
  0x14: 'смена шифра',
  0x15: 'сигнал',
  0x16: 'рукопожатие',
  0x17: 'данные приложения'
};

const TLS_VERSIONS = {
  0x0300: 'SSL 3.0',
  0x0301: 'TLS 1.0',
  0x0302: 'TLS 1.1',
  0x0303: 'TLS 1.2',
  0x0304: 'TLS 1.3'
};

export const PASSWORD_FIELD = /^(pass(word)?|passwd|pwd)$/i;

export function isPrintable(byte) {
  return (byte >= 0x20 && byte <= 0x7e) || byte === 0x0a || byte === 0x0d || byte === 0x09;
}

export function parseHex(hex) {
  if (typeof hex !== 'string') return [];
  const pairs = hex.match(/[0-9a-fA-F]{2}/g) ?? [];
  return pairs.map((pair) => parseInt(pair, 16));
}

function fieldValue(event, name) {
  return event.fields?.find((f) => f.name === name)?.value;
}

function innermostContentLayer(event) {
  const layers = Array.isArray(event?.layers) ? event.layers : [];
  for (let i = layers.length - 1; i >= 0; i--) {
    if (CONTENT_LAYERS.includes(layers[i]?.name)) return layers[i];
  }
  return null;
}

function share(bytes) {
  const printable = bytes.filter(isPrintable).length;
  return { printable, percent: bytes.length ? Math.round((printable / bytes.length) * 100) : 0 };
}

function recordHeader(bytes) {
  if (bytes.length < 5) return null;
  const [type, major, minor, hi, lo] = bytes;
  const version = (major << 8) | minor;
  if (!RECORD_TYPES[type] || major !== 3 || minor > 4) return null;
  return {
    contentType: type,
    contentTypeName: RECORD_TYPES[type],
    version: TLS_VERSIONS[version] ?? `0x${version.toString(16).padStart(4, '0')}`,
    length: (hi << 8) | lo
  };
}

export function buildLetter(event) {
  const layer = innermostContentLayer(event);
  if (!layer || !Number.isInteger(layer.start) || !Number.isInteger(layer.end)) return null;
  const all = parseHex(event.hex);
  if (layer.start >= all.length || layer.end <= layer.start) return null;
  const captured = Math.min(layer.end, all.length) - layer.start;
  const bytes = all.slice(layer.start, layer.start + captured);
  const realLength = layer.end - layer.start;

  const base = { layer: layer.name, bytes, capturedLength: captured, realLength, truncated: captured < realLength };

  if (layer.name === 'TLS') {
    const header = recordHeader(bytes);
    if (!header) {
      return { ...base, kind: 'mixed', header: null, handshake: false, body: bytes, ...share(bytes) };
    }
    const body = bytes.slice(5);
    const stage = fieldValue(event, 'tls_stage');
    const encrypted = header.contentType === 0x17 || (header.contentType === 0x16 && stage === 'data');
    const handshake = header.contentType === 0x16 && !encrypted;
    return {
      ...base,
      kind: encrypted ? 'cipher' : 'mixed',
      header,
      handshake,
      body,
      ...share(body)
    };
  }

  const { printable, percent } = share(bytes);
  return {
    ...base,
    kind: percent >= 90 ? 'text' : 'mixed',
    header: null,
    handshake: false,
    body: bytes,
    printable,
    percent
  };
}

export function renderText(bytes) {
  return bytes.map((b) => (isPrintable(b) ? String.fromCharCode(b) : '·')).join('');
}

export function textLines(bytes) {
  return renderText(bytes).split(/\r\n|\r|\n/);
}

function safeDecode(text) {
  try {
    return decodeURIComponent(text.replace(/\+/g, ' '));
  } catch {
    return text;
  }
}

export function passwordValues(event) {
  const raw = fieldValue(event, 'body');
  if (typeof raw !== 'string') return [];
  return raw
    .split('&')
    .map((pair) => pair.split('='))
    .filter(([name, value]) => value && PASSWORD_FIELD.test(safeDecode(name)))
    .map(([, value]) => value);
}

export function tileColor(byte) {
  const hue = Math.round((byte / 256) * 360);
  const lightness = 50 + Math.round(Math.sin((byte / 256) * Math.PI * 2) * 8);
  return `hsl(${hue} 62% ${lightness}%)`;
}
