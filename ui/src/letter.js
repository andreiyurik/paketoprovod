const LETTER_PROTOS = ['HTTP', 'TLS'];
const PRINTABLE_VALUES = 95 + 3;
export const RANDOM_PRINTABLE_PERCENT = Math.round((PRINTABLE_VALUES / 256) * 100);

const RECORD_TYPES = {
  0x14: 'смена шифра',
  0x15: 'сигнал',
  0x16: 'рукопожатие',
  0x17: 'данные'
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

function contentLayer(event) {
  if (!LETTER_PROTOS.includes(event?.proto)) return null;
  const layers = Array.isArray(event.layers) ? event.layers : [];
  for (let i = layers.length - 1; i >= 0; i--) {
    if (layers[i]?.name === event.proto) return layers[i];
  }
  return null;
}

function byteShare(bytes) {
  const readable = bytes.filter(isPrintable).length;
  return { readable, percent: bytes.length ? Math.round((readable / bytes.length) * 100) : 0 };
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

const NOT_READABLE = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f�]/;

export function sanitizeText(text) {
  return text.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f�]/g, '·');
}

function decodeHttp(bytes) {
  let end = bytes.length;
  let back = 0;
  while (back < 3 && end - back > 0 && (bytes[end - 1 - back] & 0xc0) === 0x80) back++;
  if (back < 3 && end - back > 0 && bytes[end - 1 - back] >= 0xc0) {
    const lead = bytes[end - 1 - back];
    const need = lead >= 0xf0 ? 3 : lead >= 0xe0 ? 2 : 1;
    if (back < need) end -= back + 1;
  }
  const raw = new TextDecoder('utf-8', { fatal: false }).decode(Uint8Array.from(bytes.slice(0, end)));
  const text = sanitizeText(raw);
  const chars = Array.from(raw);
  const readable = chars.filter((c) => !NOT_READABLE.test(c)).length;
  return { text, readable, total: chars.length };
}

function passwordRanges(event, text) {
  const raw = fieldValue(event, 'body');
  if (typeof raw !== 'string' || !raw) return [];
  const split = text.indexOf('\r\n\r\n');
  if (split < 0) return [];
  const start = split + 4;
  if (!text.slice(start).startsWith(raw.slice(0, Math.max(1, text.length - start)))) return [];
  const ranges = [];
  let offset = start;
  for (const pair of raw.split('&')) {
    const eq = pair.indexOf('=');
    if (eq > 0) {
      const name = safeDecode(pair.slice(0, eq));
      const valueStart = offset + eq + 1;
      const valueEnd = Math.min(offset + pair.length, text.length);
      if (PASSWORD_FIELD.test(name) && valueEnd > valueStart) ranges.push([valueStart, valueEnd]);
    }
    offset += pair.length + 1;
  }
  return ranges;
}

function safeDecode(text) {
  try {
    return decodeURIComponent(text.replace(/\+/g, ' '));
  } catch {
    return text;
  }
}

export function segments(text, ranges) {
  const result = [];
  let pos = 0;
  const push = (from, to, hot) => {
    const slice = text.slice(from, to).replace(/\r(?=\n)/g, '');
    if (slice) result.push({ text: slice, hot });
  };
  for (const [from, to] of ranges) {
    push(pos, from, false);
    push(from, to, true);
    pos = to;
  }
  push(pos, text.length, false);
  return result;
}

export function buildLetter(event) {
  const layer = contentLayer(event);
  if (!layer || !Number.isInteger(layer.start) || !Number.isInteger(layer.end)) return null;
  const all = parseHex(event.hex);
  if (layer.start >= all.length || layer.end <= layer.start) return null;
  const capturedLength = Math.min(layer.end, all.length) - layer.start;
  const bytes = all.slice(layer.start, layer.start + capturedLength);
  const realLength = layer.end - layer.start;
  const base = {
    proto: event.proto,
    bytes,
    capturedLength,
    realLength,
    truncated: capturedLength < realLength,
    header: null,
    handshake: false,
    moreRecords: false,
    text: '',
    highlights: [],
    encoding: null,
    binary: false
  };

  if (event.proto === 'HTTP') {
    const { text, readable, total } = decodeHttp(bytes);
    const percent = total ? Math.round((readable / total) * 100) : 0;
    const encoding = /^content-encoding:[ \t]*([^\r\n]+)/im.exec(text)?.[1]?.trim() ?? null;
    return {
      ...base,
      kind: percent >= 90 ? 'text' : 'mixed',
      binary: percent < 90,
      encoding,
      body: bytes,
      counted: capturedLength,
      readable,
      percent,
      text,
      highlights: passwordRanges(event, text)
    };
  }

  const header = recordHeader(bytes);
  if (!header) {
    const { readable, percent } = byteShare(bytes);
    return { ...base, kind: 'mixed', body: bytes, counted: bytes.length, readable, percent };
  }
  const available = bytes.slice(5);
  const body = available.slice(0, header.length);
  const moreRecords = available.length > header.length;
  const shared = { ...base, header, body, moreRecords };
  if (header.contentType === 0x14 || header.contentType === 0x15) {
    return { ...shared, kind: 'signal', counted: 0, readable: 0, percent: null };
  }
  const { readable, percent } = byteShare(body);
  const handshake = header.contentType === 0x16;
  return {
    ...shared,
    kind: handshake ? 'mixed' : 'cipher',
    handshake,
    counted: body.length,
    readable,
    percent
  };
}

export function tileColor(byte) {
  const hue = Math.round((byte / 256) * 360);
  const lightness = 50 + Math.round(Math.sin((byte / 256) * Math.PI * 2) * 8);
  return `hsl(${hue} 62% ${lightness}%)`;
}
