export const WIDE_ROW_MIN_WIDTH = 480;

export function rowSizeFor(width) {
  return width >= WIDE_ROW_MIN_WIDTH ? 16 : 8;
}

export function buildRows(hex, layers, size) {
  const bytes = hex.match(/../g) ?? [];
  const layerAt = (index) => layers.findIndex((l) => index >= l.start && index < l.end);
  return Array.from({ length: Math.ceil(bytes.length / size) }, (_, row) => ({
    offset: (row * size).toString(16).padStart(4, '0'),
    cells: bytes.slice(row * size, row * size + size).map((byte, col) => {
      const code = parseInt(byte, 16);
      return { hex: byte, layer: layerAt(row * size + col), ch: code >= 32 && code < 127 ? String.fromCharCode(code) : '·' };
    })
  }));
}

export function byteCounts(hex, layers) {
  const shown = Math.floor(hex.length / 2);
  const last = layers.at(-1)?.end;
  const total = Number.isFinite(last) && last >= shown ? last : null;
  return { shown, total, truncated: total !== null && total > shown };
}

export function bytesNote({ shown, total, truncated }) {
  if (total === null) return `показано ${shown} байт`;
  return truncated ? `показано ${shown} из ${total} байт` : `${total} байт`;
}
