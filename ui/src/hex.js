export const ROW_SIZES = [16, 8, 4];
export const SCROLLBAR_ROOM_PX = 16;

export const rowWidthCh = (size) => 4 * size + 6;

export function rowSizeFor(widthPx, chPx) {
  if (!(widthPx > 0) || !(chPx > 0)) return 0;
  const room = widthPx - SCROLLBAR_ROOM_PX;
  return ROW_SIZES.find((size) => rowWidthCh(size) * chPx <= room) ?? ROW_SIZES.at(-1);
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
