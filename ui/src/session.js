const field = (event, name) => event.fields.find((f) => f.name === name)?.value;

const DHCP_STEPS = { DISCOVER: 1, OFFER: 2, REQUEST: 3, ACK: 4 };
const TCP_STEPS = { SYN: 1, 'SYN+ACK': 2, ACK: 3 };
export const STEP_MARKS = ['', '①', '②', '③', '④'];

const PORT_NOTES = { 80: ' · HTTP, открытый текст', 443: ' · HTTPS, зашифровано' };
const portNote = (event) =>
  PORT_NOTES[Number(field(event, 'dst_port'))] ?? PORT_NOTES[Number(field(event, 'src_port'))] ?? '';

export function sessionOf(event) {
  switch (event.proto) {
    case 'DHCP':
      return { key: `dhcp:${field(event, 'xid')}`, title: 'DHCP: как устройство получает адрес (DORA)' };
    case 'DNS':
      return { key: `dns:${field(event, 'id')}:${field(event, 'qname')}`, title: `DNS: «${field(event, 'qname')}»` };
    case 'TCP':
    case 'HTTP':
    case 'TLS': {
      const a = `${event.src}:${field(event, 'src_port')}`;
      const b = `${event.dst}:${field(event, 'dst_port')}`;
      const [first, second] = [a, b].sort();
      return { key: `tcp:${first}|${second}`, title: `TCP: соединение ${first} ↔ ${second}${portNote(event)}` };
    }
    case 'ICMP':
      return { key: `icmp:${field(event, 'id')}`, title: 'Ping: проверка связи' };
    default:
      return { key: `single:${event.id}`, title: '' };
  }
}

export function stepOf(event) {
  if (event.proto === 'DHCP') return DHCP_STEPS[field(event, 'message')] ?? 0;
  if (event.proto === 'TCP') return TCP_STEPS[field(event, 'flags')] ?? 0;
  return 0;
}
