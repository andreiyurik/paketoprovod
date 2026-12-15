import { isArpReply, isArpRequest, isClientHello, isDhcpAck, isDnsQuery, isServerHello, isTlsData } from './kinds.js';

const field = (event, name) => event.fields?.find((f) => f.name === name)?.value;
const layerField = (event, layer, name) =>
  event.layers?.find((l) => l.name === layer)?.fields.find((f) => f.name === name)?.value;

export const KIND_CAPS = Object.freeze({
  dhcpAck: 16,
  dhcpOther: 32,
  arpReply: 16,
  arpRequest: 16,
  dnsQuery: 24,
  dnsAnswer: 24,
  pingInternet: 1,
  pingLan: 8,
  httpPost: 4,
  clientHello: 12,
  serverHello: 4,
  certificate: 12,
  tlsDataMax: 1
});

export const TOTAL_CAP = Object.values(KIND_CAPS).reduce((sum, cap) => sum + cap, 0);
export const MAX_KEY_LENGTH = 128;

const clip = (value) => String(value ?? '').slice(0, MAX_KEY_LENGTH);

export function classify(event) {
  switch (event.proto) {
    case 'DHCP': {
      const message = field(event, 'message');
      if (!message) return null;
      const mac = clip(field(event, 'client_mac'));
      return isDhcpAck(event)
        ? { kind: 'dhcpAck', key: mac }
        : { kind: 'dhcpOther', key: `${mac}|${clip(message)}` };
    }
    case 'ARP': {
      if (isArpReply(event)) return { kind: 'arpReply', key: clip(field(event, 'sender_ip')) };
      if (isArpRequest(event)) {
        return { kind: 'arpRequest', key: clip(`${event.kind}|${field(event, 'sender_ip')}|${field(event, 'target_ip')}`) };
      }
      return null;
    }
    case 'DNS': {
      const qname = clip(field(event, 'qname'));
      if (event.fields?.some((f) => f.name === 'answer' && f.value.startsWith('A '))) {
        return { kind: 'dnsAnswer', key: qname };
      }
      return isDnsQuery(event) ? { kind: 'dnsQuery', key: qname } : null;
    }
    case 'ICMP': {
      if (field(event, 'type') !== 'echo request') return null;
      const ip = layerField(event, 'IPv4', 'dst_ip');
      if (!ip) return null;
      if (!ip.startsWith('10.') && !ip.startsWith('192.168.')) return { kind: 'pingInternet', key: 'internet' };
      return ip.startsWith('10.77.0.') ? { kind: 'pingLan', key: clip(ip) } : null;
    }
    case 'HTTP':
      return field(event, 'method') === 'POST' && field(event, 'body')
        ? { kind: 'httpPost', key: `${clip(event.src)}>${clip(event.dst)}` }
        : null;
    case 'TLS': {
      if (isClientHello(event)) return { kind: 'clientHello', key: clip(field(event, 'sni')) };
      if (isServerHello(event)) return { kind: 'serverHello', key: clip(field(event, 'tls_version')) };
      if (event.fields?.some((f) => f.name === 'cert_issuer')) {
        return { kind: 'certificate', key: clip(field(event, 'cert_issuer')) };
      }
      if (isTlsData(event)) {
        return { kind: 'tlsDataMax', key: 'max' };
      }
      return null;
    }
    default:
      return null;
  }
}

const encryptedBytes = (event) => Number(field(event, 'encrypted_bytes')) || 0;

export function createPins() {
  const kinds = new Map(Object.keys(KIND_CAPS).map((kind) => [kind, new Map()]));

  function add(event) {
    const slot = classify(event);
    if (!slot) return false;
    const store = kinds.get(slot.kind);
    if (slot.kind === 'tlsDataMax') {
      const current = store.get(slot.key);
      if (current && encryptedBytes(current) >= encryptedBytes(event)) return false;
    }
    store.delete(slot.key);
    store.set(slot.key, event);
    if (store.size > KIND_CAPS[slot.kind]) evict(slot.kind, store);
    return true;
  }

  function protectedKey(kind) {
    if (kind !== 'arpReply') return null;
    const acks = kinds.get('dhcpAck');
    const newest = [...acks.values()].at(-1);
    return newest ? field(newest, 'router') : null;
  }

  function evict(kind, store) {
    const keep = protectedKey(kind);
    for (const key of store.keys()) {
      if (key !== keep) {
        store.delete(key);
        return;
      }
    }
  }

  function list() {
    const all = [];
    for (const store of kinds.values()) for (const event of store.values()) all.push(event);
    return all.sort((a, b) => a.id - b.id);
  }

  function size() {
    let total = 0;
    for (const store of kinds.values()) total += store.size;
    return total;
  }

  function clear() {
    for (const store of kinds.values()) store.clear();
  }

  return { add, list, size, clear };
}

export function evictedOnly(pinned, live) {
  const firstLive = live.length ? live[0].id : Infinity;
  return pinned.filter((event) => event.id < firstLive);
}

export function combine(pinned, live) {
  const evicted = evictedOnly(pinned, live);
  return evicted.length ? [...evicted, ...live] : live;
}
