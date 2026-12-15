import { isClientHello, isDnsQuery, isServerHello, isTlsData } from './kinds.js';
const field = (event, name) => event.fields?.find((f) => f.name === name)?.value;
const layerField = (event, layer, name) =>
  event.layers?.find((l) => l.name === layer)?.fields?.find((f) => f.name === name)?.value;

const PASSWORD_NAME = /^(pass(word)?|passwd|pwd|парол.*)$/i;
const NO_SNI = '—';
const LAB_DECRYPT_MODE = 'mitm';
const MITM_ISSUER = 'Lab CA';

function flowKey(event) {
  const srcIp = layerField(event, 'IPv4', 'src_ip');
  const dstIp = layerField(event, 'IPv4', 'dst_ip');
  const srcPort = layerField(event, 'TCP', 'src_port');
  const dstPort = layerField(event, 'TCP', 'dst_port');
  if (!srcIp || !dstIp || !srcPort || !dstPort) return null;
  return [`${srcIp}:${srcPort}`, `${dstIp}:${dstPort}`].sort().join('|');
}

function safeDecode(text) {
  const spaced = text.replace(/\+/g, ' ');
  try {
    return decodeURIComponent(spaced);
  } catch {
    return spaced;
  }
}

const isLocalIp = (ip) => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip);

function remoteIp(event) {
  const src = layerField(event, 'IPv4', 'src_ip');
  const dst = layerField(event, 'IPv4', 'dst_ip');
  if (!src || !dst) return null;
  return isLocalIp(dst) && !isLocalIp(src) ? src : dst;
}

function parseForm(body) {
  return body
    .split('&')
    .filter(Boolean)
    .map((pair) => {
      const index = pair.indexOf('=');
      const name = index < 0 ? pair : pair.slice(0, index);
      const value = index < 0 ? '' : pair.slice(index + 1);
      const plainName = safeDecode(name);
      return { name: plainName, value: safeDecode(value), secret: PASSWORD_NAME.test(plainName) };
    });
}

export function summarizeObserver(events, lab = null) {
  const dnsByName = new Map();
  const flows = [];
  const flowEntry = new Map();
  const orphanByIp = new Map();
  const http = [];
  let mitmIssuer = null;
  let unattributedPackets = 0;

  const newEntry = (event, name) => ({
    name,
    hidden: name === null,
    unnamed: false,
    firstTs: event.ts_ms,
    offeredVersion: field(event, 'tls_version') ?? null,
    negotiatedVersion: null,
    dataPackets: 0,
    dataBytes: 0,
    dstIp: remoteIp(event),
    mitm: false
  });

  const addData = (entry, event) => {
    const bytes = Number(field(event, 'encrypted_bytes'));
    entry.dataPackets += 1;
    if (Number.isFinite(bytes)) entry.dataBytes += bytes;
  };

  for (const event of events) {
    if (Number(field(event, 'attempt')) > 1) continue;
    if (isDnsQuery(event)) {
      const name = field(event, 'qname');
      if (!name) continue;
      const known = dnsByName.get(name);
      if (known) known.count += 1;
      else dnsByName.set(name, { name, count: 1, firstTs: event.ts_ms });
    }

    if (event.proto === 'TLS') {
      const key = flowKey(event);
      if (isClientHello(event)) {
        const sni = field(event, 'sni');
        const entry = newEntry(event, sni && sni !== NO_SNI ? sni : null);
        flows.push(entry);
        if (key) flowEntry.set(key, entry);
        continue;
      }
      const entry = key ? flowEntry.get(key) : null;
      const issuer = field(event, 'cert_issuer');
      if (issuer && issuer.includes(MITM_ISSUER)) {
        mitmIssuer = issuer;
        if (entry) entry.mitm = true;
      }
      if (entry && isServerHello(event)) {
        entry.negotiatedVersion = field(event, 'tls_version') ?? null;
      }
      if (isTlsData(event)) {
        if (entry) addData(entry, event);
        else {
          const ip = remoteIp(event);
          if (!ip) unattributedPackets += 1;
          else {
            if (!orphanByIp.has(ip)) {
              const orphan = newEntry(event, null);
              orphan.hidden = false;
              orphan.unnamed = true;
              orphan.dstIp = ip;
              orphan.offeredVersion = null;
              orphanByIp.set(ip, orphan);
              flows.push(orphan);
            }
            addData(orphanByIp.get(ip), event);
          }
        }
      }
    }

    if (event.proto === 'HTTP' && field(event, 'method')) {
      const requestBody = field(event, 'body');
      const form = requestBody ? parseForm(requestBody) : [];
      http.push({
        ts: event.ts_ms,
        method: field(event, 'method'),
        host: field(event, 'host') ?? null,
        path: field(event, 'path') ?? '/',
        cookie: field(event, 'cookie') ?? null,
        body: requestBody ?? null,
        form,
        hasPassword: form.some((item) => item.secret)
      });
    }
  }

  const groups = new Map();
  for (const flow of flows) {
    const key = `${flow.name ?? (flow.unnamed ? 'unnamed' : 'hidden')}|${flow.dstIp ?? ''}`;
    const group = groups.get(key);
    if (!group) {
      groups.set(key, { ...flow, connections: 1 });
      continue;
    }
    group.connections += 1;
    group.dataPackets += flow.dataPackets;
    group.dataBytes += flow.dataBytes;
    group.mitm = group.mitm || flow.mitm;
    group.negotiatedVersion = group.negotiatedVersion ?? flow.negotiatedVersion;
  }

  const dns = [...dnsByName.values()];
  return {
    dns,
    sites: flows,
    siteGroups: [...groups.values()],
    http,
    mitmIssuer,
    labProxyReads: lab?.mode === LAB_DECRYPT_MODE || mitmIssuer !== null,
    unattributedPackets,
    hasPassword: http.some((item) => item.hasPassword),
    empty: dns.length === 0 && flows.length === 0 && http.length === 0
  };
}
