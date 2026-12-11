const field = (event, name) => event.fields?.find((f) => f.name === name)?.value;
const layerField = (event, layer, name) =>
  event.layers?.find((l) => l.name === layer)?.fields?.find((f) => f.name === name)?.value;

const PASSWORD_NAME = /pass|pwd|парол/i;
const MITM_ISSUER = 'Lab CA';

function flowKey(event) {
  const srcIp = layerField(event, 'IPv4', 'src_ip');
  const dstIp = layerField(event, 'IPv4', 'dst_ip');
  const srcPort = layerField(event, 'TCP', 'src_port');
  const dstPort = layerField(event, 'TCP', 'dst_port');
  if (!srcIp || !dstIp || !srcPort || !dstPort) return null;
  return [`${srcIp}:${srcPort}`, `${dstIp}:${dstPort}`].sort().join('|');
}

function parseForm(body) {
  return body
    .split('&')
    .filter(Boolean)
    .map((pair) => {
      const index = pair.indexOf('=');
      const name = index < 0 ? pair : pair.slice(0, index);
      const value = index < 0 ? '' : pair.slice(index + 1);
      return { name, value, secret: PASSWORD_NAME.test(name) };
    });
}

export function summarizeObserver(events) {
  const dnsByName = new Map();
  const sites = new Map();
  const flowToSite = new Map();
  const http = [];
  let mitmIssuer = null;

  for (const event of events) {
    if (event.proto === 'DNS' && event.label?.endsWith('?')) {
      const name = field(event, 'qname');
      if (!name) continue;
      const known = dnsByName.get(name);
      if (known) known.count += 1;
      else dnsByName.set(name, { name, count: 1, firstTs: event.ts_ms });
    }
    if (event.proto === 'TLS' && event.label?.startsWith('ClientHello')) {
      const name = field(event, 'sni');
      if (!name) continue;
      if (!sites.has(name)) {
        sites.set(name, {
          name,
          firstTs: event.ts_ms,
          version: field(event, 'tls_version') ?? null,
          dataPackets: 0,
          dataBytes: 0,
          dstIp: layerField(event, 'IPv4', 'dst_ip') ?? null,
          mitm: false
        });
      }
      const key = flowKey(event);
      if (key) flowToSite.set(key, name);
    }
  }

  for (const event of events) {
    if (event.proto === 'TLS') {
      const key = flowKey(event);
      const site = key ? sites.get(flowToSite.get(key)) : null;
      const issuer = field(event, 'cert_issuer');
      if (issuer && issuer.includes(MITM_ISSUER)) {
        mitmIssuer = issuer;
        if (site) site.mitm = true;
      }
      if (field(event, 'tls_stage') === 'data' && site) {
        const bytes = Number(field(event, 'encrypted_bytes'));
        site.dataPackets += 1;
        if (Number.isFinite(bytes)) site.dataBytes += bytes;
      }
    }
    if (event.proto === 'HTTP' && field(event, 'method')) {
      const body = field(event, 'body');
      const form = body ? parseForm(body) : [];
      http.push({
        ts: event.ts_ms,
        method: field(event, 'method'),
        host: field(event, 'host') ?? null,
        path: field(event, 'path') ?? '/',
        cookie: field(event, 'cookie') ?? null,
        body: body ?? null,
        form,
        hasPassword: form.some((item) => item.secret)
      });
    }
  }

  const siteList = [...sites.values()];
  const dns = [...dnsByName.values()];
  return {
    dns,
    sites: siteList,
    http,
    mitmIssuer,
    hasPassword: http.some((item) => item.hasPassword),
    empty: dns.length === 0 && siteList.length === 0 && http.length === 0
  };
}
