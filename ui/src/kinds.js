export const KINDS = Object.freeze({
  ARP_REQUEST: 'arp_request',
  ARP_REPLY: 'arp_reply',
  ARP_PROBE: 'arp_probe',
  ARP_ANNOUNCE: 'arp_announce',
  DHCP_DISCOVER: 'dhcp_discover',
  DHCP_OFFER: 'dhcp_offer',
  DHCP_REQUEST: 'dhcp_request',
  DHCP_ACK: 'dhcp_ack',
  DHCP_OTHER: 'dhcp_other',
  DNS_QUERY: 'dns_query',
  DNS_ANSWER: 'dns_answer',
  DNS_NXDOMAIN: 'dns_nxdomain',
  ICMP_ECHO_REQUEST: 'icmp_echo_request',
  ICMP_ECHO_REPLY: 'icmp_echo_reply',
  TCP_SYN: 'tcp_syn',
  TCP_SYN_ACK: 'tcp_syn_ack',
  TCP_HANDSHAKE_ACK: 'tcp_handshake_ack',
  TCP_FIN: 'tcp_fin',
  TCP_RST: 'tcp_rst',
  TCP_CONTINUATION: 'tcp_continuation',
  HTTP_REQUEST: 'http_request',
  HTTP_REQUEST_FRAGMENT: 'http_request_fragment',
  HTTP_RESPONSE: 'http_response',
  HTTP_RESPONSE_FRAGMENT: 'http_response_fragment',
  TLS_CLIENT_HELLO: 'tls_client_hello',
  TLS_CLIENT_HELLO_FRAGMENT: 'tls_client_hello_fragment',
  TLS_SERVER_HELLO: 'tls_server_hello',
  TLS_SERVER_HELLO_FRAGMENT: 'tls_server_hello_fragment',
  TLS_CERTIFICATE: 'tls_certificate',
  TLS_CERTIFICATE_FRAGMENT: 'tls_certificate_fragment',
  TLS_APPLICATION_DATA: 'tls_application_data',
  TLS_ALERT: 'tls_alert'
});

export const KIND_VALUES = Object.freeze(Object.values(KINDS));

const field = (event, name) => event.fields?.find((f) => f.name === name)?.value;

export const hasMissingKind = (events) => events.some((event) => typeof event?.kind !== 'string');

export const isKind = (event, ...kinds) => kinds.includes(event?.kind);

export const isRetransmission = (event) =>
  !!event?.dropped || Number(event?.fields?.find((f) => f.name === 'attempt')?.value) > 1;
export const isDnsQuery = (event) => event?.kind === KINDS.DNS_QUERY;
export const isDnsReply = (event) => isKind(event, KINDS.DNS_ANSWER, KINDS.DNS_NXDOMAIN);
export const isClientHello = (event) => event?.kind === KINDS.TLS_CLIENT_HELLO;
export const isServerHello = (event) => event?.kind === KINDS.TLS_SERVER_HELLO;
export const isTlsData = (event) => event?.kind === KINDS.TLS_APPLICATION_DATA;
export const isTcpSyn = (event) => event?.kind === KINDS.TCP_SYN;
export const isDhcpAck = (event) => event?.kind === KINDS.DHCP_ACK;
export const isArpRequest = (event) => isKind(event, KINDS.ARP_REQUEST, KINDS.ARP_PROBE, KINDS.ARP_ANNOUNCE);
export const isArpReply = (event) => event?.kind === KINDS.ARP_REPLY;
export const isHttpRequest = (event) => isKind(event, KINDS.HTTP_REQUEST, KINDS.HTTP_REQUEST_FRAGMENT);
export const isHttpResponse = (event) => isKind(event, KINDS.HTTP_RESPONSE, KINDS.HTTP_RESPONSE_FRAGMENT);


export const KIND_GROUPS = Object.freeze({
  dhcpDiscover: [KINDS.DHCP_DISCOVER],
  dhcpAck: [KINDS.DHCP_ACK],
  arpRequest: [KINDS.ARP_REQUEST],
  arpReply: [KINDS.ARP_REPLY, KINDS.ARP_ANNOUNCE],
  echoRequest: [KINDS.ICMP_ECHO_REQUEST],
  dnsQuery: [KINDS.DNS_QUERY],
  dnsAnswer: [KINDS.DNS_ANSWER],
  httpPost: [
    { kind: KINDS.HTTP_REQUEST, field: 'method', value: 'POST' },
    { kind: KINDS.HTTP_REQUEST_FRAGMENT, field: 'method', value: 'POST' }
  ],
  clientHello: [KINDS.TLS_CLIENT_HELLO, KINDS.TLS_CLIENT_HELLO_FRAGMENT],
  serverHello: [KINDS.TLS_SERVER_HELLO, KINDS.TLS_SERVER_HELLO_FRAGMENT],
  tcpSyn: [KINDS.TCP_SYN],
  tcpSynAck: [KINDS.TCP_SYN_ACK],
  tcpFin: [KINDS.TCP_FIN],
  tcpRst: [KINDS.TCP_RST],
  tcpHandshakeAck: [KINDS.TCP_HANDSHAKE_ACK],
  arpProbe: [KINDS.ARP_PROBE],
  arpAnnounce: [KINDS.ARP_ANNOUNCE],
  arpReplyOnly: [KINDS.ARP_REPLY],
  dhcpOffer: [KINDS.DHCP_OFFER],
  dhcpRequest: [KINDS.DHCP_REQUEST],
  echoReply: [KINDS.ICMP_ECHO_REPLY],
  httpGet: [
    { kind: KINDS.HTTP_REQUEST, field: 'method', value: 'GET' },
    { kind: KINDS.HTTP_REQUEST_FRAGMENT, field: 'method', value: 'GET' }
  ],
  httpResponse: [KINDS.HTTP_RESPONSE, KINDS.HTTP_RESPONSE_FRAGMENT],
  tlsData: [KINDS.TLS_APPLICATION_DATA],
  certificate: [
    KINDS.TLS_CERTIFICATE,
    KINDS.TLS_CERTIFICATE_FRAGMENT,
    { kind: KINDS.TLS_SERVER_HELLO, field: 'cert_issuer' }
  ]
});

export function eventMatchesFocus(event, focus) {
  if (!focus || !event) return false;
  return focus.kinds.some((entry) =>
    typeof entry === 'string'
      ? event.kind === entry
      : event.kind === entry.kind &&
        (entry.value === undefined ? field(event, entry.field) !== undefined : field(event, entry.field) === entry.value)
  );
}
