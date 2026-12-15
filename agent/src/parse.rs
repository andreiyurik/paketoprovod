use crate::kind::Kind;
use crate::reassembly::{Buffered, FlowKey, StreamTable};
use crate::retransmission::{RetransmissionTable, mark_retransmission};
use serde::Serialize;
use std::borrow::Cow;
use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Field {
    pub name: &'static str,
    pub value: String,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Layer {
    pub name: &'static str,
    pub start: usize,
    pub end: usize,
    pub fields: Vec<Field>,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Event {
    pub ts_ms: u64,
    pub proto: &'static str,
    pub kind: Kind,
    pub src: String,
    pub dst: String,
    pub label: String,
    pub fields: Vec<Field>,
    pub dropped: bool,
    pub hex: String,
    pub layers: Vec<Layer>,
}

#[derive(Default)]
pub struct Parser {
    awaiting_final_ack: HashSet<FlowKey>,
    streams: StreamTable,
    retransmissions: RetransmissionTable,
}

impl Parser {
    #[cfg(test)]
    pub fn tracked_retransmission_segments(&self) -> usize {
        self.retransmissions.len()
    }
}

#[derive(PartialEq, Debug, Clone, Copy)]
enum Verdict {
    NeedMore,
    Complete,
    Reject,
}

const TLS_FRAGMENT_STAGES: [&str; 2] = ["hello_fragment", "cert_fragment"];
const HTTP_FRAGMENT_SUFFIX: &str = "(заголовки продолжаются)";
const HTTP_HEADER_END: &[u8] = b"\r\n\r\n";
const HTTP_START_TOKENS: [&str; 7] = ["GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "HTTP/1."];

fn field(name: &'static str, value: impl ToString) -> Field {
    Field {
        name,
        value: value.to_string(),
    }
}

fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(o)?, *b.get(o + 1)?]))
}

fn u24_at(b: &[u8], o: usize) -> Option<usize> {
    Some(((*b.get(o)? as usize) << 16) | ((*b.get(o + 1)? as usize) << 8) | *b.get(o + 2)? as usize)
}

fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

fn ipv4_at(b: &[u8], o: usize) -> Option<Ipv4Addr> {
    let octets: [u8; 4] = b.get(o..o + 4)?.try_into().ok()?;
    Some(Ipv4Addr::from(octets))
}

fn mac_string(b: &[u8]) -> String {
    b.iter()
        .map(|x| format!("{x:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn host_label(ip: Ipv4Addr, mac: &str) -> String {
    if ip.is_unspecified() {
        mac.to_string()
    } else if ip.is_broadcast() {
        "broadcast".to_string()
    } else {
        ip.to_string()
    }
}

fn dns_type_name(t: u16) -> String {
    match t {
        1 => "A".into(),
        2 => "NS".into(),
        5 => "CNAME".into(),
        12 => "PTR".into(),
        15 => "MX".into(),
        16 => "TXT".into(),
        28 => "AAAA".into(),
        65 => "HTTPS".into(),
        other => format!("TYPE{other}"),
    }
}

fn dhcp_type_name(t: u8) -> &'static str {
    match t {
        1 => "DISCOVER",
        2 => "OFFER",
        3 => "REQUEST",
        4 => "DECLINE",
        5 => "ACK",
        6 => "NAK",
        7 => "RELEASE",
        8 => "INFORM",
        _ => "UNKNOWN",
    }
}

fn read_name(d: &[u8], start: usize) -> Option<(String, usize)> {
    let mut pos = start;
    let mut end = None;
    let mut labels = Vec::new();
    let mut jumps = 0;
    loop {
        let len = *d.get(pos)? as usize;
        if len == 0 {
            pos += 1;
            break;
        }
        if len & 0xC0 == 0xC0 {
            let target = ((len & 0x3F) << 8) | *d.get(pos + 1)? as usize;
            end.get_or_insert(pos + 2);
            pos = target;
            jumps += 1;
            if jumps > 16 {
                return None;
            }
            continue;
        }
        let label = d.get(pos + 1..pos + 1 + len)?;
        labels.push(String::from_utf8_lossy(label).into_owned());
        pos += 1 + len;
    }
    Some((labels.join("."), end.unwrap_or(pos)))
}

fn parse_arp(p: &[u8], ts_ms: u64) -> Option<Event> {
    let op = u16_at(p, 6)?;
    let sender_mac = mac_string(p.get(8..14)?);
    let sender_ip = ipv4_at(p, 14)?;
    let target_mac = mac_string(p.get(18..24)?);
    let target_ip = ipv4_at(p, 24)?;
    let src = host_label(sender_ip, &sender_mac);
    let (dst, label, kind) = match op {
        1 if sender_ip.is_unspecified() => (
            "broadcast".to_string(),
            format!("ARP probe: is {target_ip} taken?"),
            Kind::ArpProbe,
        ),
        1 if sender_ip == target_ip => (
            "broadcast".to_string(),
            format!("ARP announce: {sender_ip} is at {sender_mac}"),
            Kind::ArpAnnounce,
        ),
        1 => (
            "broadcast".to_string(),
            format!("Who has {target_ip}? Tell {sender_ip}"),
            Kind::ArpRequest,
        ),
        2 => (
            host_label(target_ip, &target_mac),
            format!("{sender_ip} is at {sender_mac}"),
            Kind::ArpReply,
        ),
        _ => return None,
    };
    Some(Event {
        ts_ms,
        proto: "ARP",
        kind,
        src,
        dst,
        label,
        fields: vec![
            field("operation", if op == 1 { "request" } else { "reply" }),
            field("sender_mac", sender_mac),
            field("sender_ip", sender_ip),
            field("target_mac", target_mac),
            field("target_ip", target_ip),
        ],
        dropped: false,
        hex: String::new(),
        layers: Vec::new(),
    })
}

fn parse_dhcp(d: &[u8], src: String, dst: String, ts_ms: u64) -> Option<Event> {
    let yiaddr = ipv4_at(d, 16)?;
    let client_mac = mac_string(d.get(28..34)?);
    let xid = u32_at(d, 4)?;
    if d.get(236..240)? != [99, 130, 83, 99] {
        return None;
    }
    let mut msg_type = 0u8;
    let mut hostname = None;
    let mut requested = None;
    let mut server = None;
    let mut param_list = None;
    let mut subnet_mask = None;
    let mut router = None;
    let mut dns_servers = Vec::new();
    let mut lease_secs = None;
    let mut i = 240;
    while let Some(&code) = d.get(i) {
        if code == 255 {
            break;
        }
        if code == 0 {
            i += 1;
            continue;
        }
        let len = *d.get(i + 1)? as usize;
        let value = d.get(i + 2..i + 2 + len)?;
        match code {
            53 => msg_type = *value.first()?,
            12 => hostname = Some(String::from_utf8_lossy(value).into_owned()),
            50 => requested = ipv4_at(value, 0),
            54 => server = ipv4_at(value, 0),
            1 => subnet_mask = ipv4_at(value, 0),
            3 => router = ipv4_at(value, 0),
            6 => {
                dns_servers = value
                    .chunks_exact(4)
                    .map(|c| Ipv4Addr::new(c[0], c[1], c[2], c[3]).to_string())
                    .collect()
            }
            51 => lease_secs = u32_at(value, 0),
            55 => {
                param_list = Some(
                    value
                        .iter()
                        .map(|x| x.to_string())
                        .collect::<Vec<_>>()
                        .join(","),
                )
            }
            _ => {}
        }
        i += 2 + len;
    }
    let name = dhcp_type_name(msg_type);
    let mut fields = vec![
        field("message", name),
        field("xid", format!("{xid:#010x}")),
        field("client_mac", &client_mac),
    ];
    if !yiaddr.is_unspecified() {
        fields.push(field("your_ip", yiaddr));
    }
    if let Some(v) = requested {
        fields.push(field("requested_ip", v));
    }
    if let Some(v) = server {
        fields.push(field("server_id", v));
    }
    if let Some(v) = subnet_mask {
        fields.push(field("subnet_mask", v));
    }
    if let Some(v) = router {
        fields.push(field("router", v));
    }
    if !dns_servers.is_empty() {
        fields.push(field("dns_servers", dns_servers.join(", ")));
    }
    if let Some(v) = lease_secs {
        fields.push(field("lease_time", format!("{v} с")));
    }
    if let Some(v) = hostname {
        fields.push(field("hostname", v));
    }
    if let Some(v) = param_list {
        fields.push(field("option55_fingerprint", v));
    }
    let kind = match msg_type {
        1 => Kind::DhcpDiscover,
        2 => Kind::DhcpOffer,
        3 => Kind::DhcpRequest,
        5 => Kind::DhcpAck,
        _ => Kind::DhcpOther,
    };
    let label = if yiaddr.is_unspecified() {
        format!("DHCP {name}")
    } else {
        format!("DHCP {name}: {yiaddr}")
    };
    Some(Event {
        ts_ms,
        proto: "DHCP",
        kind,
        src,
        dst,
        label,
        fields,
        dropped: false,
        hex: String::new(),
        layers: Vec::new(),
    })
}

fn parse_dns(d: &[u8], src: String, dst: String, ts_ms: u64) -> Option<Event> {
    let id = u16_at(d, 0)?;
    let flags = u16_at(d, 2)?;
    let questions = u16_at(d, 4)?;
    let answers = u16_at(d, 6)?;
    if questions == 0 {
        return None;
    }
    let is_response = flags & 0x8000 != 0;
    let rcode = flags & 0x000f;
    let (qname, pos) = read_name(d, 12)?;
    let qtype = dns_type_name(u16_at(d, pos)?);
    let mut pos = pos + 4;
    let mut rendered = Vec::new();
    if is_response {
        for _ in 0..answers.min(16) {
            let Some((_, next)) = read_name(d, pos) else {
                break;
            };
            let (Some(rtype), Some(rdlen)) = (u16_at(d, next), u16_at(d, next + 8)) else {
                break;
            };
            let rdata_at = next + 10;
            let rdlen = rdlen as usize;
            let Some(rdata) = d.get(rdata_at..rdata_at + rdlen) else {
                break;
            };
            let text = match rtype {
                1 => ipv4_at(rdata, 0).map(|a| a.to_string()),
                28 => <[u8; 16]>::try_from(rdata)
                    .ok()
                    .map(|a| Ipv6Addr::from(a).to_string()),
                5 => read_name(d, rdata_at).map(|(n, _)| n),
                other => Some(dns_type_name(other)),
            };
            rendered.push(format!(
                "{} {}",
                dns_type_name(rtype),
                text.unwrap_or_default()
            ));
            pos = rdata_at + rdlen;
        }
    }
    let (label, kind) = if !is_response {
        (format!("{qname} {qtype}?"), Kind::DnsQuery)
    } else if rcode == 3 {
        (format!("{qname} NXDOMAIN"), Kind::DnsNxdomain)
    } else if rendered.is_empty() {
        (format!("{qname} {qtype}: no answers"), Kind::DnsAnswer)
    } else {
        (format!("{qname} → {}", rendered.join(", ")), Kind::DnsAnswer)
    };
    let mut fields = vec![
        field("id", format!("{id:#06x}")),
        field("qname", qname),
        field("qtype", qtype),
        field("rcode", rcode),
    ];
    for a in rendered {
        fields.push(field("answer", a));
    }
    Some(Event {
        ts_ms,
        proto: "DNS",
        kind,
        src,
        dst,
        label,
        fields,
        dropped: false,
        hex: String::new(),
        layers: Vec::new(),
    })
}

fn parse_icmp(l4: &[u8], src_ip: Ipv4Addr, dst_ip: Ipv4Addr, ts_ms: u64) -> Option<Event> {
    let kind = *l4.first()?;
    let id = u16_at(l4, 4)?;
    let seq = u16_at(l4, 6)?;
    let (label, event_kind) = match kind {
        8 => (format!("Echo request (ping) → {dst_ip}"), Kind::IcmpEchoRequest),
        0 => (format!("Echo reply от {src_ip}"), Kind::IcmpEchoReply),
        _ => return None,
    };
    Some(Event {
        ts_ms,
        proto: "ICMP",
        kind: event_kind,
        src: src_ip.to_string(),
        dst: dst_ip.to_string(),
        label,
        fields: vec![
            field("type", if kind == 8 { "echo request" } else { "echo reply" }),
            field("id", format!("{id:#06x}")),
            field("seq", seq),
        ],
        dropped: false,
        hex: String::new(),
        layers: Vec::new(),
    })
}

fn payload_layer(start: usize, end: usize) -> Option<Layer> {
    (end > start).then(|| Layer {
        name: "Payload",
        start,
        end,
        fields: vec![field("bytes", end - start)],
    })
}

fn layers_of(frame: &[u8]) -> Vec<Layer> {
    let mut layers = Vec::new();
    let Some(ethertype) = u16_at(frame, 12) else {
        return layers;
    };
    layers.push(Layer {
        name: "Ethernet",
        start: 0,
        end: 14,
        fields: vec![
            field("dst_mac", mac_string(&frame[0..6])),
            field("src_mac", mac_string(&frame[6..12])),
            field("ethertype", format!("{ethertype:#06x}")),
        ],
    });
    match ethertype {
        0x0806 => {
            if frame.len() >= 42 {
                layers.push(Layer {
                    name: "ARP",
                    start: 14,
                    end: 42,
                    fields: Vec::new(),
                });
            }
        }
        0x0800 => {
            let Some(&version_ihl) = frame.get(14) else {
                return layers;
            };
            let ihl = (version_ihl & 0x0f) as usize * 4;
            let ip_end = 14 + ihl;
            let (Some(src), Some(dst), Some(&ttl), Some(&proto), Some(total)) = (
                ipv4_at(frame, 26),
                ipv4_at(frame, 30),
                frame.get(22),
                frame.get(23),
                u16_at(frame, 16),
            ) else {
                return layers;
            };
            layers.push(Layer {
                name: "IPv4",
                start: 14,
                end: ip_end.min(frame.len()),
                fields: vec![
                    field("src_ip", src),
                    field("dst_ip", dst),
                    field("ttl", ttl),
                    field("protocol", proto),
                ],
            });
            let packet_end = (14 + total as usize).min(frame.len());
            let l4_header = match proto {
                17 => 8,
                1 => 8,
                6 => frame
                    .get(ip_end + 12)
                    .map(|b| (b >> 4) as usize * 4)
                    .unwrap_or(20),
                _ => 0,
            };
            if l4_header > 0 && ip_end + l4_header <= packet_end {
                let name = match proto {
                    17 => "UDP",
                    6 => "TCP",
                    _ => "ICMP",
                };
                let fields = match proto {
                    17 | 6 => vec![
                        field("src_port", u16_at(frame, ip_end).unwrap_or(0)),
                        field("dst_port", u16_at(frame, ip_end + 2).unwrap_or(0)),
                    ],
                    _ => Vec::new(),
                };
                layers.push(Layer {
                    name,
                    start: ip_end,
                    end: ip_end + l4_header,
                    fields,
                });
                layers.extend(payload_layer(ip_end + l4_header, packet_end));
            }
        }
        _ => {}
    }
    layers
}

fn hex_of(frame: &[u8]) -> String {
    frame
        .iter()
        .take(256)
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn tcp_options(opts: &[u8]) -> String {
    let mut out = Vec::new();
    let mut i = 0;
    while i < opts.len() {
        match opts[i] {
            0 => break,
            1 => i += 1,
            kind => {
                let Some(&len) = opts.get(i + 1) else { break };
                let len = len as usize;
                if len < 2 {
                    break;
                }
                let body = opts.get(i + 2..i + len).unwrap_or(&[]);
                match kind {
                    2 => out.push(format!("MSS={}", u16_at(body, 0).unwrap_or(0))),
                    3 => out.push(format!("WScale={}", body.first().copied().unwrap_or(0))),
                    4 => out.push("SACK".to_string()),
                    8 => out.push("TS".to_string()),
                    _ => {}
                }
                i += len;
            }
        }
    }
    out.join(" ")
}

fn tls_version_name(v: u16) -> String {
    match v {
        0x0304 => "TLS 1.3".to_string(),
        0x0303 => "TLS 1.2".to_string(),
        0x0302 => "TLS 1.1".to_string(),
        0x0301 => "TLS 1.0".to_string(),
        other => format!("0x{other:04x}"),
    }
}

fn tls_cipher_name(c: u16) -> String {
    match c {
        0x1301 => "TLS_AES_128_GCM_SHA256".to_string(),
        0x1302 => "TLS_AES_256_GCM_SHA384".to_string(),
        0x1303 => "TLS_CHACHA20_POLY1305_SHA256".to_string(),
        0xc02b => "ECDHE-ECDSA-AES128-GCM-SHA256".to_string(),
        0xc02f => "ECDHE-RSA-AES128-GCM-SHA256".to_string(),
        0xc030 => "ECDHE-RSA-AES256-GCM-SHA384".to_string(),
        other => format!("0x{other:04x}"),
    }
}

struct Extensions {
    sni: Option<String>,
    alpn: Vec<String>,
    versions: Vec<u16>,
}

pub fn is_grease(v: u16) -> bool {
    v >> 8 == v & 0xff && v & 0x0f0f == 0x0a0a
}

fn handshake_bytes(data: &[u8]) -> (Cow<'_, [u8]>, bool) {
    if data.len() < 5 {
        return (Cow::Borrowed(&[]), false);
    }
    if data[0] != 0x16 {
        return (Cow::Borrowed(&[]), true);
    }
    let first_len = u16_at(data, 3).unwrap_or(0) as usize;
    let first_end = (5 + first_len).min(data.len());
    let single_record = first_end == data.len() || data[first_end] != 0x16;
    if single_record {
        let closed = first_end < data.len() && first_end == 5 + first_len;
        return (Cow::Borrowed(&data[5..first_end]), closed);
    }
    let mut out = Vec::new();
    let mut rest = data;
    while rest.len() >= 5 {
        if rest[0] != 0x16 {
            return (Cow::Owned(out), true);
        }
        let len = u16_at(rest, 3).unwrap_or(0) as usize;
        let end = (5 + len).min(rest.len());
        out.extend_from_slice(&rest[5..end]);
        if end < 5 + len {
            return (Cow::Owned(out), false);
        }
        rest = &rest[end..];
    }
    (Cow::Owned(out), false)
}

fn leaf_certificate_complete(msg: &[u8]) -> bool {
    u24_at(msg, 7).is_some_and(|leaf_len| msg.len() >= 10 + leaf_len)
}

fn certificate_message_complete(hs: &[u8]) -> bool {
    u24_at(hs, 1).is_some_and(|len| leaf_certificate_complete(&hs[..(4 + len).min(hs.len())]))
}

fn certificate_in(data: &[u8]) -> Option<Vec<String>> {
    let (hs, _) = handshake_bytes(data);
    let mut rest = &hs[..];
    while rest.len() >= 4 {
        let msg_len = u24_at(rest, 1)?;
        let msg = &rest[..(4 + msg_len).min(rest.len())];
        if rest[0] == 11 {
            return leaf_certificate_complete(msg).then(|| common_names(msg));
        }
        rest = &rest[msg.len()..];
    }
    None
}

fn der_tlv(d: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *d.first()?;
    let first = *d.get(1)?;
    let (len, header) = if first < 0x80 {
        (first as usize, 2)
    } else {
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 3 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..count {
            len = (len << 8) | *d.get(2 + i)? as usize;
        }
        (len, 2 + count)
    };
    let body = d.get(header..)?;
    let take = len.min(body.len());
    Some((tag, &body[..take], &body[take..]))
}

fn der_name_text(name: &[u8]) -> String {
    let mut fallback = None;
    let mut sets = name;
    while let Some((_, set, rest)) = der_tlv(sets) {
        sets = rest;
        let mut avas = set;
        while let Some((_, ava, more)) = der_tlv(avas) {
            avas = more;
            let Some((_, oid, value)) = der_tlv(ava) else { continue };
            let Some((_, text, _)) = der_tlv(value) else { continue };
            let text = String::from_utf8_lossy(text).into_owned();
            match oid {
                [0x55, 0x04, 0x03] => return text,
                [0x55, 0x04, 0x0a] => fallback = fallback.or(Some(text)),
                _ => {}
            }
        }
    }
    fallback.unwrap_or_else(|| "—".to_string())
}

pub fn common_names(msg: &[u8]) -> Vec<String> {
    let parse = || -> Option<Vec<String>> {
        let cert = msg.get(10..)?;
        let (_, cert_body, _) = der_tlv(cert)?;
        let (_, tbs, _) = der_tlv(cert_body)?;
        let mut rest = tbs;
        if rest.first() == Some(&0xa0) {
            rest = der_tlv(rest)?.2;
        }
        rest = der_tlv(rest)?.2;
        rest = der_tlv(rest)?.2;
        let (_, issuer, rest) = der_tlv(rest)?;
        let (_, _, rest) = der_tlv(rest)?;
        let (_, subject, _) = der_tlv(rest)?;
        Some(vec![der_name_text(issuer), der_name_text(subject)])
    };
    parse().unwrap_or_default()
}

fn tls_extensions(mut d: &[u8]) -> Extensions {
    let mut out = Extensions {
        sni: None,
        alpn: Vec::new(),
        versions: Vec::new(),
    };
    while d.len() >= 4 {
        let kind = u16::from_be_bytes([d[0], d[1]]);
        let len = u16::from_be_bytes([d[2], d[3]]) as usize;
        let Some(body) = d.get(4..4 + len) else { break };
        match kind {
            0 if body.len() >= 5 => {
                let n = u16::from_be_bytes([body[3], body[4]]) as usize;
                out.sni = body
                    .get(5..5 + n)
                    .map(|b| String::from_utf8_lossy(b).into_owned());
            }
            16 if body.len() >= 2 => {
                let mut rest = &body[2..];
                while let Some((&n, tail)) = rest.split_first() {
                    let Some(name) = tail.get(..n as usize) else { break };
                    out.alpn.push(String::from_utf8_lossy(name).into_owned());
                    rest = &tail[n as usize..];
                }
            }
            43 if !body.is_empty() => {
                let list = if body.len() == 2 { body } else { &body[1..] };
                out.versions = list
                    .chunks_exact(2)
                    .map(|c| u16::from_be_bytes([c[0], c[1]]))
                    .collect();
            }
            _ => {}
        }
        d = &d[4 + len..];
    }
    out
}

fn parse_tls(data: &[u8], base: Vec<Field>, src: &str, dst: &str, ts_ms: u64) -> Option<Event> {
    let record = *data.first()?;
    let record_version = u16_at(data, 1)?;
    let record_len = u16_at(data, 3)? as usize;
    if !(0x0301..=0x0304).contains(&record_version) || !matches!(record, 0x14 | 0x15 | 0x16 | 0x17) {
        return None;
    }
    let mut fields = base;
    let (label, stage, event_kind): (String, &str, Kind) = match record {
        0x16 => {
            let hs = data.get(5..)?;
            let hs_type = *hs.first()?;
            let msg_len = u24_at(hs, 1)?;
            let fragment = match hs_type {
                1 if hs.len() < 4 + msg_len => Some(("ClientHello", TLS_FRAGMENT_STAGES[0], Kind::TlsClientHelloFragment)),
                2 if hs.len() < 4 + msg_len => Some(("ServerHello", TLS_FRAGMENT_STAGES[0], Kind::TlsServerHelloFragment)),
                11 if !certificate_message_complete(hs) => {
                    Some(("Certificate", TLS_FRAGMENT_STAGES[1], Kind::TlsCertificateFragment))
                }
                _ => None,
            };
            if let Some((fragment_of, stage, fragment_kind)) = fragment {
                fields.push(field("tls_stage", stage));
                let label = format!("Начало {fragment_of}: продолжение в следующем сегменте");
                return Some(tls_event(label, fragment_kind, fields, src, dst, ts_ms));
            }
            let version = u16_at(hs, 4)?;
            let mut pos = 38;
            let session_len = *hs.get(pos)? as usize;
            pos += 1 + session_len;
            match hs_type {
                1 => {
                    let ciphers_len = u16_at(hs, pos)? as usize;
                    let ciphers: Vec<u16> = hs
                        .get(pos + 2..pos + 2 + ciphers_len)?
                        .chunks_exact(2)
                        .map(|c| u16::from_be_bytes([c[0], c[1]]))
                        .filter(|c| !is_grease(*c))
                        .collect();
                    pos += 2 + ciphers_len;
                    let comp_len = *hs.get(pos)? as usize;
                    pos += 1 + comp_len;
                    let ext_len = u16_at(hs, pos)? as usize;
                    let ext = tls_extensions(hs.get(pos + 2..(pos + 2 + ext_len).min(hs.len()))?);
                    let best = ext
                        .versions
                        .iter()
                        .copied()
                        .filter(|v| (0x0300..=0x0304).contains(v))
                        .max()
                        .unwrap_or(version);
                    let sni = ext.sni.clone().unwrap_or_else(|| "—".to_string());
                    fields.push(field("tls_version", tls_version_name(best)));
                    fields.push(field("sni", &sni));
                    if !ext.alpn.is_empty() {
                        fields.push(field("alpn", ext.alpn.join(", ")));
                    }
                    fields.push(field("cipher_count", ciphers.len()));
                    if let Some(first) = ciphers.first() {
                        fields.push(field("cipher_first", tls_cipher_name(*first)));
                    }
                    (format!("ClientHello → {sni}"), "hello", Kind::TlsClientHello)
                }
                2 => {
                    let cipher = u16_at(hs, pos)?;
                    let comp_end = pos + 3;
                    let ext = match u16_at(hs, comp_end) {
                        Some(ext_len) => tls_extensions(
                            hs.get(comp_end + 2..(comp_end + 2 + ext_len as usize).min(hs.len()))?,
                        ),
                        None => Extensions {
                            sni: None,
                            alpn: Vec::new(),
                            versions: Vec::new(),
                        },
                    };
                    let negotiated = ext.versions.first().copied().unwrap_or(version);
                    fields.push(field("tls_version", tls_version_name(negotiated)));
                    fields.push(field("cipher", tls_cipher_name(cipher)));
                    let mut label = format!("ServerHello ({})", tls_version_name(negotiated));
                    if let Some(names) = certificate_in(data) {
                        let issuer = names.first().cloned().unwrap_or_else(|| "—".to_string());
                        let subject = names.get(1).cloned().unwrap_or_else(|| "—".to_string());
                        fields.push(field("cert_subject", &subject));
                        fields.push(field("cert_issuer", &issuer));
                        label = format!("{label} + Certificate: {subject} ← {issuer}");
                    }
                    (label, "hello", Kind::TlsServerHello)
                }
                11 => {
                    let names = common_names(hs);
                    let issuer = names.first().cloned().unwrap_or_else(|| "—".to_string());
                    let subject = names.get(1).cloned().unwrap_or_else(|| "—".to_string());
                    fields.push(field("cert_subject", &subject));
                    fields.push(field("cert_issuer", &issuer));
                    (format!("Certificate: {subject} ← {issuer}"), "cert", Kind::TlsCertificate)
                }
                _ => return None,
            }
        }
        0x17 => {
            fields.push(field("encrypted_bytes", record_len));
            (format!("Application Data 🔒 {record_len} Б"), "data", Kind::TlsApplicationData)
        }
        0x15 => ("Alert".to_string(), "alert", Kind::TlsAlert),
        _ => return None,
    };
    fields.push(field("tls_stage", stage));
    Some(tls_event(label, event_kind, fields, src, dst, ts_ms))
}

fn tls_event(label: String, kind: Kind, fields: Vec<Field>, src: &str, dst: &str, ts_ms: u64) -> Event {
    Event {
        ts_ms,
        proto: "TLS",
        kind,
        src: src.to_string(),
        dst: dst.to_string(),
        label,
        fields,
        dropped: false,
        hex: String::new(),
        layers: Vec::new(),
    }
}

fn parse_http(
    data: &[u8],
    base: Vec<Field>,
    (src, dst): (&str, &str),
    ts_ms: u64,
    headers_complete: bool,
) -> Option<Event> {
    let text = std::str::from_utf8(data).ok().or_else(|| {
        let cut = data.iter().position(|b| !b.is_ascii())?;
        std::str::from_utf8(&data[..cut]).ok()
    })?;
    let (head, body) = match text.split_once("\r\n\r\n") {
        Some(parts) => parts,
        None => (text.rfind("\r\n").map_or(text, |end| &text[..end]), ""),
    };
    let mut lines = head.lines();
    let first = lines.next()?;
    let header = |name: &str| {
        head.lines()
            .skip(1)
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case(name).then(|| v.trim().to_string())
            })
    };
    let note = if headers_complete {
        "(открытым текстом)"
    } else {
        HTTP_FRAGMENT_SUFFIX
    };
    let mut fields = base;
    let label;
    let kind;
    if first.starts_with("HTTP/1.") {
        kind = if headers_complete { Kind::HttpResponse } else { Kind::HttpResponseFragment };
        let status = first.split_once(' ')?.1.to_string();
        fields.push(field("status", &status));
        if let Some(t) = header("content-type") {
            fields.push(field("content_type", t));
        }
        label = format!("{status} {note}");
    } else {
        let mut parts = first.split(' ');
        let method = parts.next()?;
        let path = parts.next()?;
        if !matches!(method, "GET" | "POST" | "PUT" | "DELETE" | "HEAD" | "OPTIONS") || !parts.next()?.starts_with("HTTP/1.") {
            return None;
        }
        kind = if headers_complete { Kind::HttpRequest } else { Kind::HttpRequestFragment };
        fields.push(field("method", method));
        fields.push(field("path", path));
        if let Some(host) = header("host") {
            fields.push(field("host", host));
        }
        if let Some(cookie) = header("cookie") {
            fields.push(field("cookie", cookie));
        }
        if !body.is_empty() {
            fields.push(field("body", body));
        }
        label = format!("{method} {path} {note}");
    }
    Some(Event {
        ts_ms,
        proto: "HTTP",
        kind,
        src: src.to_string(),
        dst: dst.to_string(),
        label,
        fields,
        dropped: false,
        hex: String::new(),
        layers: Vec::new(),
    })
}

impl Parser {
    #[cfg(test)]
    pub fn tracked_flows(&self) -> usize {
        self.streams.len()
    }
}

fn is_fragment(event: &Event) -> bool {
    event.kind.is_fragment()
}

fn server_hello_negotiated_tls13(buf: &[u8]) -> bool {
    parse_tls(buf, Vec::new(), "", "", 0).is_some_and(|e| {
        e.fields
            .iter()
            .any(|f| f.name == "tls_version" && f.value == tls_version_name(0x0304))
    })
}

fn assess_tls(buf: &[u8]) -> Verdict {
    let Some(record_version) = u16_at(buf, 1) else {
        return Verdict::NeedMore;
    };
    if !(0x0301..=0x0304).contains(&record_version) {
        return Verdict::Reject;
    }
    let (hs, closed_by_other_record) = handshake_bytes(buf);
    let Some(msg_len) = u24_at(&hs, 1) else {
        return Verdict::NeedMore;
    };
    let complete = |done: bool| if done { Verdict::Complete } else { Verdict::NeedMore };
    match hs[0] {
        1 => complete(hs.len() >= 4 + msg_len),
        11 => complete(certificate_message_complete(&hs)),
        2 if hs.len() < 4 + msg_len => Verdict::NeedMore,
        2 if server_hello_negotiated_tls13(buf) => Verdict::Complete,
        2 => match hs.get(4 + msg_len..).filter(|rest| !rest.is_empty()) {
            None => complete(closed_by_other_record),
            Some(rest) if rest[0] == 11 => complete(certificate_message_complete(rest)),
            Some(_) => Verdict::Complete,
        },
        _ => Verdict::Reject,
    }
}

fn looks_like_http_start(buf: &[u8]) -> bool {
    HTTP_START_TOKENS.iter().any(|token| {
        let token = token.as_bytes();
        buf.starts_with(token) || token.starts_with(buf)
    })
}

fn contains_header_end(buf: &[u8], from: usize) -> bool {
    buf.get(from.saturating_sub(HTTP_HEADER_END.len() - 1)..)
        .is_some_and(|tail| tail.windows(HTTP_HEADER_END.len()).any(|w| w == HTTP_HEADER_END))
}

fn assess_http(buf: &[u8], from: usize) -> Verdict {
    if !looks_like_http_start(buf) {
        Verdict::Reject
    } else if contains_header_end(buf, from) {
        Verdict::Complete
    } else {
        Verdict::NeedMore
    }
}

fn assess(buf: &[u8], from: usize) -> Verdict {
    match buf.first() {
        None => Verdict::NeedMore,
        Some(0x16) => assess_tls(buf),
        Some(_) => assess_http(buf, from),
    }
}

fn server_hello_complete(buf: &[u8]) -> bool {
    let (hs, _) = handshake_bytes(buf);
    hs.first() == Some(&2) && u24_at(&hs, 1).is_some_and(|len| hs.len() >= 4 + len)
}

fn first_handshake_type(buf: &[u8]) -> Option<u8> {
    handshake_bytes(buf).0.first().copied()
}

fn with_reassembled(mut event: Event, segments_used: usize) -> Event {
    if segments_used > 1 {
        event.fields.push(field("reassembled", segments_used));
    }
    event
}

fn completed_event(
    buffered: &Buffered,
    mut base: Vec<Field>,
    srcdst: (&str, &str),
    ts_ms: u64,
    hello_is_new: bool,
) -> Option<Event> {
    let buf = buffered.data;
    let (src, dst) = srcdst;
    let event = if first_handshake_type(buf) == Some(2) && !hello_is_new {
        let names = certificate_in(buf)?;
        let issuer = names.first().cloned().unwrap_or_else(|| "—".to_string());
        let subject = names.get(1).cloned().unwrap_or_else(|| "—".to_string());
        base.push(field("cert_subject", &subject));
        base.push(field("cert_issuer", &issuer));
        base.push(field("tls_stage", "cert"));
        tls_event(format!("Certificate: {subject} ← {issuer}"), Kind::TlsCertificate, base, src, dst, ts_ms)
    } else {
        parse_tls(buf, base.clone(), src, dst, ts_ms).or_else(|| parse_http(buf, base, srcdst, ts_ms, true))?
    };
    Some(with_reassembled(event, buffered.segments_used))
}

fn continuation_kind(buf: &[u8]) -> &'static str {
    if buf.is_empty() {
        "TLS/HTTP"
    } else if buf[0] != 0x16 {
        "HTTP-заголовков"
    } else if server_hello_complete(buf) {
        "Certificate"
    } else {
        match first_handshake_type(buf) {
            Some(1) => "ClientHello",
            Some(2) => "ServerHello",
            Some(11) => "Certificate",
            _ => "TLS",
        }
    }
}

fn continuation_event(kind: &'static str, base: Vec<Field>, key: FlowKey, (src, dst): (&str, &str), ts_ms: u64) -> Event {
    let mut fields = base;
    fields.push(field("continues", kind));
    Event {
        ts_ms,
        proto: "TCP",
        kind: Kind::TcpContinuation,
        src: src.to_string(),
        dst: dst.to_string(),
        label: format!("Продолжение {kind} :{}→:{}", key.1, key.3),
        fields,
        dropped: false,
        hex: String::new(),
        layers: Vec::new(),
    }
}

fn retransmitted_continuation(l4: &[u8], src_ip: Ipv4Addr, dst_ip: Ipv4Addr, ts_ms: u64) -> Option<Event> {
    let sport = u16_at(l4, 0)?;
    let dport = u16_at(l4, 2)?;
    let base = vec![
        field("src_port", sport),
        field("dst_port", dport),
        field("seq", u32_at(l4, 4)?),
        field("ack", u32_at(l4, 8)?),
    ];
    let key = (src_ip, sport, dst_ip, dport);
    let (src, dst) = (src_ip.to_string(), dst_ip.to_string());
    Some(continuation_event("TLS/HTTP", base, key, (&src, &dst), ts_ms))
}

impl Parser {
    pub fn parse(&mut self, frame: &[u8], ts_ms: u64) -> Option<Event> {
        let mut event = self.parse_frame(frame, ts_ms)?;
        event.hex = hex_of(frame);
        event.layers = layers_of(frame);
        if matches!(event.proto, "HTTP" | "TLS") {
            if let Some(last) = event.layers.last_mut().filter(|l| l.name == "Payload") {
                last.name = event.proto;
            }
        }
        Some(event)
    }

    fn parse_frame(&mut self, frame: &[u8], ts_ms: u64) -> Option<Event> {
        let ethertype = u16_at(frame, 12)?;
        let payload = frame.get(14..)?;
        match ethertype {
            0x0806 => parse_arp(payload, ts_ms),
            0x0800 => self.parse_ipv4(payload, frame.get(6..12)?, ts_ms),
            _ => None,
        }
    }

    fn parse_ipv4(&mut self, p: &[u8], src_mac: &[u8], ts_ms: u64) -> Option<Event> {
        let version_ihl = *p.first()?;
        let ihl = (version_ihl & 0x0f) as usize * 4;
        if version_ihl >> 4 != 4 || ihl < 20 {
            return None;
        }
        let total = u16_at(p, 2)? as usize;
        let proto = *p.get(9)?;
        let src_ip = ipv4_at(p, 12)?;
        let dst_ip = ipv4_at(p, 16)?;
        let l4 = p.get(ihl..total.min(p.len()))?;
        let src_mac = mac_string(src_mac);
        let src = host_label(src_ip, &src_mac);
        let dst = host_label(dst_ip, "");
        match proto {
            17 => {
                let sport = u16_at(l4, 0)?;
                let dport = u16_at(l4, 2)?;
                let data = l4.get(8..)?;
                let is_dhcp = matches!(sport, 67 | 68) && matches!(dport, 67 | 68);
                if is_dhcp {
                    parse_dhcp(data, src, dst, ts_ms)
                } else if sport == 53 || dport == 53 {
                    parse_dns(data, src, dst, ts_ms)
                } else {
                    None
                }
            }
            6 => self.parse_tcp(l4, src_ip, dst_ip, ts_ms),
            1 => parse_icmp(l4, src_ip, dst_ip, ts_ms),
            _ => None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn reassemble(
        &mut self,
        key: FlowKey,
        seq: u32,
        data: &[u8],
        single: Option<Event>,
        base: Vec<Field>,
        srcdst: (&str, &str),
        ts_ms: u64,
    ) -> Option<Event> {
        let Some(buffered) = self.streams.push(key, seq, data, ts_ms) else {
            return single;
        };
        let grew = buffered.data.len() > buffered.previous_len;
        let verdict = if grew {
            assess(buffered.data, buffered.previous_len)
        } else {
            Verdict::NeedMore
        };
        let hello_is_new = grew && !buffered.server_hello_emitted && server_hello_complete(buffered.data);
        let single_covers = single.as_ref().is_some_and(|e| !is_fragment(e));
        let produced = if single_covers {
            None
        } else if verdict == Verdict::Complete {
            completed_event(&buffered, base.clone(), srcdst, ts_ms, hello_is_new)
        } else if hello_is_new {
            parse_tls(buffered.data, base.clone(), srcdst.0, srcdst.1, ts_ms)
                .map(|event| with_reassembled(event, buffered.segments_used))
        } else {
            None
        };
        let continuation = (verdict == Verdict::NeedMore && produced.is_none() && single.is_none())
            .then(|| continuation_kind(buffered.data));
        let stop = verdict != Verdict::NeedMore || buffered.full;
        if hello_is_new {
            self.streams.mark_server_hello_emitted(&key);
        }
        if stop {
            self.streams.finish(&key);
        }
        produced
            .or(single)
            .or_else(|| continuation.map(|kind| continuation_event(kind, base, key, srcdst, ts_ms)))
    }

    fn parse_tcp(
        &mut self,
        l4: &[u8],
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        ts_ms: u64,
    ) -> Option<Event> {
        let event = self.parse_tcp_segment(l4, src_ip, dst_ip, ts_ms);
        let attempt = self.observe_tcp_segment(l4, src_ip, dst_ip, ts_ms, event.is_some());
        let Some(attempt) = attempt else {
            return event;
        };
        let mut event = event.or_else(|| retransmitted_continuation(l4, src_ip, dst_ip, ts_ms))?;
        mark_retransmission(&mut event, attempt);
        Some(event)
    }

    fn observe_tcp_segment(
        &mut self,
        l4: &[u8],
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        ts_ms: u64,
        produced_event: bool,
    ) -> Option<u32> {
        let sport = u16_at(l4, 0)?;
        let dport = u16_at(l4, 2)?;
        let seq = u32_at(l4, 4)?;
        let data_offset = (*l4.get(12)? >> 4) as usize * 4;
        let flags = *l4.get(13)?;
        let payload_len = l4.len().saturating_sub(data_offset);
        self.retransmissions
            .observe((src_ip, sport, dst_ip, dport), seq, flags, payload_len, ts_ms, produced_event)
    }

    fn parse_tcp_segment(
        &mut self,
        l4: &[u8],
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        ts_ms: u64,
    ) -> Option<Event> {
        let sport = u16_at(l4, 0)?;
        let dport = u16_at(l4, 2)?;
        let seq = u32_at(l4, 4)?;
        let ack = u32_at(l4, 8)?;
        let data_offset = (*l4.get(12)? >> 4) as usize * 4;
        let flags = *l4.get(13)?;
        let window = u16_at(l4, 14)?;
        let payload_len = l4.len().saturating_sub(data_offset);
        let syn = flags & 0x02 != 0;
        let fin = flags & 0x01 != 0;
        let rst = flags & 0x04 != 0;
        let ack_flag = flags & 0x10 != 0;
        let key = (src_ip, sport, dst_ip, dport);
        let reverse = (dst_ip, dport, src_ip, sport);
        let handshake_ack = !syn && !fin && !rst && ack_flag && payload_len == 0 && self.awaiting_final_ack.remove(&key);
        if syn {
            self.streams.open(key, seq, ts_ms);
            if payload_len > 0 {
                self.streams.finish(&key);
            }
        }
        if rst {
            self.streams.finish(&key);
            self.streams.finish(&reverse);
        }
        if syn && ack_flag {
            if self.awaiting_final_ack.len() > 1024 {
                self.awaiting_final_ack.clear();
            }
            self.awaiting_final_ack.insert(reverse);
        }
        if payload_len > 0 && !syn && !rst {
            let data = l4.get(data_offset..)?;
            let base = vec![
                field("src_port", sport),
                field("dst_port", dport),
                field("seq", seq),
                field("ack", ack),
            ];
            let (src, dst) = (src_ip.to_string(), dst_ip.to_string());
            let headers_complete = contains_header_end(data, 0);
            let single = parse_tls(data, base.clone(), &src, &dst, ts_ms)
                .or_else(|| parse_http(data, base.clone(), (&src, &dst), ts_ms, headers_complete));
            let event = self.reassemble(key, seq, data, single, base, (&src, &dst), ts_ms);
            if fin {
                self.streams.finish(&key);
            }
            return event;
        }
        if fin {
            self.streams.finish(&key);
        }
        if !(syn || fin || rst || handshake_ack) {
            return None;
        }
        let names: Vec<&str> = [
            (syn, "SYN"),
            (fin, "FIN"),
            (rst, "RST"),
            (flags & 0x08 != 0, "PSH"),
            (ack_flag, "ACK"),
        ]
        .iter()
        .filter(|(on, _)| *on)
        .map(|(_, n)| *n)
        .collect();
        let flag_text = names.join("+");
        let kind = if syn && ack_flag && !fin && !rst {
            Kind::TcpSynAck
        } else if syn {
            Kind::TcpSyn
        } else if fin {
            Kind::TcpFin
        } else if rst {
            Kind::TcpRst
        } else {
            Kind::TcpHandshakeAck
        };
        let mut fields = vec![
            field("flags", &flag_text),
            field("src_port", sport),
            field("dst_port", dport),
            field("seq", seq),
            field("ack", ack),
            field("window", window),
        ];
        if syn && data_offset > 20 {
            fields.push(field(
                "options",
                tcp_options(l4.get(20..data_offset).unwrap_or(&[])),
            ));
        }
        Some(Event {
            ts_ms,
            proto: "TCP",
            kind,
            src: src_ip.to_string(),
            dst: dst_ip.to_string(),
            label: format!("{flag_text} :{sport}→:{dport}"),
            fields,
            dropped: false,
        hex: String::new(),
        layers: Vec::new(),
        })
    }
}

#[cfg(test)]
mod fuzz_tests {
    use super::*;
    use crate::demo::scenario;

    struct XorShift(u64);

    impl XorShift {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    #[test]
    fn req_parse_fuzz_001_no_panic_on_arbitrary_bytes() {
        let mut rng = XorShift(0x9e3779b97f4a7c15);
        let mut parser = Parser::default();
        for _ in 0..100_000 {
            let len = (rng.next() % 1600) as usize;
            let frame: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
            parser.parse(&frame, 0);
        }
        let samples: Vec<Vec<u8>> = [false, true]
            .into_iter()
            .flat_map(|mitm| scenario(mitm).into_iter().map(|(_, frame)| frame))
            .collect();
        for sample in &samples {
            for cut in 0..=sample.len() {
                parser.parse(&sample[..cut], 0);
                }
            for _ in 0..(120_000 / samples.len() + 1) {
                let mut mutated = sample.clone();
                let flips = 1 + rng.next() % 4;
                for _ in 0..flips {
                    let at = (rng.next() % mutated.len().max(1) as u64) as usize;
                    if let Some(byte) = mutated.get_mut(at) {
                        *byte ^= 1 << (rng.next() % 8);
                    }
                }
                if rng.next() % 4 == 0 {
                    let keep = (rng.next() % (mutated.len() as u64 + 1)) as usize;
                    mutated.truncate(keep);
                }
                parser.parse(&mutated, 0);
                }
        }
    }
}
