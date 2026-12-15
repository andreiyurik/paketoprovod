pub(crate) const CLIENT_MAC: [u8; 6] = [0xde, 0xad, 0xbe, 0xef, 0x00, 0x01];
pub(crate) const ROUTER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x77, 0x00, 0x01];
const BROADCAST_MAC: [u8; 6] = [0xff; 6];
const ROUTER_IP: [u8; 4] = [10, 77, 0, 1];
pub(crate) const CLIENT_IP: [u8; 4] = [10, 77, 0, 101];
pub(crate) const SERVER_IP: [u8; 4] = [93, 184, 216, 34];
const NEIGHBOR_MAC: [u8; 6] = [0xca, 0xfe, 0x00, 0x00, 0x00, 0x02];
const NEIGHBOR_IP: [u8; 4] = [10, 77, 0, 150];
const NO_IP: [u8; 4] = [0, 0, 0, 0];
const BROADCAST_IP: [u8; 4] = [255; 4];

pub(crate) fn ethernet(dst: [u8; 6], src: [u8; 6], ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::new();
    f.extend_from_slice(&dst);
    f.extend_from_slice(&src);
    f.extend_from_slice(&ethertype.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

pub(crate) fn ipv4(src: [u8; 4], dst: [u8; 4], proto: u8, payload: &[u8]) -> Vec<u8> {
    let total = (20 + payload.len()) as u16;
    let mut p = vec![0x45, 0];
    p.extend_from_slice(&total.to_be_bytes());
    p.extend_from_slice(&[0, 0, 0, 0, 64, proto, 0, 0]);
    p.extend_from_slice(&src);
    p.extend_from_slice(&dst);
    p.extend_from_slice(payload);
    p
}

fn udp(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&sport.to_be_bytes());
    p.extend_from_slice(&dport.to_be_bytes());
    p.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    p.extend_from_slice(&[0, 0]);
    p.extend_from_slice(payload);
    p
}

pub(crate) fn tcp(sport: u16, dport: u16, seq: u32, ack: u32, flags: u8, options: &[u8]) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&sport.to_be_bytes());
    p.extend_from_slice(&dport.to_be_bytes());
    p.extend_from_slice(&seq.to_be_bytes());
    p.extend_from_slice(&ack.to_be_bytes());
    p.push(((20 + options.len()) as u8 / 4) << 4);
    p.push(flags);
    p.extend_from_slice(&64240u16.to_be_bytes());
    p.extend_from_slice(&[0, 0, 0, 0]);
    p.extend_from_slice(options);
    p
}

fn arp(op: u16, sha: [u8; 6], spa: [u8; 4], tha: [u8; 6], tpa: [u8; 4]) -> Vec<u8> {
    let mut p = vec![0, 1, 8, 0, 6, 4];
    p.extend_from_slice(&op.to_be_bytes());
    p.extend_from_slice(&sha);
    p.extend_from_slice(&spa);
    p.extend_from_slice(&tha);
    p.extend_from_slice(&tpa);
    p
}

fn dhcp(op: u8, yiaddr: [u8; 4], options: &[(u8, &[u8])]) -> Vec<u8> {
    let mut d = vec![op, 1, 6, 0];
    d.extend_from_slice(&0x3903f326u32.to_be_bytes());
    d.extend_from_slice(&[0; 8]);
    d.extend_from_slice(&yiaddr);
    d.extend_from_slice(&[0; 8]);
    d.extend_from_slice(&CLIENT_MAC);
    d.extend_from_slice(&[0; 10]);
    d.extend_from_slice(&[0; 192]);
    d.extend_from_slice(&[99, 130, 83, 99]);
    for (code, value) in options {
        d.push(*code);
        d.push(value.len() as u8);
        d.extend_from_slice(value);
    }
    d.push(255);
    d
}

fn icmp_echo(kind: u8, id: u16, seq: u16) -> Vec<u8> {
    let mut p = vec![kind, 0, 0, 0];
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(&seq.to_be_bytes());
    p.extend_from_slice(&[0x61; 32]);
    p
}

fn dns_name(name: &str) -> Vec<u8> {
    let mut n = Vec::new();
    for label in name.split('.') {
        n.push(label.len() as u8);
        n.extend_from_slice(label.as_bytes());
    }
    n.push(0);
    n
}

fn dns_query(id: u16, name: &str) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&id.to_be_bytes());
    d.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    d.extend_from_slice(&dns_name(name));
    d.extend_from_slice(&[0, 1, 0, 1]);
    d
}

fn dns_response(id: u16, name: &str, address: [u8; 4]) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&id.to_be_bytes());
    d.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
    d.extend_from_slice(&dns_name(name));
    d.extend_from_slice(&[0, 1, 0, 1]);
    d.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
    d.extend_from_slice(&address);
    d
}

fn client_to_router_udp(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    dst_mac: [u8; 6],
    sport: u16,
    dport: u16,
    payload: &[u8],
) -> Vec<u8> {
    ethernet(
        dst_mac,
        CLIENT_MAC,
        0x0800,
        &ipv4(src_ip, dst_ip, 17, &udp(sport, dport, payload)),
    )
}

fn router_to_client_udp(sport: u16, dport: u16, dst_ip: [u8; 4], payload: &[u8]) -> Vec<u8> {
    ethernet(
        CLIENT_MAC,
        ROUTER_MAC,
        0x0800,
        &ipv4(ROUTER_IP, dst_ip, 17, &udp(sport, dport, payload)),
    )
}

const DHCP_LEASE_OPTIONS_TTL: [u8; 4] = 3600u32.to_be_bytes();

pub(crate) fn client_hello(sni: &str) -> Vec<u8> {
    client_hello_after(sni, &[])
}

pub(crate) fn post_quantum_key_share() -> Vec<u8> {
    let share: Vec<u8> = (0..1500usize)
        .map(|i| (i as u8).wrapping_mul(131).wrapping_add(17).rotate_left((i % 5) as u32))
        .collect();
    let mut body = ((share.len() + 4) as u16).to_be_bytes().to_vec();
    body.extend_from_slice(&0x11ecu16.to_be_bytes());
    body.extend_from_slice(&(share.len() as u16).to_be_bytes());
    body.extend_from_slice(&share);
    let mut ext = 51u16.to_be_bytes().to_vec();
    ext.extend_from_slice(&(body.len() as u16).to_be_bytes());
    ext.extend_from_slice(&body);
    ext
}

pub(crate) fn client_hello_after(sni: &str, leading_extensions: &[u8]) -> Vec<u8> {
    let mut ext = leading_extensions.to_vec();
    let name = sni.as_bytes();
    let mut sni_body = Vec::new();
    sni_body.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
    sni_body.push(0);
    sni_body.extend_from_slice(&(name.len() as u16).to_be_bytes());
    sni_body.extend_from_slice(name);
    ext.extend_from_slice(&0u16.to_be_bytes());
    ext.extend_from_slice(&(sni_body.len() as u16).to_be_bytes());
    ext.extend_from_slice(&sni_body);
    let alpn = [0, 12, 2, b'h', b'2', 8, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1'];
    ext.extend_from_slice(&16u16.to_be_bytes());
    ext.extend_from_slice(&(alpn.len() as u16).to_be_bytes());
    ext.extend_from_slice(&alpn);
    let versions = [4, 0x03, 0x04, 0x03, 0x03];
    ext.extend_from_slice(&43u16.to_be_bytes());
    ext.extend_from_slice(&(versions.len() as u16).to_be_bytes());
    ext.extend_from_slice(&versions);
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0x42; 32]);
    body.push(0);
    body.extend_from_slice(&6u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x02, 0x13, 0x01, 0xc0, 0x2f]);
    body.extend_from_slice(&[1, 0]);
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);
    tls_record(0x16, &handshake(1, &body))
}

fn server_hello() -> Vec<u8> {
    let mut ext = Vec::new();
    ext.extend_from_slice(&43u16.to_be_bytes());
    ext.extend_from_slice(&2u16.to_be_bytes());
    ext.extend_from_slice(&[0x03, 0x04]);
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0x77; 32]);
    body.push(0);
    body.extend_from_slice(&[0x13, 0x02]);
    body.push(0);
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);
    tls_record(0x16, &handshake(2, &body))
}

pub(crate) fn handshake(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![kind, 0, (body.len() >> 8) as u8, body.len() as u8];
    out.extend_from_slice(body);
    out
}

pub(crate) fn tls_record(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![kind, 0x03, 0x03];
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn encrypted_blob(len: usize, seed: u8) -> Vec<u8> {
    let bytes: Vec<u8> = (0..len)
        .map(|i| (i as u8).wrapping_mul(167).wrapping_add(seed).rotate_left((i % 7) as u32))
        .collect();
    tls_record(0x17, &bytes)
}

pub fn scenario(mitm: bool) -> Vec<(u64, Vec<u8>)> {
    let tcp_syn_options = [2, 4, 0x05, 0xb4, 4, 2, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0, 1, 3, 3, 7];
    let tcp_synack_options = [2, 4, 0x05, 0xb4, 4, 2, 1, 1, 1, 3, 3, 7];
    let client_tcp = |seq, ack, flags, options: &[u8]| {
        ethernet(
            ROUTER_MAC,
            CLIENT_MAC,
            0x0800,
            &ipv4(CLIENT_IP, SERVER_IP, 6, &tcp(51514, 443, seq, ack, flags, options)),
        )
    };
    let server_tcp = |seq, ack, flags, options: &[u8]| {
        ethernet(
            CLIENT_MAC,
            ROUTER_MAC,
            0x0800,
            &ipv4(SERVER_IP, CLIENT_IP, 6, &tcp(443, 51514, seq, ack, flags, options)),
        )
    };
    let client_data = |seq, ack, payload: &[u8]| {
        let mut segment = tcp(51514, 443, seq, ack, 0x18, &[]);
        segment.extend_from_slice(payload);
        ethernet(ROUTER_MAC, CLIENT_MAC, 0x0800, &ipv4(CLIENT_IP, SERVER_IP, 6, &segment))
    };
    let server_data = |seq, ack, payload: &[u8]| {
        let mut segment = tcp(443, 51514, seq, ack, 0x18, &[]);
        segment.extend_from_slice(payload);
        ethernet(CLIENT_MAC, ROUTER_MAC, 0x0800, &ipv4(SERVER_IP, CLIENT_IP, 6, &segment))
    };
    let web_tcp = |outbound: bool, seq, ack, flags, options: &[u8]| {
        if outbound {
            ethernet(ROUTER_MAC, CLIENT_MAC, 0x0800, &ipv4(CLIENT_IP, SERVER_IP, 6, &tcp(51600, 80, seq, ack, flags, options)))
        } else {
            ethernet(CLIENT_MAC, ROUTER_MAC, 0x0800, &ipv4(SERVER_IP, CLIENT_IP, 6, &tcp(80, 51600, seq, ack, flags, options)))
        }
    };
    let web_data = |outbound: bool, seq, ack, payload: &[u8]| {
        let mut segment = tcp(if outbound { 51600 } else { 80 }, if outbound { 80 } else { 51600 }, seq, ack, 0x18, &[]);
        segment.extend_from_slice(payload);
        if outbound {
            ethernet(ROUTER_MAC, CLIENT_MAC, 0x0800, &ipv4(CLIENT_IP, SERVER_IP, 6, &segment))
        } else {
            ethernet(CLIENT_MAC, ROUTER_MAC, 0x0800, &ipv4(SERVER_IP, CLIENT_IP, 6, &segment))
        }
    };
    let login_body = "user=anna&password=qwerty123";
    let login_request = format!(
        "POST /login HTTP/1.1\r\nHost: school-portal.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{}",
        login_body.len(),
        login_body
    );
    let login_response = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<h1>Welcome, anna</h1>".to_string();
    let lease_options = |kind: u8| -> Vec<(u8, Vec<u8>)> {
        vec![
            (53, vec![kind]),
            (54, ROUTER_IP.to_vec()),
            (1, vec![255, 255, 255, 0]),
            (3, ROUTER_IP.to_vec()),
            (6, ROUTER_IP.to_vec()),
            (51, DHCP_LEASE_OPTIONS_TTL.to_vec()),
        ]
    };
    let dhcp_reply = |kind: u8| {
        let owned = lease_options(kind);
        let borrowed: Vec<(u8, &[u8])> = owned.iter().map(|(c, v)| (*c, v.as_slice())).collect();
        router_to_client_udp(67, 68, CLIENT_IP, &dhcp(2, CLIENT_IP, &borrowed))
    };
    let arp_request = |target_ip: [u8; 4]| {
        ethernet(BROADCAST_MAC, CLIENT_MAC, 0x0806, &arp(1, CLIENT_MAC, CLIENT_IP, [0; 6], target_ip))
    };
    let arp_reply = |mac: [u8; 6], ip: [u8; 4]| {
        ethernet(CLIENT_MAC, mac, 0x0806, &arp(2, mac, ip, CLIENT_MAC, CLIENT_IP))
    };
    let ping_out = |dst_mac: [u8; 6], dst_ip: [u8; 4], id: u16| {
        ethernet(
            dst_mac,
            CLIENT_MAC,
            0x0800,
            &ipv4(CLIENT_IP, dst_ip, 1, &icmp_echo(8, id, 1)),
        )
    };
    let ping_back = |src_mac: [u8; 6], src_ip: [u8; 4], id: u16| {
        ethernet(
            CLIENT_MAC,
            src_mac,
            0x0800,
            &ipv4(src_ip, CLIENT_IP, 1, &icmp_echo(0, id, 1)),
        )
    };
    let mut frames = vec![
        (
            600,
            ethernet(BROADCAST_MAC, CLIENT_MAC, 0x0806, &arp(1, CLIENT_MAC, NO_IP, [0; 6], CLIENT_IP)),
        ),
        (
            700,
            client_to_router_udp(
                NO_IP,
                BROADCAST_IP,
                BROADCAST_MAC,
                68,
                67,
                &dhcp(1, NO_IP, &[(53, &[1]), (12, b"lab-phone"), (55, &[1, 3, 6, 15, 26, 28, 51, 58, 59])]),
            ),
        ),
        (500, dhcp_reply(2)),
        (
            500,
            client_to_router_udp(
                NO_IP,
                BROADCAST_IP,
                BROADCAST_MAC,
                68,
                67,
                &dhcp(1, NO_IP, &[(53, &[3]), (50, &CLIENT_IP), (54, &ROUTER_IP), (12, b"lab-phone")]),
            ),
        ),
        (400, dhcp_reply(5)),
        (
            800,
            ethernet(BROADCAST_MAC, CLIENT_MAC, 0x0806, &arp(1, CLIENT_MAC, CLIENT_IP, [0; 6], CLIENT_IP)),
        ),
        (900, arp_request(ROUTER_IP)),
        (200, arp_reply(ROUTER_MAC, ROUTER_IP)),
        (700, ping_out(ROUTER_MAC, SERVER_IP, 0x0101)),
        (300, ping_back(ROUTER_MAC, SERVER_IP, 0x0101)),
        (900, arp_request(NEIGHBOR_IP)),
        (200, arp_reply(NEIGHBOR_MAC, NEIGHBOR_IP)),
        (700, ping_out(NEIGHBOR_MAC, NEIGHBOR_IP, 0x0202)),
        (100, ping_back(NEIGHBOR_MAC, NEIGHBOR_IP, 0x0202)),
        (
            900,
            client_to_router_udp(CLIENT_IP, ROUTER_IP, ROUTER_MAC, 40000, 53, &dns_query(0x1a2b, "example.org")),
        ),
        (
            300,
            router_to_client_udp(53, 40000, CLIENT_IP, &dns_response(0x1a2b, "example.org", SERVER_IP)),
        ),
        (700, client_tcp(1000, 0, 0x02, &tcp_syn_options)),
        (250, server_tcp(5000, 1001, 0x12, &tcp_synack_options)),
        (250, client_tcp(1001, 5001, 0x10, &[])),
        (400, client_data(1001, 5001, &client_hello("example.org"))),
        (250, server_data(5001, 1001 + 250, &server_hello())),
        (300, client_data(1251, 5100, &encrypted_blob(96, 3))),
        (300, server_data(5100, 1347, &encrypted_blob(1200, 9))),
        (2500, client_tcp(1347, 6300, 0x11, &[])),
        (250, server_tcp(6300, 1348, 0x11, &[])),
        (1500, web_tcp(true, 2000, 0, 0x02, &tcp_syn_options)),
        (250, web_tcp(false, 7000, 2001, 0x12, &tcp_synack_options)),
        (250, web_tcp(true, 2001, 7001, 0x10, &[])),
        (500, web_data(true, 2001, 7001, login_request.as_bytes())),
        (300, web_data(false, 7001, 2001 + login_request.len() as u32, login_response.as_bytes())),
        (1500, web_tcp(true, 2001 + login_request.len() as u32, 7001 + login_response.len() as u32, 0x11, &[])),
        (250, web_tcp(false, 7001 + login_response.len() as u32, 2002 + login_request.len() as u32, 0x11, &[])),
    ];
    frames.extend(bank_session(mitm));
    frames.extend(split_handshake_session(mitm));
    frames
}

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match content.len() {
        n if n < 0x80 => out.push(n as u8),
        n if n < 0x100 => out.extend_from_slice(&[0x81, n as u8]),
        n => out.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend_from_slice(content);
    out
}

fn der_name(common_name: &str) -> Vec<u8> {
    let mut ava = der(0x06, &[0x55, 0x04, 0x03]);
    ava.extend(der(0x0c, common_name.as_bytes()));
    der(0x30, &der(0x31, &der(0x30, &ava)))
}

pub(crate) fn certificate(subject: &str, issuer: &str) -> Vec<u8> {
    let sig_alg = der(0x30, &[0x06, 0x01, 0x2a, 0x05, 0x00]);
    let mut tbs = der(0xa0, &[0x02, 0x01, 0x02]);
    tbs.extend(der(0x02, &[0x01]));
    tbs.extend(sig_alg.clone());
    tbs.extend(der_name(issuer));
    let mut validity = der(0x17, b"260101000000Z");
    validity.extend(der(0x17, b"360101000000Z"));
    tbs.extend(der(0x30, &validity));
    tbs.extend(der_name(subject));
    let mut cert_body = der(0x30, &tbs);
    cert_body.extend(sig_alg);
    cert_body.extend(der(0x03, &[0x00, 0x00]));
    let cert = der(0x30, &cert_body);
    let mut list = vec![0, (cert.len() >> 8) as u8, cert.len() as u8];
    list.extend_from_slice(&cert);
    let mut body = vec![0, (list.len() >> 8) as u8, list.len() as u8];
    body.extend_from_slice(&list);
    tls_record(0x16, &handshake(11, &body))
}

pub(crate) fn server_hello_tls12() -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0x55; 32]);
    body.push(0);
    body.extend_from_slice(&[0xc0, 0x2f]);
    body.push(0);
    tls_record(0x16, &handshake(2, &body))
}

fn bank_session(mitm: bool) -> Vec<(u64, Vec<u8>)> {
    let issuer = if mitm { "Paketoprovod Lab CA" } else { "Trusted Root CA" };
    let out = |seq, ack, flags, payload: &[u8]| {
        let mut segment = tcp(51700, 443, seq, ack, flags, &[]);
        segment.extend_from_slice(payload);
        ethernet(ROUTER_MAC, CLIENT_MAC, 0x0800, &ipv4(CLIENT_IP, SERVER_IP, 6, &segment))
    };
    let back = |seq, ack, flags, payload: &[u8]| {
        let mut segment = tcp(443, 51700, seq, ack, flags, &[]);
        segment.extend_from_slice(payload);
        ethernet(CLIENT_MAC, ROUTER_MAC, 0x0800, &ipv4(SERVER_IP, CLIENT_IP, 6, &segment))
    };
    let hello = client_hello("bank.test");
    let server = server_hello_tls12();
    let cert = certificate("bank.test", issuer);
    let (h, s, c) = (hello.len() as u32, server.len() as u32, cert.len() as u32);
    vec![
        (1500, out(3000, 0, 0x02, &[])),
        (250, back(9000, 3001, 0x12, &[])),
        (250, out(3001, 9001, 0x10, &[])),
        (400, out(3001, 9001, 0x18, &hello)),
        (250, back(9001, 3001 + h, 0x18, &server)),
        (150, back(9001 + s, 3001 + h, 0x18, &cert)),
        (2000, out(3001 + h, 9001 + s + c, 0x11, &[])),
        (250, back(9001 + s + c, 3002 + h, 0x11, &[])),
    ]
}

fn split_handshake_session(mitm: bool) -> Vec<(u64, Vec<u8>)> {
    let issuer = if mitm { "Paketoprovod Lab CA" } else { "Trusted Root CA" };
    let out = |seq, ack, flags, payload: &[u8]| {
        let mut segment = tcp(51800, 443, seq, ack, flags, &[]);
        segment.extend_from_slice(payload);
        ethernet(ROUTER_MAC, CLIENT_MAC, 0x0800, &ipv4(CLIENT_IP, SERVER_IP, 6, &segment))
    };
    let back = |seq, ack, flags, payload: &[u8]| {
        let mut segment = tcp(443, 51800, seq, ack, flags, &[]);
        segment.extend_from_slice(payload);
        ethernet(CLIENT_MAC, ROUTER_MAC, 0x0800, &ipv4(SERVER_IP, CLIENT_IP, 6, &segment))
    };
    let hello = client_hello_after("news.test", &post_quantum_key_share());
    let (hello_head, hello_tail) = hello.split_at(1400);
    let mut flight = server_hello_tls12();
    let server_hello_len = flight.len();
    flight.extend(certificate("news.test", issuer));
    let first_cut = server_hello_len + 20;
    let second_cut = first_cut + 60;
    let (first, rest) = flight.split_at(first_cut);
    let (second, third) = rest.split_at(second_cut - first_cut);
    let (h, h1) = (hello.len() as u32, hello_head.len() as u32);
    let (f1, f2, f3) = (first.len() as u32, second.len() as u32, third.len() as u32);
    vec![
        (1500, out(4000, 0, 0x02, &[])),
        (250, back(9500, 4001, 0x12, &[])),
        (250, out(4001, 9501, 0x10, &[])),
        (400, out(4001, 9501, 0x18, hello_head)),
        (30, out(4001 + h1, 9501, 0x18, hello_tail)),
        (250, back(9501, 4001 + h, 0x18, first)),
        (30, back(9501 + f1, 4001 + h, 0x18, second)),
        (30, back(9501 + f1 + f2, 4001 + h, 0x18, third)),
        (2000, out(4001 + h, 9501 + f1 + f2 + f3, 0x11, &[])),
        (250, back(9501 + f1 + f2 + f3, 4002 + h, 0x11, &[])),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kind::Kind;
    use crate::parse::{Event, Parser};

    fn all_events() -> Vec<Event> {
        let mut parser = Parser::default();
        scenario(false)
            .iter()
            .filter_map(|(_, frame)| parser.parse(frame, 0))
            .collect()
    }

    fn find<'a>(events: &'a [Event], text: &str) -> &'a Event {
        events
            .iter()
            .find(|e| e.label.contains(text))
            .unwrap_or_else(|| panic!("no event containing {text}"))
    }

    fn field<'a>(event: &'a Event, name: &str) -> Option<&'a str> {
        event
            .fields
            .iter()
            .find(|f| f.name == name)
            .map(|f| f.value.as_str())
    }

    fn layer_field<'a>(event: &'a Event, layer: &str, name: &str) -> Option<&'a str> {
        event
            .layers
            .iter()
            .find(|l| l.name == layer)?
            .fields
            .iter()
            .find(|f| f.name == name)
            .map(|f| f.value.as_str())
    }

    #[test]
    fn req_demo_001_scenario_parses_into_expected_protocol_sequence() {
        let labels: Vec<String> = all_events()
            .iter()
            .map(|e| format!("{} {}", e.proto, e.label))
            .collect();
        assert_eq!(
            labels,
            vec![
                "ARP ARP probe: is 10.77.0.101 taken?",
                "DHCP DHCP DISCOVER",
                "DHCP DHCP OFFER: 10.77.0.101",
                "DHCP DHCP REQUEST",
                "DHCP DHCP ACK: 10.77.0.101",
                "ARP ARP announce: 10.77.0.101 is at de:ad:be:ef:00:01",
                "ARP Who has 10.77.0.1? Tell 10.77.0.101",
                "ARP 10.77.0.1 is at 02:00:00:77:00:01",
                "ICMP Echo request (ping) → 93.184.216.34",
                "ICMP Echo reply от 93.184.216.34",
                "ARP Who has 10.77.0.150? Tell 10.77.0.101",
                "ARP 10.77.0.150 is at ca:fe:00:00:00:02",
                "ICMP Echo request (ping) → 10.77.0.150",
                "ICMP Echo reply от 10.77.0.150",
                "DNS example.org A?",
                "DNS example.org → A 93.184.216.34",
                "TCP SYN :51514→:443",
                "TCP SYN+ACK :443→:51514",
                "TCP ACK :51514→:443",
                "TLS ClientHello → example.org",
                "TLS ServerHello (TLS 1.3)",
                "TLS Application Data 🔒 96 Б",
                "TLS Application Data 🔒 1200 Б",
                "TCP FIN+ACK :51514→:443",
                "TCP FIN+ACK :443→:51514",
                "TCP SYN :51600→:80",
                "TCP SYN+ACK :80→:51600",
                "TCP ACK :51600→:80",
                "HTTP POST /login (открытым текстом)",
                "HTTP 200 OK (открытым текстом)",
                "TCP FIN+ACK :51600→:80",
                "TCP FIN+ACK :80→:51600",
                "TCP SYN :51700→:443",
                "TCP SYN+ACK :443→:51700",
                "TCP ACK :51700→:443",
                "TLS ClientHello → bank.test",
                "TLS ServerHello (TLS 1.2)",
                "TLS Certificate: bank.test ← Trusted Root CA",
                "TCP FIN+ACK :51700→:443",
                "TCP FIN+ACK :443→:51700",
                "TCP SYN :51800→:443",
                "TCP SYN+ACK :443→:51800",
                "TCP ACK :51800→:443",
                "TLS Начало ClientHello: продолжение в следующем сегменте",
                "TLS ClientHello → news.test",
                "TLS ServerHello (TLS 1.2)",
                "TCP Продолжение Certificate :443→:51800",
                "TLS Certificate: news.test ← Trusted Root CA",
                "TCP FIN+ACK :51800→:443",
                "TCP FIN+ACK :443→:51800",
            ]
        );
    }

    #[test]
    fn req_demo_002_discover_uses_mac_as_source_and_exposes_fingerprint() {
        let events = all_events();
        let event = find(&events, "DHCP DISCOVER");
        assert_eq!(event.src, "de:ad:be:ef:00:01");
        assert_eq!(event.dst, "broadcast");
        assert_eq!(field(event, "option55_fingerprint"), Some("1,3,6,15,26,28,51,58,59"));
    }

    #[test]
    fn req_demo_003_syn_exposes_window_scaling_options() {
        let events = all_events();
        let event = find(&events, "SYN :51514");
        assert_eq!(field(event, "options"), Some("MSS=1460 SACK TS WScale=7"));
    }

    #[test]
    fn req_demo_004_truncated_frames_do_not_panic() {
        let mut parser = Parser::default();
        for (_, frame) in scenario(false) {
            for cut in 0..frame.len() {
                let _ = parser.parse(&frame[..cut], 0);
            }
        }
    }

    #[test]
    fn req_gw_001_dhcp_ack_carries_gateway_dns_and_lease() {
        let events = all_events();
        let ack = find(&events, "DHCP ACK");
        assert_eq!(field(ack, "router"), Some("10.77.0.1"));
        assert_eq!(field(ack, "dns_servers"), Some("10.77.0.1"));
        assert_eq!(field(ack, "subnet_mask"), Some("255.255.255.0"));
        assert_eq!(field(ack, "lease_time"), Some("3600 с"));
    }

    #[test]
    fn req_gw_002_ping_to_internet_is_addressed_to_gateway_mac() {
        let events = all_events();
        let ping = find(&events, "→ 93.184.216.34");
        assert_eq!(layer_field(ping, "IPv4", "dst_ip"), Some("93.184.216.34"));
        assert_eq!(layer_field(ping, "Ethernet", "dst_mac"), Some("02:00:00:77:00:01"));
    }

    #[test]
    fn req_gw_003_ping_to_neighbor_is_addressed_to_neighbor_mac() {
        let events = all_events();
        let ping = find(&events, "→ 10.77.0.150");
        assert_eq!(layer_field(ping, "IPv4", "dst_ip"), Some("10.77.0.150"));
        assert_eq!(layer_field(ping, "Ethernet", "dst_mac"), Some("ca:fe:00:00:00:02"));
    }

    fn expected_kind(event: &Event) -> Kind {
        let label = event.label.as_str();
        match event.proto {
            "ARP" if label.starts_with("ARP probe") => Kind::ArpProbe,
            "ARP" if label.starts_with("ARP announce") => Kind::ArpAnnounce,
            "ARP" if label.starts_with("Who has") => Kind::ArpRequest,
            "ARP" => Kind::ArpReply,
            "DHCP" if label.starts_with("DHCP DISCOVER") => Kind::DhcpDiscover,
            "DHCP" if label.starts_with("DHCP OFFER") => Kind::DhcpOffer,
            "DHCP" if label.starts_with("DHCP REQUEST") => Kind::DhcpRequest,
            "DHCP" if label.starts_with("DHCP ACK") => Kind::DhcpAck,
            "DNS" if label.ends_with('?') => Kind::DnsQuery,
            "DNS" => Kind::DnsAnswer,
            "ICMP" if label.starts_with("Echo request") => Kind::IcmpEchoRequest,
            "ICMP" => Kind::IcmpEchoReply,
            "TCP" if label.starts_with("Продолжение") => Kind::TcpContinuation,
            "TCP" if label.starts_with("SYN+ACK") => Kind::TcpSynAck,
            "TCP" if label.starts_with("SYN") => Kind::TcpSyn,
            "TCP" if label.starts_with("FIN") => Kind::TcpFin,
            "TCP" if label.starts_with("RST") => Kind::TcpRst,
            "TCP" => Kind::TcpHandshakeAck,
            "HTTP" if label.starts_with("HTTP/") || label.starts_with(char::is_numeric) => Kind::HttpResponse,
            "HTTP" => Kind::HttpRequest,
            "TLS" if label.starts_with("Начало ClientHello") => Kind::TlsClientHelloFragment,
            "TLS" if label.starts_with("Начало ServerHello") => Kind::TlsServerHelloFragment,
            "TLS" if label.starts_with("Начало Certificate") => Kind::TlsCertificateFragment,
            "TLS" if label.starts_with("ClientHello") => Kind::TlsClientHello,
            "TLS" if label.starts_with("ServerHello") => Kind::TlsServerHello,
            "TLS" if label.starts_with("Certificate") => Kind::TlsCertificate,
            "TLS" if label.starts_with("Application Data") => Kind::TlsApplicationData,
            "TLS" => Kind::TlsAlert,
            other => panic!("unexpected proto {other}"),
        }
    }

    fn scenario_events(mitm: bool) -> Vec<Event> {
        let mut parser = Parser::default();
        scenario(mitm)
            .iter()
            .filter_map(|(_, frame)| parser.parse(frame, 0))
            .collect()
    }

    #[test]
    fn req_kind_003_every_demo_event_gets_the_expected_kind() {
        for mitm in [false, true] {
            for event in scenario_events(mitm) {
                assert_eq!(event.kind, expected_kind(&event), "{} {}", event.proto, event.label);
            }
        }
    }

    #[test]
    fn req_kind_004_demo_exercises_every_sample_kind_without_other_kinds() {
        let seen: std::collections::HashSet<Kind> = [false, true]
            .into_iter()
            .flat_map(scenario_events)
            .map(|e| e.kind)
            .collect();
        for kind in [
            Kind::ArpRequest,
            Kind::ArpReply,
            Kind::ArpProbe,
            Kind::ArpAnnounce,
            Kind::DhcpDiscover,
            Kind::DhcpOffer,
            Kind::DhcpRequest,
            Kind::DhcpAck,
            Kind::DnsQuery,
            Kind::DnsAnswer,
            Kind::IcmpEchoRequest,
            Kind::IcmpEchoReply,
            Kind::TcpSyn,
            Kind::TcpSynAck,
            Kind::TcpHandshakeAck,
            Kind::TcpFin,
            Kind::TcpContinuation,
            Kind::HttpRequest,
            Kind::HttpResponse,
            Kind::TlsClientHello,
            Kind::TlsClientHelloFragment,
            Kind::TlsServerHello,
            Kind::TlsCertificate,
            Kind::TlsApplicationData,
        ] {
            assert!(seen.contains(&kind), "{kind:?} missing from demo");
        }
        assert!(seen.iter().all(|k| Kind::ALL.contains(k)));
    }

    #[test]
    fn req_kind_005_serialized_event_always_carries_kind() {
        for event in scenario_events(false) {
            let json = serde_json::to_value(&event).unwrap();
            let kind = json["kind"].as_str().unwrap();
            assert!(!kind.is_empty());
            assert_eq!(json["kind"], serde_json::to_value(event.kind).unwrap());
        }
    }

    #[test]
    fn req_layers_001_layers_are_contiguous_and_hex_is_present() {
        for event in all_events() {
            assert!(!event.hex.is_empty());
            for pair in event.layers.windows(2) {
                assert_eq!(pair[0].end, pair[1].start, "{} {}", event.proto, event.label);
            }
            assert_eq!(event.layers[0].name, "Ethernet");
            assert_eq!(event.layers[0].start, 0);
        }
    }

    #[test]
    fn req_tls_001_client_hello_exposes_sni_version_and_alpn() {
        let events = all_events();
        let hello = find(&events, "ClientHello");
        assert_eq!(field(hello, "sni"), Some("example.org"));
        assert_eq!(field(hello, "tls_version"), Some("TLS 1.3"));
        assert_eq!(field(hello, "alpn"), Some("h2, http/1.1"));
        assert_eq!(field(hello, "cipher_count"), Some("3"));
    }

    #[test]
    fn req_tls_002_server_hello_exposes_negotiated_cipher() {
        let events = all_events();
        let hello = find(&events, "ServerHello");
        assert_eq!(field(hello, "cipher"), Some("TLS_AES_256_GCM_SHA384"));
    }

    #[test]
    fn req_tls_003_application_data_hides_content_but_shows_size() {
        let events = all_events();
        let data = find(&events, "Application Data");
        assert_eq!(field(data, "encrypted_bytes"), Some("96"));
        assert!(data.layers.iter().any(|l| l.name == "TLS"));
    }

    #[test]
    fn req_http_001_login_form_is_readable_on_the_wire() {
        let events = all_events();
        let request = find(&events, "POST /login");
        assert_eq!(field(request, "host"), Some("school-portal.test"));
        assert_eq!(field(request, "body"), Some("user=anna&password=qwerty123"));
        let plain: String = (0..request.hex.len() / 2)
            .map(|i| u8::from_str_radix(&request.hex[i * 2..i * 2 + 2], 16).unwrap() as char)
            .collect();
        assert!(plain.contains("password=qwerty123"));
    }

    #[test]
    fn req_tls_004_grease_values_are_ignored() {
        assert!(crate::parse::is_grease(0x2a2a));
        assert!(!crate::parse::is_grease(0x1301));
        assert!(!crate::parse::is_grease(0x0304));
    }

    #[test]
    fn req_mitm_001_certificate_issuer_depends_on_mode() {
        let mut parser = Parser::default();
        let issuers: Vec<Option<String>> = [false, true]
            .iter()
            .map(|mitm| {
                scenario(*mitm)
                    .iter()
                    .filter_map(|(_, f)| parser.parse(f, 0))
                    .find(|e| e.label.starts_with("Certificate"))
                    .and_then(|e| field(&e, "cert_issuer").map(str::to_string))
            })
            .collect();
        assert_eq!(
            issuers,
            vec![Some("Trusted Root CA".to_string()), Some("Paketoprovod Lab CA".to_string())]
        );
    }

    #[test]
    fn req_mitm_002_certificate_coalesced_with_server_hello_is_found() {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0x55; 32]);
        body.push(0);
        body.extend_from_slice(&[0xc0, 0x2f, 0]);
        let mut records = handshake(2, &body);
        let cert_record = certificate("shop.test", "Some CA");
        records.extend_from_slice(&cert_record[5..]);
        let payload = tls_record(0x16, &records);
        let mut segment = tcp(443, 51800, 1, 1, 0x18, &[]);
        segment.extend_from_slice(&payload);
        let frame = ethernet(CLIENT_MAC, ROUTER_MAC, 0x0800, &ipv4(SERVER_IP, CLIENT_IP, 6, &segment));
        let event = Parser::default().parse(&frame, 0).unwrap();
        assert_eq!(field(&event, "cert_issuer"), Some("Some CA"));
        assert_eq!(field(&event, "cert_subject"), Some("shop.test"));
    }

    #[test]
    fn req_mitm_003_issuer_without_common_name_falls_back_to_organization() {
        let mut ava = der(0x06, &[0x55, 0x04, 0x0a]);
        ava.extend(der(0x0c, b"Example Org"));
        let org_only = der(0x30, &der(0x31, &der(0x30, &ava)));
        let sig_alg = der(0x30, &[0x06, 0x01, 0x2a, 0x05, 0x00]);
        let mut tbs = der(0x02, &[0x01]);
        tbs.extend(sig_alg);
        tbs.extend(org_only);
        tbs.extend(der(0x30, &der(0x17, b"260101000000Z")));
        tbs.extend(der_name("site.test"));
        let cert = der(0x30, &der(0x30, &tbs));
        let mut msg = vec![11, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        msg.extend(cert);
        let names = crate::parse::common_names(&msg);
        assert_eq!(names, vec!["Example Org".to_string(), "site.test".to_string()]);
    }

    #[test]
    fn req_mitm_004_truncated_certificate_does_not_panic() {
        let record = certificate("a.test", "b.test");
        for cut in 0..record.len() {
            let _ = crate::parse::common_names(&record[5..cut.max(5)]);
        }
    }
}
