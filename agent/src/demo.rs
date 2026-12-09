const CLIENT_MAC: [u8; 6] = [0xde, 0xad, 0xbe, 0xef, 0x00, 0x01];
const ROUTER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x77, 0x00, 0x01];
const BROADCAST_MAC: [u8; 6] = [0xff; 6];
const ROUTER_IP: [u8; 4] = [10, 77, 0, 1];
const CLIENT_IP: [u8; 4] = [10, 77, 0, 101];
const SERVER_IP: [u8; 4] = [93, 184, 216, 34];
const NO_IP: [u8; 4] = [0, 0, 0, 0];
const BROADCAST_IP: [u8; 4] = [255; 4];

fn ethernet(dst: [u8; 6], src: [u8; 6], ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::new();
    f.extend_from_slice(&dst);
    f.extend_from_slice(&src);
    f.extend_from_slice(&ethertype.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

fn ipv4(src: [u8; 4], dst: [u8; 4], proto: u8, payload: &[u8]) -> Vec<u8> {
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

fn tcp(sport: u16, dport: u16, seq: u32, ack: u32, flags: u8, options: &[u8]) -> Vec<u8> {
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

pub fn scenario() -> Vec<(u64, Vec<u8>)> {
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
    vec![
        (
            600,
            ethernet(
                BROADCAST_MAC,
                CLIENT_MAC,
                0x0806,
                &arp(1, CLIENT_MAC, NO_IP, [0; 6], CLIENT_IP),
            ),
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
        (
            500,
            router_to_client_udp(67, 68, CLIENT_IP, &dhcp(2, CLIENT_IP, &[(53, &[2]), (54, &ROUTER_IP)])),
        ),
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
        (
            400,
            router_to_client_udp(67, 68, CLIENT_IP, &dhcp(2, CLIENT_IP, &[(53, &[5]), (54, &ROUTER_IP)])),
        ),
        (
            800,
            ethernet(
                BROADCAST_MAC,
                CLIENT_MAC,
                0x0806,
                &arp(1, CLIENT_MAC, CLIENT_IP, [0; 6], CLIENT_IP),
            ),
        ),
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
        (2500, client_tcp(1200, 5900, 0x11, &[])),
        (250, server_tcp(5900, 1201, 0x11, &[])),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::Parser;

    #[test]
    fn req_demo_001_scenario_parses_into_expected_protocol_sequence() {
        let mut parser = Parser::default();
        let labels: Vec<String> = scenario()
            .iter()
            .filter_map(|(_, frame)| parser.parse(frame, 0))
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
                "DNS example.org A?",
                "DNS example.org → A 93.184.216.34",
                "TCP SYN :51514→:443",
                "TCP SYN+ACK :443→:51514",
                "TCP ACK :51514→:443",
                "TCP FIN+ACK :51514→:443",
                "TCP FIN+ACK :443→:51514",
            ]
        );
    }

    #[test]
    fn req_demo_002_discover_uses_mac_as_source_and_exposes_fingerprint() {
        let mut parser = Parser::default();
        let (_, frame) = &scenario()[1];
        let event = parser.parse(frame, 0).unwrap();
        assert_eq!(event.src, "de:ad:be:ef:00:01");
        assert_eq!(event.dst, "broadcast");
        assert!(event
            .fields
            .iter()
            .any(|f| f.name == "option55_fingerprint" && f.value == "1,3,6,15,26,28,51,58,59"));
    }

    #[test]
    fn req_demo_003_syn_exposes_window_scaling_options() {
        let mut parser = Parser::default();
        let (_, frame) = &scenario()[8];
        let event = parser.parse(frame, 0).unwrap();
        assert!(event
            .fields
            .iter()
            .any(|f| f.name == "options" && f.value == "MSS=1460 SACK TS WScale=7"));
    }

    #[test]
    fn req_demo_004_truncated_frames_do_not_panic() {
        let mut parser = Parser::default();
        for (_, frame) in scenario() {
            for cut in 0..frame.len() {
                let _ = parser.parse(&frame[..cut], 0);
            }
        }
    }
}
