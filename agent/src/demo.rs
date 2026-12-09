const CLIENT_MAC: [u8; 6] = [0xde, 0xad, 0xbe, 0xef, 0x00, 0x01];
const ROUTER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x77, 0x00, 0x01];
const BROADCAST_MAC: [u8; 6] = [0xff; 6];
const ROUTER_IP: [u8; 4] = [10, 77, 0, 1];
const CLIENT_IP: [u8; 4] = [10, 77, 0, 101];
const SERVER_IP: [u8; 4] = [93, 184, 216, 34];
const NEIGHBOR_MAC: [u8; 6] = [0xca, 0xfe, 0x00, 0x00, 0x00, 0x02];
const NEIGHBOR_IP: [u8; 4] = [10, 77, 0, 150];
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
    vec![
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
        (2500, client_tcp(1200, 5900, 0x11, &[])),
        (250, server_tcp(5900, 1201, 0x11, &[])),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::{Event, Parser};

    fn all_events() -> Vec<Event> {
        let mut parser = Parser::default();
        scenario()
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
                "TCP FIN+ACK :51514→:443",
                "TCP FIN+ACK :443→:51514",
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
        for (_, frame) in scenario() {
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
}
