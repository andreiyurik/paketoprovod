use crate::demo::{
    CLIENT_IP, CLIENT_MAC, ROUTER_MAC, SERVER_IP, certificate, client_hello, client_hello_after, ethernet, ipv4,
    post_quantum_key_share, scenario, server_hello_tls12, tcp,
};
use crate::kind::Kind;
use crate::parse::{Event, Parser};
use crate::reassembly::{MAX_BYTES_PER_DIRECTION, MAX_TRACKED_FLOWS, StreamTable};
use crate::retransmission::MAX_TRACKED_SEGMENTS;
use std::net::Ipv4Addr;

const CLIENT_PORT: u16 = 52000;

fn to_server(port: u16, seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut segment = tcp(CLIENT_PORT, port, seq, 1, flags, &[]);
    segment.extend_from_slice(payload);
    ethernet(ROUTER_MAC, CLIENT_MAC, 0x0800, &ipv4(CLIENT_IP, SERVER_IP, 6, &segment))
}

fn from_server(port: u16, seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut segment = tcp(port, CLIENT_PORT, seq, 1, flags, &[]);
    segment.extend_from_slice(payload);
    ethernet(CLIENT_MAC, ROUTER_MAC, 0x0800, &ipv4(SERVER_IP, CLIENT_IP, 6, &segment))
}

fn chunks(payload: &[u8], cuts: &[usize]) -> Vec<(u32, Vec<u8>)> {
    let mut bounds = vec![0];
    bounds.extend_from_slice(cuts);
    bounds.push(payload.len());
    bounds
        .windows(2)
        .map(|w| (w[0] as u32, payload[w[0]..w[1]].to_vec()))
        .collect()
}

fn feed(parser: &mut Parser, frames: &[Vec<u8>]) -> Vec<Option<Event>> {
    frames.iter().map(|f| parser.parse(f, 0)).collect()
}

fn field<'a>(event: &'a Event, name: &str) -> Option<&'a str> {
    event.fields.iter().find(|f| f.name == name).map(|f| f.value.as_str())
}

fn large_hello(sni: &str) -> Vec<u8> {
    client_hello_after(sni, &post_quantum_key_share())
}

fn hello_frames(sni: &str, first_seq: u32, cuts: &[usize]) -> Vec<Vec<u8>> {
    chunks(&large_hello(sni), cuts)
        .into_iter()
        .map(|(offset, bytes)| to_server(443, first_seq.wrapping_add(offset), 0x18, &bytes))
        .collect()
}

fn server_flight(subject: &str, issuer: &str) -> (Vec<u8>, usize) {
    let mut flight = server_hello_tls12();
    let hello_len = flight.len();
    flight.extend(certificate(subject, issuer));
    (flight, hello_len)
}

fn find_hello(events: &[Option<Event>]) -> &Event {
    events.iter().flatten().find(|e| e.label.starts_with("ClientHello")).unwrap()
}

#[test]
fn req_reasm_001_client_hello_split_in_two_segments_yields_sni() {
    let events = feed(&mut Parser::default(), &hello_frames("example.org", 1001, &[1400]));
    let fragment = events[0].as_ref().unwrap();
    assert_eq!(field(fragment, "tls_stage"), Some("hello_fragment"));
    assert!(field(fragment, "sni").is_none());
    assert!(!fragment.label.starts_with("ClientHello"));
    assert_eq!(fragment.kind, Kind::TlsClientHelloFragment);
    let done = events[1].as_ref().unwrap();
    assert_eq!(done.label, "ClientHello → example.org");
    assert_eq!(done.kind, Kind::TlsClientHello);
    assert_eq!(field(done, "sni"), Some("example.org"));
    assert_eq!(field(done, "tls_version"), Some("TLS 1.3"));
    assert_eq!(field(done, "reassembled"), Some("2"));
    assert_eq!(field(done, "tls_stage"), Some("hello"));
}

#[test]
fn req_reasm_002_sni_straddles_segment_boundary() {
    let name = "straddle.example.org";
    let hello = large_hello(name);
    let at = hello.windows(name.len()).position(|w| w == name.as_bytes()).unwrap();
    let events = feed(&mut Parser::default(), &hello_frames(name, 77, &[at + 8]));
    assert_eq!(field(find_hello(&events), "sni"), Some(name));
}

#[test]
fn req_reasm_003_out_of_order_segments() {
    let ordered = hello_frames("late.example.org", 5001, &[600, 1500]);
    let syn = to_server(443, 5000, 0x02, &[]);
    let arrival = [syn, ordered[2].clone(), ordered[1].clone(), ordered[0].clone()];
    let events = feed(&mut Parser::default(), &arrival);
    let done = find_hello(&events);
    assert_eq!(field(done, "sni"), Some("late.example.org"));
    assert_eq!(field(done, "reassembled"), Some("3"));
}

#[test]
fn req_reasm_004_retransmitted_segment_ignored() {
    let frames = hello_frames("retry.example.org", 900, &[1400]);
    let arrival = vec![frames[0].clone(), frames[0].clone(), frames[1].clone(), frames[1].clone()];
    let events = feed(&mut Parser::default(), &arrival);
    let hellos: Vec<&Event> = events.iter().flatten().filter(|e| e.label.starts_with("ClientHello")).collect();
    assert_eq!(hellos.len(), 1);
    assert_eq!(field(hellos[0], "sni"), Some("retry.example.org"));
    assert_eq!(field(hellos[0], "reassembled"), Some("2"));
}

#[test]
fn req_reasm_005_certificate_across_three_segments_yields_issuer() {
    let (flight, hello_len) = server_flight("shop.test", "Split Root CA");
    let cuts = [hello_len + 12, hello_len + 90];
    let frames: Vec<Vec<u8>> = chunks(&flight, &cuts)
        .into_iter()
        .map(|(offset, bytes)| from_server(443, 9001 + offset, 0x18, &bytes))
        .collect();
    let events = feed(&mut Parser::default(), &frames);
    let hello = events[0].as_ref().unwrap();
    assert_eq!(hello.label, "ServerHello (TLS 1.2)");
    assert!(field(hello, "cert_issuer").is_none());
    assert_eq!(field(events[1].as_ref().unwrap(), "continues"), Some("Certificate"));
    let cert = events[2].as_ref().unwrap();
    assert_eq!(field(cert, "cert_issuer"), Some("Split Root CA"));
    assert_eq!(field(cert, "cert_subject"), Some("shop.test"));
    assert_eq!(field(cert, "reassembled"), Some("3"));
}

#[test]
fn req_reasm_005_server_hello_itself_split_inside_first_segment() {
    let (flight, _) = server_flight("shop.test", "Split Root CA");
    let frames: Vec<Vec<u8>> = chunks(&flight, &[40])
        .into_iter()
        .map(|(offset, bytes)| from_server(443, 1 + offset, 0x18, &bytes))
        .collect();
    let events = feed(&mut Parser::default(), &frames);
    let fragment = events[0].as_ref().unwrap();
    assert_eq!(field(fragment, "tls_stage"), Some("hello_fragment"));
    let done = events[1].as_ref().unwrap();
    assert_eq!(field(done, "cert_issuer"), Some("Split Root CA"));
    assert!(done.label.starts_with("ServerHello"));
}

#[test]
fn req_reasm_006_http_headers_split_yield_host() {
    let request = b"GET /news HTTP/1.1\r\nHost: example.org\r\nCookie: sid=42\r\n\r\n";
    let cut = request.windows(4).position(|w| w == b"mple").unwrap() + 2;
    let frames = [
        to_server(80, 2001, 0x18, &request[..cut]),
        to_server(80, 2001 + cut as u32, 0x18, &request[cut..]),
    ];
    let events = feed(&mut Parser::default(), &frames);
    let first = events[0].as_ref().unwrap();
    assert!(field(first, "host").is_none());
    assert_eq!(field(first, "path"), Some("/news"));
    let done = events[1].as_ref().unwrap();
    assert_eq!(field(done, "host"), Some("example.org"));
    assert_eq!(field(done, "cookie"), Some("sid=42"));
    assert_eq!(field(done, "reassembled"), Some("2"));
}

#[test]
fn req_reasm_007_buffer_cap_respected() {
    let key = (Ipv4Addr::new(10, 0, 0, 1), 40000, Ipv4Addr::new(10, 0, 0, 2), 443);
    let mut table = StreamTable::default();
    table.open(key, 0, 0);
    let mut longest = 0;
    let mut reported_full = false;
    for i in 0..60u32 {
        if let Some(buffered) = table.push(key, 1 + i * 1400, &[0xab; 1400], 0) {
            longest = longest.max(buffered.data.len());
            reported_full |= buffered.full;
        }
    }
    assert_eq!(longest, MAX_BYTES_PER_DIRECTION);
    assert!(reported_full);
    assert!(table.push(key, 1 + MAX_BYTES_PER_DIRECTION as u32 + 5, b"zzz", 0).is_none());
}

#[test]
fn req_reasm_007_gapped_segments_never_exceed_cap() {
    let key = (Ipv4Addr::new(10, 0, 0, 1), 40000, Ipv4Addr::new(10, 0, 0, 2), 443);
    let mut table = StreamTable::default();
    table.open(key, 0, 0);
    for i in 0..200u32 {
        table.push(key, 101 + i * 50, &[1u8; 40], 0);
    }
    let buffered = table.push(key, 1, b"x", 0).unwrap();
    assert!(buffered.data.len() <= MAX_BYTES_PER_DIRECTION);
}

#[test]
fn req_reasm_008_flow_table_bounded_under_flood() {
    let mut parser = Parser::default();
    let hello = client_hello("flood.test");
    for i in 0..20_000u32 {
        let src = Ipv4Addr::from(0x0a4d_0000 + i).octets();
        let syn = tcp((i % 60000) as u16 + 1024, 443, i, 0, 0x02, &[]);
        let mut data = tcp((i % 60000) as u16 + 1024, 443, i + 1, 0, 0x18, &[]);
        data.extend_from_slice(&hello[..60]);
        for segment in [syn, data] {
            let frame = ethernet(ROUTER_MAC, CLIENT_MAC, 0x0800, &ipv4(src, SERVER_IP, 6, &segment));
            parser.parse(&frame, i as u64);
            assert!(parser.tracked_flows() <= MAX_TRACKED_FLOWS);
        }
    }
    assert_eq!(parser.tracked_flows(), MAX_TRACKED_FLOWS);
}

#[test]
fn req_reasm_009_sequence_number_wraparound() {
    let first_seq = u32::MAX - 700;
    let mut arrival = hello_frames("wrap.example.org", first_seq, &[1400]);
    arrival.insert(0, to_server(443, first_seq.wrapping_sub(1), 0x02, &[]));
    let events = feed(&mut Parser::default(), &arrival);
    let done = find_hello(&events);
    assert_eq!(field(done, "sni"), Some("wrap.example.org"));
    assert_eq!(field(done, "reassembled"), Some("2"));
}

#[test]
fn req_reasm_010_single_segment_behaviour_unchanged() {
    let mut shared = Parser::default();
    for (_, frame) in scenario(false) {
        let with_state = shared.parse(&frame, 0);
        let stateless = Parser::default().parse(&frame, 0);
        let in_split_session = with_state.iter().chain(stateless.iter()).any(|e| {
            e.fields
                .iter()
                .any(|f| matches!(f.name, "src_port" | "dst_port") && f.value == "51800")
        });
        let carries_payload = with_state.as_ref().is_some_and(|e| matches!(e.proto, "TLS" | "HTTP"));
        if carries_payload && !in_split_session {
            assert_eq!(with_state, stateless);
        }
    }
    let whole = to_server(443, 1, 0x18, &large_hello("single.example.org"));
    let event = Parser::default().parse(&whole, 0).unwrap();
    assert_eq!(event.label, "ClientHello → single.example.org");
    assert!(field(&event, "reassembled").is_none());
}

#[test]
fn req_reasm_011_data_after_completed_message_still_produces_events() {
    let mut parser = Parser::default();
    let hello = client_hello("example.org");
    parser.parse(&to_server(443, 1, 0x18, &hello), 0);
    let record = [0x17, 3, 3, 0, 5, 9, 9, 9, 9, 9];
    let event = parser.parse(&to_server(443, 1 + hello.len() as u32, 0x18, &record), 0).unwrap();
    assert!(event.label.starts_with("Application Data"));
}

#[test]
fn req_reasm_011_server_hello_completed_before_certificate_is_emitted() {
    let (flight, hello_len) = server_flight("shop.test", "Split Root CA");
    let frames: Vec<Vec<u8>> = chunks(&flight, &[10, hello_len + 20])
        .into_iter()
        .map(|(offset, bytes)| from_server(443, 9001 + offset, 0x18, &bytes))
        .collect();
    let events = feed(&mut Parser::default(), &frames);
    assert_eq!(field(events[0].as_ref().unwrap(), "tls_stage"), Some("hello_fragment"));
    assert_eq!(events[0].as_ref().unwrap().kind, Kind::TlsServerHelloFragment);
    let hello = events[1].as_ref().unwrap();
    assert_eq!(hello.label, "ServerHello (TLS 1.2)");
    assert_eq!(hello.kind, Kind::TlsServerHello);
    assert_eq!(field(hello, "tls_version"), Some("TLS 1.2"));
    assert!(field(hello, "cert_issuer").is_none());
    let cert = events[2].as_ref().unwrap();
    assert_eq!(cert.label, "Certificate: shop.test ← Split Root CA");
    assert_eq!(cert.kind, Kind::TlsCertificate);
    assert!(!cert.label.starts_with("ServerHello"));
}

#[test]
fn req_reasm_012_every_segment_yields_an_event() {
    let mut parser = Parser::default();
    let events = feed(&mut parser, &hello_frames("example.org", 1, &[600, 1500]));
    assert!(events.iter().all(Option::is_some));
    assert_eq!(field(events[1].as_ref().unwrap(), "continues"), Some("ClientHello"));
    let (flight, hello_len) = server_flight("shop.test", "Split Root CA");
    let frames: Vec<Vec<u8>> = chunks(&flight, &[10, hello_len + 20, hello_len + 60])
        .into_iter()
        .map(|(offset, bytes)| from_server(443, 9001 + offset, 0x18, &bytes))
        .collect();
    assert!(feed(&mut Parser::default(), &frames).iter().all(Option::is_some));
    let request = b"GET /a HTTP/1.1\r\nHost: example.org\r\n\r\n";
    let frames: Vec<Vec<u8>> = chunks(request, &[3, 20, 30])
        .into_iter()
        .map(|(offset, bytes)| to_server(80, 500 + offset, 0x18, &bytes))
        .collect();
    assert!(feed(&mut Parser::default(), &frames).iter().all(Option::is_some));
}

#[test]
fn req_reasm_013_retransmission_after_completion_emits_no_second_complete_event() {
    let frames = hello_frames("example.org", 1, &[1400]);
    let mut parser = Parser::default();
    let mut events = feed(&mut parser, &frames);
    events.push(parser.parse(&to_server(443, 1 + large_hello("example.org").len() as u32, 0x11, &[]), 0));
    events.extend(feed(&mut parser, &frames));
    let complete = events.iter().flatten().filter(|e| e.label.starts_with("ClientHello →")).count();
    assert_eq!(complete, 1);
}

#[test]
fn req_reasm_014_syn_carrying_data_is_handled_without_reassembly() {
    let hello = large_hello("example.org");
    let mut parser = Parser::default();
    let syn = parser.parse(&to_server(443, 1000, 0x02, &hello[..1400]), 0).unwrap();
    assert_eq!(syn.proto, "TCP");
    let tail = parser.parse(&to_server(443, 1001 + 1400, 0x18, &hello[1400..]), 0);
    assert!(tail.is_none());
}

#[test]
fn req_reasm_015_truncated_single_http_request_keeps_visible_headers() {
    let request = b"GET / HTTP/1.1\r\nHost: a.test\r\nCookie: x=1\r\n";
    let event = Parser::default().parse(&to_server(80, 1, 0x18, request), 0).unwrap();
    assert_eq!(field(&event, "host"), Some("a.test"));
    assert_eq!(field(&event, "cookie"), Some("x=1"));
}

#[test]
fn req_reasm_016_non_ascii_header_byte_does_not_leave_request_incomplete() {
    let request = b"GET / HTTP/1.1\r\nHost: a.test\r\nX: \xff\r\n\r\n";
    let event = Parser::default().parse(&to_server(80, 1, 0x18, request), 0).unwrap();
    assert!(event.label.ends_with("(открытым текстом)"));
    assert_eq!(event.kind, Kind::HttpRequest);
    assert_eq!(field(&event, "host"), Some("a.test"));
}

#[test]
fn req_reasm_017_ordered_unmutated_segments_always_yield_events() {
    let mut rng = XorShift(0x9e3779b97f4a7c15);
    let (flight, _) = server_flight("a.test", "b.test");
    let payloads: Vec<Vec<u8>> = vec![
        large_hello("fuzz.example.org"),
        b"GET / HTTP/1.1\r\nHost: a\r\n\r\n".to_vec(),
        b"HTTP/1.1 200 OK\r\nX: y\r\n\r\n".to_vec(),
        flight,
    ];
    let mut parser = Parser::default();
    for round in 0..600u32 {
        let payload = &payloads[(rng.next() % payloads.len() as u64) as usize];
        let mut cuts: Vec<usize> = (0..rng.next() % 5)
            .map(|_| 1 + (rng.next() % (payload.len() as u64 - 1)) as usize)
            .collect();
        cuts.sort_unstable();
        cuts.dedup();
        let port = 1024 + round as u16;
        let base = rng.next() as u32;
        let mut frames: Vec<Vec<u8>> = vec![tcp_frame(port, base, 0x02, &[])];
        frames.extend(chunks(payload, &cuts).into_iter().map(|(offset, bytes)| {
            tcp_frame(port, base.wrapping_add(1).wrapping_add(offset), 0x18, &bytes)
        }));
        let first = frames.remove(0);
        parser.parse(&first, 0);
        let mut order: Vec<usize> = (0..frames.len()).collect();
        for i in (1..order.len()).rev() {
            if rng.next() % 3 == 0 {
                order.swap(i, (rng.next() % (i as u64 + 1)) as usize);
            }
        }
        for i in order {
            assert!(parser.parse(&frames[i], 0).is_some(), "round {round} segment {i}");
        }
    }
}

fn tcp_frame(port: u16, seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut segment = tcp(port, 443, seq, 1, flags, &[]);
    segment.extend_from_slice(payload);
    ethernet(ROUTER_MAC, CLIENT_MAC, 0x0800, &ipv4(CLIENT_IP, SERVER_IP, 6, &segment))
}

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
fn req_reasm_fuzz_001_no_panic_on_arbitrary_segment_streams() {
    let mut rng = XorShift(0x2545f4914f6cdd1d);
    let mut parser = Parser::default();
    let (flight, _) = server_flight("a.test", "b.test");
    let payloads: Vec<Vec<u8>> = vec![
        large_hello("fuzz.example.org"),
        client_hello("example.org"),
        b"GET / HTTP/1.1\r\nHost: a\r\n\r\n".to_vec(),
        b"HTTP/1.1 200 OK\r\n\r\n".to_vec(),
        flight,
    ];
    for round in 0..4000u32 {
        let payload = &payloads[(rng.next() % payloads.len() as u64) as usize];
        let base = if round % 3 == 0 { u32::MAX - (rng.next() % 2000) as u32 } else { rng.next() as u32 };
        let mut cuts: Vec<usize> = (0..rng.next() % 5)
            .map(|_| (rng.next() % payload.len() as u64) as usize)
            .collect();
        cuts.sort_unstable();
        cuts.dedup();
        let mut frames: Vec<Vec<u8>> = Vec::new();
        for (offset, mut bytes) in chunks(payload, &cuts) {
            if rng.next() % 6 == 0 && !bytes.is_empty() {
                let at = (rng.next() % bytes.len() as u64) as usize;
                bytes[at] ^= 1 << (rng.next() % 8);
            }
            let flags = match rng.next() % 8 {
                0 => 0x02,
                1 => 0x11,
                2 => 0x04,
                _ => 0x18,
            };
            let far_ahead = if rng.next() % 10 == 0 { 1u32 << 31 } else { 0 };
            let seq = base
                .wrapping_add(offset)
                .wrapping_add((rng.next() % 3) as u32)
                .wrapping_add(far_ahead);
            frames.push(if round % 2 == 0 {
                to_server(443, seq, flags, &bytes)
            } else {
                from_server(443, seq, flags, &bytes)
            });
        }
        for _ in 0..rng.next() % 3 {
            let pick = (rng.next() % frames.len() as u64) as usize;
            frames.push(frames[pick].clone());
        }
        for i in (1..frames.len()).rev() {
            if rng.next() % 3 == 0 {
                let other = (rng.next() % (i as u64 + 1)) as usize;
                frames.swap(i, other);
            }
        }
        for frame in &frames {
            for replay in 0..2 {
                parser.parse(frame, round as u64 * 10 + replay);
                assert!(parser.tracked_flows() <= MAX_TRACKED_FLOWS);
                assert!(parser.tracked_retransmission_segments() <= MAX_TRACKED_SEGMENTS);
            }
        }
    }
}

#[test]
fn req_portal_006_post_to_portal_is_parsed_as_http_event_with_body() {
    let body = "user=pirat42&password=kotik123";
    let request = format!(
        "POST /login HTTP/1.1\r\nHost: 10.77.0.1:8080\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let portal_ip = [10, 77, 0, 1];
    let mut segment = tcp(CLIENT_PORT, 8080, 3001, 1, 0x18, &[]);
    segment.extend_from_slice(request.as_bytes());
    let frame = ethernet(ROUTER_MAC, CLIENT_MAC, 0x0800, &ipv4(CLIENT_IP, portal_ip, 6, &segment));
    let event = Parser::default().parse(&frame, 0).unwrap();
    assert_eq!(event.proto, "HTTP");
    assert_eq!(field(&event, "method"), Some("POST"));
    assert_eq!(field(&event, "path"), Some("/login"));
    assert_eq!(field(&event, "host"), Some("10.77.0.1:8080"));
    assert_eq!(field(&event, "body"), Some(body));
    assert_eq!(field(&event, "dst_port"), Some("8080"));
    assert_eq!(event.dst, "10.77.0.1");
}
