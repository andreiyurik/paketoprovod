use crate::demo::{
    CLIENT_IP, CLIENT_MAC, ROUTER_MAC, SERVER_IP, client_hello, client_hello_after, ethernet, ipv4,
    post_quantum_key_share, scenario, tcp,
};
use crate::kind::Kind;
use crate::parse::{Event, Parser};
use crate::retransmission::{ATTEMPT_FIELD, MAX_TRACKED_SEGMENTS, RETRANSMISSION_WINDOW_MS, is_retransmittable, mark_retransmission};

const SYN: u8 = 0x02;
const ACK: u8 = 0x10;
const PSH_ACK: u8 = 0x18;
const FIN_ACK: u8 = 0x11;
const PORT: u16 = 53000;

fn client_segment(port: u16, seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut segment = tcp(port, 443, seq, 1, flags, &[]);
    segment.extend_from_slice(payload);
    ethernet(ROUTER_MAC, CLIENT_MAC, 0x0800, &ipv4(CLIENT_IP, SERVER_IP, 6, &segment))
}

fn attempt(event: &Event) -> Option<&str> {
    event
        .fields
        .iter()
        .find(|f| f.name == ATTEMPT_FIELD)
        .map(|f| f.value.as_str())
}

#[test]
fn req_retx_001_syn_retransmission_marked_with_attempt() {
    let mut parser = Parser::default();
    let frame = client_segment(PORT, 1000, SYN, &[]);
    let first = parser.parse(&frame, 0).unwrap();
    let second = parser.parse(&frame, 1000).unwrap();
    let third = parser.parse(&frame, 3000).unwrap();
    assert_eq!(attempt(&first), None);
    assert_eq!(attempt(&second), Some("2"));
    assert_eq!(attempt(&third), Some("3"));
    assert_eq!(second.kind, Kind::TcpSyn);
    assert!(second.label.ends_with("(повтор 1)"));
    assert!(third.label.ends_with("(повтор 2)"));
}

#[test]
fn req_retx_002_data_segment_retransmission_marked() {
    let mut parser = Parser::default();
    let request = b"GET /a HTTP/1.1\r\nHost: a.test\r\n\r\n";
    let frame = client_segment(PORT, 5000, PSH_ACK, request);
    let first = parser.parse(&frame, 0).unwrap();
    let second = parser.parse(&frame, 500).unwrap();
    assert_eq!(attempt(&first), None);
    assert_eq!(attempt(&second), Some("2"));
    assert_eq!(first.kind, second.kind);
    let fin = client_segment(PORT, 9000, FIN_ACK, &[]);
    parser.parse(&fin, 0).unwrap();
    assert_eq!(attempt(&parser.parse(&fin, 10).unwrap()), Some("2"));
}

#[test]
fn req_retx_003_duplicate_ack_not_marked() {
    let mut parser = Parser::default();
    let ack = client_segment(PORT, 7000, ACK, &[]);
    for round in 0..4 {
        if let Some(event) = parser.parse(&ack, round) {
            assert_eq!(attempt(&event), None);
        }
    }
    assert_eq!(parser.tracked_retransmission_segments(), 0);
}

#[test]
fn req_retx_004_keepalive_not_marked() {
    let mut parser = Parser::default();
    for flags_payload in [&[][..], &[0u8][..]] {
        let keepalive = client_segment(PORT, 6999, ACK, flags_payload);
        for round in 0..4 {
            if let Some(event) = parser.parse(&keepalive, round) {
                assert_eq!(attempt(&event), None);
            }
        }
    }
    assert_eq!(parser.tracked_retransmission_segments(), 0);
}

#[test]
fn req_retx_005_table_bounded_under_flood() {
    let mut parser = Parser::default();
    for i in 0..(MAX_TRACKED_SEGMENTS as u32 * 8) {
        let frame = client_segment((i % 60000) as u16 + 1, i.wrapping_mul(7919), SYN, &[]);
        parser.parse(&frame, i as u64);
        assert!(parser.tracked_retransmission_segments() <= MAX_TRACKED_SEGMENTS);
    }
    let late = client_segment(PORT, 1, SYN, &[]);
    parser.parse(&late, 0);
    assert_eq!(attempt(&parser.parse(&late, 1).unwrap()), Some("2"));
}

#[test]
fn req_retx_006_live_path_never_sets_dropped() {
    let mut parser = Parser::default();
    let mut seen_attempt = false;
    for round in 0..3 {
        for (_, frame) in scenario(false).into_iter().chain(scenario(true)) {
            if let Some(event) = parser.parse(&frame, round * 10) {
                assert!(!event.dropped);
                seen_attempt |= attempt(&event).is_some();
            }
        }
    }
    assert!(seen_attempt);
}

#[test]
fn req_retx_007_demo_and_live_emit_same_shape_for_retransmission() {
    let mut compared = 0;
    for mitm in [false, true] {
        for (index, (_, frame)) in scenario(mitm).into_iter().enumerate() {
            let mut demo_parser = Parser::default();
            let Some(original) = demo_parser.parse(&frame, 0) else {
                continue;
            };
            if !is_retransmittable(&original) {
                continue;
            }
            let mut demo_copy = original.clone();
            mark_retransmission(&mut demo_copy, 2);
            let mut live_parser = Parser::default();
            live_parser.parse(&frame, 0);
            let live_copy = live_parser
                .parse(&frame, 1000)
                .unwrap_or_else(|| panic!("scenario({mitm}) frame {index} lost its retransmission event"));
            assert_eq!(attempt(&live_copy), Some("2"), "scenario({mitm}) frame {index}");
            assert_eq!(demo_copy.kind, live_copy.kind);
            assert_eq!(demo_copy.label, live_copy.label);
            assert_eq!(demo_copy.dropped, live_copy.dropped);
            let names = |e: &Event| e.fields.iter().map(|f| (f.name, f.value.clone())).collect::<Vec<_>>();
            assert_eq!(names(&demo_copy), names(&live_copy));
            compared += 1;
        }
    }
    assert!(compared > 20);
}

#[test]
fn req_retx_008_sequence_wraparound_and_window_expiry() {
    let mut parser = Parser::default();
    let frame = client_segment(PORT, u32::MAX, PSH_ACK, b"GET / HTTP/1.1\r\nHost: w.test\r\n\r\n");
    parser.parse(&frame, 0);
    assert_eq!(attempt(&parser.parse(&frame, 1).unwrap()), Some("2"));
    let stale = client_segment(PORT, 42, SYN, &[]);
    parser.parse(&stale, 0);
    let later = parser.parse(&stale, RETRANSMISSION_WINDOW_MS + 1).unwrap();
    assert_eq!(attempt(&later), None);
}

#[test]
fn req_retx_009_retransmitted_client_hello_has_one_complete_event() {
    let mut parser = Parser::default();
    let frame = client_segment(PORT, 100, PSH_ACK, &client_hello("a.test"));
    let first = parser.parse(&frame, 0).unwrap();
    let second = parser.parse(&frame, 900).unwrap();
    assert_eq!(first.kind, second.kind);
    assert_eq!(attempt(&second), Some("2"));
}

#[test]
fn req_retx_010_two_segment_client_hello_retransmitted_yields_one_complete_event() {
    let hello = client_hello_after("retx.example.org", &post_quantum_key_share());
    let cut = 1400;
    let first = client_segment(PORT, 1, PSH_ACK, &hello[..cut]);
    let second = client_segment(PORT, 1 + cut as u32, PSH_ACK, &hello[cut..]);
    let mut parser = Parser::default();
    let events: Vec<Event> = [&first, &first, &second, &second]
        .iter()
        .enumerate()
        .map(|(i, frame)| {
            parser
                .parse(frame, i as u64 * 100)
                .unwrap_or_else(|| panic!("segment {i} yielded no event"))
        })
        .collect();
    let complete: Vec<&Event> = events.iter().filter(|e| e.label.starts_with("ClientHello →")).collect();
    assert_eq!(complete.len(), 1);
    assert!(complete[0].fields.iter().any(|f| f.name == "sni" && f.value == "retx.example.org"));
    assert_eq!(attempt(&events[0]), None);
    assert_eq!(attempt(&events[1]), Some("2"));
    assert_eq!(attempt(&events[3]), Some("2"));
    assert!(events.iter().all(|e| !e.dropped));
}

#[test]
fn req_retx_011_hundred_thousand_unique_segments_stay_bounded_and_fast() {
    let mut table = crate::retransmission::RetransmissionTable::default();
    let flow = (std::net::Ipv4Addr::new(10, 0, 0, 1), 1000, std::net::Ipv4Addr::new(10, 0, 0, 2), 443);
    let started = std::time::Instant::now();
    for i in 0..100_000u32 {
        table.observe(flow, i.wrapping_mul(2654435761), SYN, 0, i as u64, true);
        assert!(table.len() <= MAX_TRACKED_SEGMENTS);
        assert!(table.queued() <= MAX_TRACKED_SEGMENTS * 2 + 1);
    }
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
}

#[test]
fn req_retx_012_segments_without_event_do_not_occupy_slots() {
    let mut parser = Parser::default();
    for i in 0..200u32 {
        parser.parse(&client_segment(PORT, i * 10, PSH_ACK, b"\x00\x01\x02 not a protocol"), 0);
    }
    assert_eq!(parser.tracked_retransmission_segments(), 0);
}
