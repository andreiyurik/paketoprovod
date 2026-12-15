use crate::kind::Kind;
use crate::parse::Event;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use tokio::sync::broadcast::{self, Receiver, Sender};

pub const RING_CAPACITY: usize = 600;
pub const DHCP_PIN_CAPACITY: usize = 64;
pub const DNS_PIN_CAPACITY: usize = 128;
const BROADCAST_CAPACITY: usize = 1024;

type Json = Arc<str>;

struct Entry {
    seq: u64,
    json: Json,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum PinClass {
    Dhcp,
    Dns,
}

#[derive(Default)]
pub struct History {
    next_seq: u64,
    ring: VecDeque<Entry>,
    dhcp_pins: HashMap<String, Entry>,
    dns_pins: HashMap<String, Entry>,
}

fn field<'a>(event: &'a Event, name: &str) -> Option<&'a str> {
    event
        .fields
        .iter()
        .find(|f| f.name == name)
        .map(|f| f.value.as_str())
}

pub fn pin_key(event: &Event) -> Option<(PinClass, String)> {
    match event.kind {
        Kind::DhcpAck => field(event, "client_mac").map(|mac| (PinClass::Dhcp, mac.to_string())),
        Kind::DnsAnswer
            if !event.dropped
                && field(event, "rcode") == Some("0")
                && field(event, "answer").is_some() =>
        {
            field(event, "qname").map(|name| (PinClass::Dns, name.to_string()))
        }
        _ => None,
    }
}

fn pin_into(pins: &mut HashMap<String, Entry>, capacity: usize, key: String, entry: Entry) {
    if pins.len() >= capacity && !pins.contains_key(&key) {
        let oldest = pins
            .iter()
            .min_by_key(|(_, e)| e.seq)
            .map(|(k, _)| k.clone());
        if let Some(oldest) = oldest {
            pins.remove(&oldest);
        }
    }
    pins.insert(key, entry);
}

impl History {
    pub fn push(&mut self, pin: Option<(PinClass, String)>, json: Json) {
        let seq = self.next_seq;
        self.next_seq += 1;
        if let Some((class, key)) = pin {
            let entry = Entry {
                seq,
                json: json.clone(),
            };
            match class {
                PinClass::Dhcp => pin_into(&mut self.dhcp_pins, DHCP_PIN_CAPACITY, key, entry),
                PinClass::Dns => pin_into(&mut self.dns_pins, DNS_PIN_CAPACITY, key, entry),
            }
        }
        if self.ring.len() >= RING_CAPACITY {
            self.ring.pop_front();
        }
        self.ring.push_back(Entry { seq, json });
    }

    pub fn snapshot(&self) -> Vec<Json> {
        let first_in_ring = self.ring.front().map(|e| e.seq).unwrap_or(u64::MAX);
        let mut evicted_pins: Vec<&Entry> = self
            .dhcp_pins
            .values()
            .chain(self.dns_pins.values())
            .filter(|e| e.seq < first_in_ring)
            .collect();
        evicted_pins.sort_by_key(|e| e.seq);
        evicted_pins
            .into_iter()
            .chain(self.ring.iter())
            .map(|e| e.json.clone())
            .collect()
    }
}

#[derive(Clone)]
pub struct Hub {
    tx: Sender<Json>,
    history: Arc<Mutex<History>>,
}

impl Hub {
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(BROADCAST_CAPACITY);
        Hub {
            tx,
            history: Arc::new(Mutex::new(History::default())),
        }
    }

    pub fn publish(&self, event: &Event) {
        let Ok(text) = serde_json::to_string(event) else {
            return;
        };
        let json: Json = Arc::from(text);
        let mut history = self.history.lock().unwrap_or_else(|e| e.into_inner());
        history.push(pin_key(event), json.clone());
        let _ = self.tx.send(json);
    }

    pub fn attach(&self) -> (Vec<Json>, Receiver<Json>) {
        let history = self.history.lock().unwrap_or_else(|e| e.into_inner());
        let rx = self.tx.subscribe();
        (history.snapshot(), rx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::Field;

    fn event(proto: &'static str, kind: Kind, ts_ms: u64, fields: Vec<(&'static str, &str)>) -> Event {
        Event {
            ts_ms,
            proto,
            kind,
            src: String::new(),
            dst: String::new(),
            label: String::new(),
            fields: fields
                .into_iter()
                .map(|(name, value)| Field {
                    name,
                    value: value.to_string(),
                })
                .collect(),
            dropped: false,
            hex: String::new(),
            layers: Vec::new(),
        }
    }

    fn ts_of(json: &str) -> u64 {
        serde_json::from_str::<serde_json::Value>(json).unwrap()["ts_ms"]
            .as_u64()
            .unwrap()
    }

    fn dhcp_ack(ts_ms: u64, mac: &str) -> Event {
        event("DHCP", Kind::DhcpAck, ts_ms, vec![("message", "ACK"), ("client_mac", mac)])
    }

    fn dns_answer(ts_ms: u64, name: &str) -> Event {
        event(
            "DNS",
            Kind::DnsAnswer,
            ts_ms,
            vec![("qname", name), ("rcode", "0"), ("answer", "A 1.1.1.1")],
        )
    }

    #[test]
    fn req_replay_001_late_client_receives_history_in_order() {
        let hub = Hub::new();
        for ts in 1..=5 {
            hub.publish(&event("ARP", Kind::ArpRequest, ts, vec![]));
        }
        let (history, _rx) = hub.attach();
        let stamps: Vec<u64> = history.iter().map(|j| ts_of(j)).collect();
        assert_eq!(stamps, vec![1, 2, 3, 4, 5]);
    }

    #[test]
    fn req_replay_002_history_is_bounded() {
        let hub = Hub::new();
        let total = RING_CAPACITY as u64 * 3;
        for ts in 0..total {
            hub.publish(&dns_answer(ts, &format!("h{ts}.example")));
        }
        let (history, _rx) = hub.attach();
        assert!(history.len() <= RING_CAPACITY + DHCP_PIN_CAPACITY + DNS_PIN_CAPACITY);
        let stamps: Vec<u64> = history.iter().map(|j| ts_of(j)).collect();
        assert!(stamps.windows(2).all(|w| w[0] < w[1]));
        assert_eq!(*stamps.last().unwrap(), total - 1);
    }

    #[test]
    fn req_replay_003_no_duplicates_between_history_and_live() {
        let hub = Hub::new();
        hub.publish(&event("ARP", Kind::ArpRequest, 1, vec![]));
        hub.publish(&event("ARP", Kind::ArpRequest, 2, vec![]));
        let (history, mut rx) = hub.attach();
        hub.publish(&event("ARP", Kind::ArpRequest, 3, vec![]));
        hub.publish(&event("ARP", Kind::ArpRequest, 4, vec![]));
        let mut stamps: Vec<u64> = history.iter().map(|j| ts_of(j)).collect();
        while let Ok(json) = rx.try_recv() {
            stamps.push(ts_of(&json));
        }
        assert_eq!(stamps, vec![1, 2, 3, 4]);
    }

    #[test]
    fn req_replay_004_latest_dhcp_ack_survives_eviction() {
        let hub = Hub::new();
        hub.publish(&dhcp_ack(1, "aa:aa:aa:aa:aa:aa"));
        hub.publish(&dhcp_ack(2, "aa:aa:aa:aa:aa:aa"));
        for ts in 10..(10 + RING_CAPACITY as u64 * 2) {
            hub.publish(&event("ARP", Kind::ArpRequest, ts, vec![]));
        }
        let (history, _rx) = hub.attach();
        assert_eq!(ts_of(&history[0]), 2);
        assert_eq!(history.iter().filter(|j| j.contains("\"ACK\"")).count(), 1);
    }

    #[test]
    fn req_replay_005_pinned_entries_are_bounded() {
        let mut history = History::default();
        for i in 0..(DNS_PIN_CAPACITY * 3) {
            let json: Json = Arc::from(format!("{{\"ts_ms\":{i}}}"));
            history.push(Some((PinClass::Dns, format!("k{i}"))), json.clone());
            history.push(Some((PinClass::Dhcp, format!("m{i}"))), json);
        }
        assert!(history.dns_pins.len() <= DNS_PIN_CAPACITY);
        assert!(history.dhcp_pins.len() <= DHCP_PIN_CAPACITY);
    }

    #[test]
    fn req_replay_007_dns_flood_does_not_evict_dhcp_pins() {
        let hub = Hub::new();
        hub.publish(&dhcp_ack(1, "aa:aa:aa:aa:aa:aa"));
        for ts in 10..(10 + RING_CAPACITY as u64 * 2) {
            hub.publish(&dns_answer(ts, &format!("flood{ts}.example")));
        }
        let (history, _rx) = hub.attach();
        assert_eq!(ts_of(&history[0]), 1);
        assert!(history[0].contains("\"ACK\""));
    }

    #[test]
    fn req_replay_006_pin_key_only_for_ack_and_dns_answers() {
        assert!(pin_key(&dhcp_ack(1, "m")).is_some());
        let offer = event("DHCP", Kind::DhcpOffer, 1, vec![("message", "OFFER"), ("client_mac", "m")]);
        assert!(pin_key(&offer).is_none());
        let empty = event("DNS", Kind::DnsAnswer, 1, vec![("qname", "a"), ("rcode", "0")]);
        assert!(pin_key(&empty).is_none());
        assert!(pin_key(&dns_answer(1, "a")).is_some());
    }
}
