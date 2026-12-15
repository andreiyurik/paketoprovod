use crate::parse::{Event, Field};
use crate::reassembly::FlowKey;
use std::collections::{HashMap, VecDeque};

pub const MAX_TRACKED_SEGMENTS: usize = 512;
pub const RETRANSMISSION_WINDOW_MS: u64 = 60_000;
pub const MIN_TRACKED_PAYLOAD_BYTES: usize = 2;
pub const ATTEMPT_FIELD: &str = "attempt";

const FLAG_FIN: u8 = 0x01;
const FLAG_SYN: u8 = 0x02;
const FLAG_RST: u8 = 0x04;

#[derive(Hash, PartialEq, Eq, Clone, Copy)]
struct SegmentKey {
    flow: FlowKey,
    seq: u32,
    payload_len: usize,
    control: u8,
}

struct Sighting {
    count: u32,
    first_ms: u64,
    stamp: u64,
}

#[derive(Default)]
pub struct RetransmissionTable {
    segments: HashMap<SegmentKey, Sighting>,
    arrivals: VecDeque<(SegmentKey, u64)>,
    stamp: u64,
}

impl RetransmissionTable {
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.segments.len()
    }

    #[cfg(test)]
    pub fn queued(&self) -> usize {
        self.arrivals.len()
    }

    pub fn observe(
        &mut self,
        flow: FlowKey,
        seq: u32,
        flags: u8,
        payload_len: usize,
        ts_ms: u64,
        may_create: bool,
    ) -> Option<u32> {
        let control = flags & (FLAG_SYN | FLAG_FIN);
        let tracked = flags & FLAG_RST == 0
            && (control != 0 || payload_len >= MIN_TRACKED_PAYLOAD_BYTES);
        if !tracked {
            return None;
        }
        let key = SegmentKey {
            flow,
            seq,
            payload_len,
            control,
        };
        if let Some(sighting) = self.segments.get_mut(&key) {
            if ts_ms.saturating_sub(sighting.first_ms) <= RETRANSMISSION_WINDOW_MS {
                sighting.count = sighting.count.saturating_add(1);
                return Some(sighting.count);
            }
            self.segments.remove(&key);
        }
        if may_create {
            self.insert(key, ts_ms);
        }
        None
    }

    fn insert(&mut self, key: SegmentKey, ts_ms: u64) {
        while self.segments.len() >= MAX_TRACKED_SEGMENTS {
            let Some((oldest, stamp)) = self.arrivals.pop_front() else {
                self.segments.clear();
                break;
            };
            if self.segments.get(&oldest).is_some_and(|s| s.stamp == stamp) {
                self.segments.remove(&oldest);
            }
        }
        self.stamp = self.stamp.wrapping_add(1);
        self.segments.insert(
            key,
            Sighting {
                count: 1,
                first_ms: ts_ms,
                stamp: self.stamp,
            },
        );
        self.arrivals.push_back((key, self.stamp));
        if self.arrivals.len() > MAX_TRACKED_SEGMENTS * 2 {
            let live = &self.segments;
            self.arrivals
                .retain(|(k, stamp)| live.get(k).is_some_and(|s| s.stamp == *stamp));
        }
    }
}

pub fn mark_retransmission(event: &mut Event, attempt: u32) {
    event.fields.push(Field {
        name: ATTEMPT_FIELD,
        value: attempt.to_string(),
    });
    event.label = format!("{} (повтор {})", event.label, attempt.saturating_sub(1));
}

pub fn is_retransmittable(event: &Event) -> bool {
    matches!(event.proto, "TCP" | "HTTP" | "TLS")
}
