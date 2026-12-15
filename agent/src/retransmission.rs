use crate::parse::{Event, Field};
use crate::reassembly::FlowKey;
use std::collections::HashMap;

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
    used_tick: u64,
}

#[derive(Default)]
pub struct RetransmissionTable {
    segments: HashMap<SegmentKey, Sighting>,
    tick: u64,
}

impl RetransmissionTable {
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.segments.len()
    }

    pub fn observe(&mut self, flow: FlowKey, seq: u32, flags: u8, payload_len: usize, ts_ms: u64) -> Option<u32> {
        let control = flags & (FLAG_SYN | FLAG_FIN);
        let tracked = flags & FLAG_RST == 0
            && (control != 0 || payload_len >= MIN_TRACKED_PAYLOAD_BYTES);
        if !tracked {
            return None;
        }
        self.tick = self.tick.wrapping_add(1);
        let key = SegmentKey {
            flow,
            seq,
            payload_len,
            control,
        };
        if let Some(sighting) = self.segments.get_mut(&key) {
            sighting.used_tick = self.tick;
            if ts_ms.saturating_sub(sighting.first_ms) <= RETRANSMISSION_WINDOW_MS {
                sighting.count = sighting.count.saturating_add(1);
                return Some(sighting.count);
            }
            sighting.count = 1;
            sighting.first_ms = ts_ms;
            return None;
        }
        if self.segments.len() >= MAX_TRACKED_SEGMENTS {
            self.make_room(ts_ms);
        }
        self.segments.insert(
            key,
            Sighting {
                count: 1,
                first_ms: ts_ms,
                used_tick: self.tick,
            },
        );
        None
    }

    fn make_room(&mut self, ts_ms: u64) {
        self.segments
            .retain(|_, s| ts_ms.saturating_sub(s.first_ms) <= RETRANSMISSION_WINDOW_MS);
        if self.segments.len() < MAX_TRACKED_SEGMENTS {
            return;
        }
        if let Some(oldest) = self.segments.iter().min_by_key(|(_, s)| s.used_tick).map(|(k, _)| *k) {
            self.segments.remove(&oldest);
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
