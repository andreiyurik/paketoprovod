use std::collections::HashMap;
use std::net::Ipv4Addr;

pub type FlowKey = (Ipv4Addr, u16, Ipv4Addr, u16);

pub const MAX_BYTES_PER_DIRECTION: usize = 16 * 1024;
pub const MAX_TRACKED_FLOWS: usize = 256;
pub const MAX_PENDING_SEGMENTS: usize = 16;
pub const IDLE_TIMEOUT_MS: u64 = 30_000;
pub const IDLE_SWEEP_INTERVAL_MS: u64 = 1_000;

#[derive(PartialEq, Debug, Clone, Copy)]
enum StreamState {
    Collecting,
    Finished,
}

struct Stream {
    first_byte_seq: u32,
    contiguous: Vec<u8>,
    pending: Vec<(usize, Vec<u8>)>,
    segments_used: usize,
    server_hello_emitted: bool,
    state: StreamState,
    last_seen_ms: u64,
    last_used_tick: u64,
}

impl Stream {
    fn new(first_byte_seq: u32, now_ms: u64, tick: u64) -> Self {
        Stream {
            first_byte_seq,
            contiguous: Vec::new(),
            pending: Vec::new(),
            segments_used: 0,
            server_hello_emitted: false,
            state: StreamState::Collecting,
            last_seen_ms: now_ms,
            last_used_tick: tick,
        }
    }

    fn pending_bytes(&self) -> usize {
        self.pending.iter().map(|(_, bytes)| bytes.len()).sum()
    }

    fn absorb(&mut self, offset: usize, payload: &[u8]) {
        let have = self.contiguous.len();
        if offset + payload.len() > have {
            self.contiguous.extend_from_slice(&payload[have - offset..]);
            self.segments_used += 1;
        }
    }

    fn insert(&mut self, offset: usize, payload: &[u8]) {
        let room = MAX_BYTES_PER_DIRECTION.saturating_sub(offset);
        let payload = &payload[..payload.len().min(room)];
        if payload.is_empty() {
            return;
        }
        if offset <= self.contiguous.len() {
            self.absorb(offset, payload);
            while let Some(i) = self
                .pending
                .iter()
                .position(|(at, _)| *at <= self.contiguous.len())
            {
                let (at, bytes) = self.pending.swap_remove(i);
                self.absorb(at, &bytes);
            }
            return;
        }
        let duplicate = self.pending.iter().any(|(at, _)| *at == offset);
        let fits = self.contiguous.len() + self.pending_bytes() + payload.len() <= MAX_BYTES_PER_DIRECTION;
        if !duplicate && fits && self.pending.len() < MAX_PENDING_SEGMENTS {
            self.pending.push((offset, payload.to_vec()));
        }
    }
}

pub struct Buffered<'a> {
    pub data: &'a [u8],
    pub previous_len: usize,
    pub segments_used: usize,
    pub server_hello_emitted: bool,
    pub full: bool,
}

#[derive(Default)]
pub struct StreamTable {
    flows: HashMap<FlowKey, Stream>,
    tick: u64,
    last_sweep_ms: u64,
}

impl StreamTable {
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.flows.len()
    }

    fn next_tick(&mut self) -> u64 {
        self.tick = self.tick.wrapping_add(1);
        self.tick
    }

    fn sweep_idle(&mut self, now_ms: u64) {
        if now_ms.saturating_sub(self.last_sweep_ms) < IDLE_SWEEP_INTERVAL_MS {
            return;
        }
        self.last_sweep_ms = now_ms;
        self.flows
            .retain(|_, s| now_ms.saturating_sub(s.last_seen_ms) <= IDLE_TIMEOUT_MS);
    }

    fn make_room(&mut self) {
        while self.flows.len() >= MAX_TRACKED_FLOWS {
            let Some(oldest) = self
                .flows
                .iter()
                .min_by_key(|(_, s)| s.last_used_tick)
                .map(|(k, _)| *k)
            else {
                return;
            };
            self.flows.remove(&oldest);
        }
    }

    fn insert_stream(&mut self, key: FlowKey, first_byte_seq: u32, now_ms: u64) {
        if !self.flows.contains_key(&key) {
            self.make_room();
        }
        let tick = self.next_tick();
        self.flows.insert(key, Stream::new(first_byte_seq, now_ms, tick));
    }

    pub fn open(&mut self, key: FlowKey, syn_seq: u32, now_ms: u64) {
        self.sweep_idle(now_ms);
        self.insert_stream(key, syn_seq.wrapping_add(1), now_ms);
    }

    pub fn mark_server_hello_emitted(&mut self, key: &FlowKey) {
        if let Some(stream) = self.flows.get_mut(key) {
            stream.server_hello_emitted = true;
        }
    }

    pub fn finish(&mut self, key: &FlowKey) {
        if let Some(stream) = self.flows.get_mut(key) {
            stream.state = StreamState::Finished;
            stream.contiguous = Vec::new();
            stream.pending = Vec::new();
        }
    }

    pub fn push(&mut self, key: FlowKey, seq: u32, payload: &[u8], now_ms: u64) -> Option<Buffered<'_>> {
        if payload.is_empty() {
            return None;
        }
        self.sweep_idle(now_ms);
        let expired = self
            .flows
            .get(&key)
            .is_some_and(|s| now_ms.saturating_sub(s.last_seen_ms) > IDLE_TIMEOUT_MS);
        if expired || !self.flows.contains_key(&key) {
            self.insert_stream(key, seq, now_ms);
        }
        let tick = self.next_tick();
        let stream = self.flows.get_mut(&key)?;
        stream.last_seen_ms = now_ms;
        stream.last_used_tick = tick;
        if stream.state == StreamState::Finished {
            return None;
        }
        let offset = seq.wrapping_sub(stream.first_byte_seq) as usize;
        if offset >= MAX_BYTES_PER_DIRECTION {
            return None;
        }
        let previous_len = stream.contiguous.len();
        stream.insert(offset, payload);
        let stream = &*stream;
        Some(Buffered {
            data: &stream.contiguous,
            previous_len,
            segments_used: stream.segments_used,
            server_hello_emitted: stream.server_hello_emitted,
            full: stream.contiguous.len() >= MAX_BYTES_PER_DIRECTION,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u32) -> FlowKey {
        (Ipv4Addr::from(n), 40000, Ipv4Addr::new(93, 184, 216, 34), 443)
    }

    #[test]
    fn contiguous_segments_concatenate() {
        let mut table = StreamTable::default();
        table.push(key(1), 100, b"abc", 0);
        let buffered = table.push(key(1), 103, b"def", 0).unwrap();
        assert_eq!(buffered.data, b"abcdef");
        assert_eq!(buffered.segments_used, 2);
    }

    #[test]
    fn idle_stream_restarts() {
        let mut table = StreamTable::default();
        table.push(key(1), 100, b"abc", 0);
        let buffered = table.push(key(1), 500, b"xyz", IDLE_TIMEOUT_MS + 1).unwrap();
        assert_eq!(buffered.data, b"xyz");
    }

    #[test]
    fn idle_flows_are_swept() {
        let mut table = StreamTable::default();
        for n in 0..10 {
            table.open(key(n), 1, 0);
        }
        table.open(key(99), 1, IDLE_TIMEOUT_MS + IDLE_SWEEP_INTERVAL_MS + 1);
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn finished_stream_ignores_data() {
        let mut table = StreamTable::default();
        table.push(key(1), 100, b"abc", 0);
        table.finish(&key(1));
        assert!(table.push(key(1), 103, b"def", 0).is_none());
        assert_eq!(table.len(), 1);
    }
}
