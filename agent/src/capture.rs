use crate::demo;
use crate::lab::SharedLab;
use crate::parse::{Event, Field, Parser};
use std::ffi::CString;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;
use std::thread::sleep;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::broadcast::Sender;

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn send_event(tx: &Sender<String>, event: &Event) {
    if let Ok(json) = serde_json::to_string(event) {
        let _ = tx.send(json);
    }
}

fn publish(tx: &Sender<String>, parser: &mut Parser, frame: &[u8], ts_ms: u64) {
    if let Some(event) = parser.parse(frame, ts_ms) {
        send_event(tx, &event);
    }
}

pub fn run_live(tx: Sender<String>, iface: &str) -> io::Result<()> {
    let name = CString::new(iface).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let ifindex = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if ifindex == 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW,
            (libc::ETH_P_ALL as u16).to_be() as i32,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut addr: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    addr.sll_family = libc::AF_PACKET as u16;
    addr.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
    addr.sll_ifindex = ifindex as i32;
    let bound = unsafe {
        libc::bind(
            fd,
            &addr as *const libc::sockaddr_ll as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_ll>() as u32,
        )
    };
    if bound < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut parser = Parser::default();
    let mut buf = vec![0u8; 65536];
    loop {
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        publish(&tx, &mut parser, &buf[..n as usize], now_ms());
    }
}

pub fn run_replay(tx: Sender<String>, path: &Path) -> io::Result<()> {
    let mut file = File::open(path)?;
    let mut header = [0u8; 24];
    file.read_exact(&mut header)?;
    let magic = u32::from_le_bytes(header[0..4].try_into().unwrap());
    let little_endian = match magic {
        0xa1b2c3d4 => true,
        0xd4c3b2a1 => false,
        _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "not a classic pcap file")),
    };
    let read_u32 = |b: &[u8]| {
        let arr: [u8; 4] = b.try_into().unwrap();
        if little_endian {
            u32::from_le_bytes(arr)
        } else {
            u32::from_be_bytes(arr)
        }
    };
    let mut parser = Parser::default();
    let mut previous_us: Option<u64> = None;
    loop {
        let mut record = [0u8; 16];
        if file.read_exact(&mut record).is_err() {
            return Ok(());
        }
        let ts_us = read_u32(&record[0..4]) as u64 * 1_000_000 + read_u32(&record[4..8]) as u64;
        let captured = (read_u32(&record[8..12]) as usize).min(65535);
        let mut frame = vec![0u8; captured];
        file.read_exact(&mut frame)?;
        if let Some(prev) = previous_us {
            let gap = Duration::from_micros(ts_us.saturating_sub(prev));
            sleep(gap.min(Duration::from_secs(2)));
        }
        previous_us = Some(ts_us);
        publish(&tx, &mut parser, &frame, now_ms());
    }
}

struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn percent(&mut self) -> u32 {
        (self.next() % 100) as u32
    }

    fn jittered(&mut self, delay: u32, jitter: u32) -> u64 {
        if jitter == 0 {
            return delay as u64;
        }
        let span = jitter as u64 * 2 + 1;
        (delay as u64 + self.next() % span).saturating_sub(jitter as u64)
    }
}

const MAX_ATTEMPTS: u8 = 4;
const RETRANSMIT_BASE_MS: u64 = 1000;

pub fn run_demo(tx: Sender<String>, lab: SharedLab) -> io::Result<()> {
    let mut rng = XorShift(now_ms() | 1);
    loop {
        let mut parser = Parser::default();
        let mitm = lab.lock().unwrap().mode == "mitm";
        for (base_delay_ms, frame) in demo::scenario(mitm) {
            let chaos = lab.lock().unwrap().chaos;
            sleep(Duration::from_millis(base_delay_ms + rng.jittered(chaos.delay, chaos.jitter)));
            let Some(event) = parser.parse(&frame, now_ms()) else {
                continue;
            };
            for attempt in 1..=MAX_ATTEMPTS {
                let chaos = lab.lock().unwrap().chaos;
                let mut shown = event.clone();
                shown.ts_ms = now_ms();
                if attempt > 1 {
                    shown.fields.push(Field {
                        name: "attempt",
                        value: attempt.to_string(),
                    });
                    shown.label = format!("{} (повтор {})", shown.label, attempt - 1);
                }
                let lost = chaos.loss > 0 && rng.percent() < chaos.loss;
                shown.dropped = lost;
                send_event(&tx, &shown);
                if !lost {
                    break;
                }
                sleep(Duration::from_millis(RETRANSMIT_BASE_MS << (attempt - 1)));
            }
        }
        sleep(Duration::from_secs(4));
    }
}
