use axum::{
    Json,
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime};

const TABLE_CAPACITY: usize = 256;

#[derive(Clone, Copy)]
pub struct Limits {
    pub max_failures: usize,
    pub window: Duration,
    pub lockout: Duration,
    pub capacity: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_failures: 5,
            window: Duration::from_secs(60),
            lockout: Duration::from_secs(30),
            capacity: TABLE_CAPACITY,
        }
    }
}

pub enum Gate {
    Open,
    TokenFile(PathBuf),
}

struct Failures {
    count: usize,
    window_start: Instant,
    locked_until: Option<Instant>,
}

struct CachedSecret {
    modified: SystemTime,
    length: u64,
    secret: Option<String>,
}

pub struct Auth {
    gate: Gate,
    limits: Limits,
    failures: Mutex<HashMap<IpAddr, Failures>>,
    cache: Mutex<Option<CachedSecret>>,
}

pub struct Denial {
    pub status: StatusCode,
    pub message: String,
}

impl IntoResponse for Denial {
    fn into_response(self) -> Response {
        (self.status, Json(serde_json::json!({ "error": self.message }))).into_response()
    }
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let longest = a.len().max(b.len());
    let mut diff = a.len() ^ b.len();
    for i in 0..longest {
        diff |= (a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0)) as usize;
    }
    diff == 0
}

fn bearer(headers: &HeaderMap) -> &str {
    let Some(value) = headers.get("authorization").and_then(|value| value.to_str().ok()) else {
        return "";
    };
    let mut parts = value.split_whitespace();
    match (parts.next(), parts.next()) {
        (Some(scheme), Some(token)) if scheme.eq_ignore_ascii_case("bearer") => token,
        _ => "",
    }
}

impl Auth {
    pub fn new(gate: Gate, limits: Limits) -> Self {
        Auth {
            gate,
            limits,
            failures: Mutex::new(HashMap::new()),
            cache: Mutex::new(None),
        }
    }

    #[cfg(test)]
    pub fn open() -> Self {
        Auth::new(Gate::Open, Limits::default())
    }

    pub fn required(&self) -> bool {
        !matches!(self.gate, Gate::Open)
    }

    #[cfg(test)]
    fn tracked_sources(&self) -> usize {
        locked(&self.failures).len()
    }

    fn secret(&self) -> Option<String> {
        let Gate::TokenFile(path) = &self.gate else {
            return None;
        };
        let meta = std::fs::metadata(path).ok()?;
        let (modified, length) = (meta.modified().ok()?, meta.len());
        let mut cache = locked(&self.cache);
        if let Some(cached) = cache.as_ref() {
            if cached.modified == modified && cached.length == length {
                return cached.secret.clone();
            }
        }
        let secret = std::fs::read_to_string(path).ok().and_then(|text| {
            let line = text.lines().next()?.trim();
            (!line.is_empty()).then(|| line.to_string())
        });
        *cache = Some(CachedSecret {
            modified,
            length,
            secret: secret.clone(),
        });
        secret
    }

    pub fn check(&self, headers: &HeaderMap, source: IpAddr) -> Result<(), Denial> {
        self.check_at(headers, source, Instant::now())
    }

    pub fn check_at(&self, headers: &HeaderMap, source: IpAddr, now: Instant) -> Result<(), Denial> {
        if !self.required() {
            return Ok(());
        }
        let Some(secret) = self.secret() else {
            return Err(Denial {
                status: StatusCode::SERVICE_UNAVAILABLE,
                message: "teacher password is not set up: the token file is missing, empty or unreadable, so control is disabled".into(),
            });
        };
        if constant_time_eq(bearer(headers).as_bytes(), secret.as_bytes()) {
            return Ok(());
        }
        let mut table = locked(&self.failures);
        if let Some(entry) = table.get(&source) {
            if entry.locked_until.is_some_and(|until| now < until) {
                return Err(Denial {
                    status: StatusCode::TOO_MANY_REQUESTS,
                    message: format!(
                        "too many wrong attempts from this address: wait {} seconds; the correct password still works",
                        self.limits.lockout.as_secs()
                    ),
                });
            }
        }
        if !table.contains_key(&source) && table.len() >= self.limits.capacity {
            let window = self.limits.window;
            table.retain(|_, entry| {
                entry.locked_until.is_some_and(|until| now < until) || now.duration_since(entry.window_start) <= window
            });
            if table.len() >= self.limits.capacity {
                if let Some(oldest) = table.iter().min_by_key(|(_, entry)| entry.window_start).map(|(ip, _)| *ip) {
                    table.remove(&oldest);
                }
            }
        }
        let entry = table.entry(source).or_insert(Failures {
            count: 0,
            window_start: now,
            locked_until: None,
        });
        if now.duration_since(entry.window_start) > self.limits.window || entry.locked_until.is_some() {
            *entry = Failures {
                count: 0,
                window_start: now,
                locked_until: None,
            };
        }
        entry.count += 1;
        if entry.count >= self.limits.max_failures {
            entry.locked_until = Some(now + self.limits.lockout);
        }
        Err(Denial {
            status: StatusCode::UNAUTHORIZED,
            message: "missing or wrong teacher password".into(),
        })
    }
}

pub async fn require_auth(State(auth): State<Arc<Auth>>, request: Request, next: Next) -> Response {
    let source = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let headers = request.headers().clone();
    let checker = auth.clone();
    let verdict = tokio::task::spawn_blocking(move || checker.check(&headers, source)).await;
    match verdict {
        Ok(Ok(())) => next.run(request).await,
        Ok(Err(denial)) => denial.into_response(),
        Err(_) => Denial {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: "authorization check failed".into(),
        }
        .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "dummy-unit-secret";

    fn headers(value: &str) -> HeaderMap {
        let mut map = HeaderMap::new();
        map.insert("authorization", value.parse().unwrap());
        map
    }

    fn ip(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, last))
    }

    fn token_file(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("paketod-token-{}-{name}", std::process::id()));
        std::fs::write(&path, format!("{SECRET}\n")).unwrap();
        path
    }

    fn auth(name: &str, limits: Limits) -> Auth {
        Auth::new(Gate::TokenFile(token_file(name)), limits)
    }

    #[test]
    fn req_auth_004_lockout_after_five_failures_then_recovers_with_injected_clock() {
        let auth = auth("004", Limits::default());
        let start = Instant::now();
        for i in 0..5 {
            let denied = auth.check_at(&headers("Bearer wrong"), ip(1), start + Duration::from_secs(i)).unwrap_err();
            assert_eq!(denied.status, StatusCode::UNAUTHORIZED);
        }
        let denied = auth
            .check_at(&headers("Bearer wrong"), ip(1), start + Duration::from_secs(10))
            .unwrap_err();
        assert_eq!(denied.status, StatusCode::TOO_MANY_REQUESTS);
        assert!(denied.message.contains("30 seconds"));
        let later = start + Duration::from_secs(35);
        let denied = auth.check_at(&headers("Bearer wrong"), ip(1), later).unwrap_err();
        assert_eq!(denied.status, StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn req_auth_004_failures_outside_the_window_do_not_accumulate() {
        let auth = auth("004w", Limits::default());
        let start = Instant::now();
        for i in 0..8 {
            let denied = auth
                .check_at(&headers("Bearer wrong"), ip(1), start + Duration::from_secs(i * 61))
                .unwrap_err();
            assert_eq!(denied.status, StatusCode::UNAUTHORIZED);
        }
    }

    #[test]
    fn req_auth_010_correct_token_passes_during_lockout() {
        let auth = auth("010", Limits::default());
        let start = Instant::now();
        for _ in 0..6 {
            let _ = auth.check_at(&headers("Bearer wrong"), ip(1), start);
        }
        let denied = auth.check_at(&headers("Bearer wrong"), ip(1), start).unwrap_err();
        assert_eq!(denied.status, StatusCode::TOO_MANY_REQUESTS);
        assert!(auth.check_at(&headers(&format!("Bearer {SECRET}")), ip(1), start).is_ok());
    }

    #[test]
    fn req_auth_011_lockout_is_per_source_ip() {
        let auth = auth("011", Limits::default());
        let start = Instant::now();
        for _ in 0..6 {
            let _ = auth.check_at(&headers("Bearer wrong"), ip(1), start);
        }
        let other = auth.check_at(&headers("Bearer wrong"), ip(2), start).unwrap_err();
        assert_eq!(other.status, StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn req_auth_012_failure_table_is_bounded() {
        let limits = Limits {
            capacity: 8,
            ..Limits::default()
        };
        let auth = auth("012", limits);
        let start = Instant::now();
        for i in 0..=255u8 {
            let _ = auth.check_at(&headers("Bearer wrong"), ip(i), start + Duration::from_millis(i as u64));
            assert!(auth.tracked_sources() <= 8);
        }
        let _ = auth.check_at(&headers("Bearer wrong"), ip(1), start + Duration::from_secs(300));
        assert!(auth.tracked_sources() <= 8);
    }

    #[test]
    fn req_auth_013_scheme_is_case_insensitive_and_spaces_tolerated() {
        let auth = auth("013", Limits::default());
        let now = Instant::now();
        for value in [format!("bearer  {SECRET}"), format!("BEARER {SECRET}"), format!("Bearer\t{SECRET}")] {
            assert!(auth.check_at(&headers(&value), ip(1), now).is_ok(), "{value}");
        }
        assert!(auth.check_at(&headers(&format!("Basic {SECRET}")), ip(1), now).is_err());
    }

    #[test]
    fn req_auth_014_poisoned_mutex_does_not_panic() {
        let auth = Arc::new(auth("014", Limits::default()));
        let poisoner = auth.clone();
        let _ = std::thread::spawn(move || {
            let _guard = poisoner.failures.lock().unwrap();
            panic!("poison");
        })
        .join();
        assert!(auth.check_at(&headers("Bearer wrong"), ip(1), Instant::now()).is_err());
        assert!(auth.check_at(&headers(&format!("Bearer {SECRET}")), ip(1), Instant::now()).is_ok());
    }

    #[test]
    fn req_auth_015_token_change_is_picked_up() {
        let path = token_file("015");
        let auth = Auth::new(Gate::TokenFile(path.clone()), Limits::default());
        let now = Instant::now();
        assert!(auth.check_at(&headers(&format!("Bearer {SECRET}")), ip(1), now).is_ok());
        std::fs::write(&path, "dummy-rotated-secret-longer\n").unwrap();
        assert!(auth.check_at(&headers(&format!("Bearer {SECRET}")), ip(1), now).is_err());
        assert!(auth.check_at(&headers("Bearer dummy-rotated-secret-longer"), ip(1), now).is_ok());
    }

    #[test]
    fn constant_time_eq_compares_bytes() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
        assert!(!constant_time_eq(b"", b"a"));
        assert!(constant_time_eq(b"", b""));
    }
}
