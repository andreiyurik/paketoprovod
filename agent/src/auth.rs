use axum::{
    Json,
    extract::{Request, State},
    http::{HeaderMap, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Clone, Copy)]
pub struct Limits {
    pub max_failures: usize,
    pub window: Duration,
    pub lockout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_failures: 5,
            window: Duration::from_secs(60),
            lockout: Duration::from_secs(30),
        }
    }
}

pub enum Gate {
    Open,
    TokenFile(PathBuf),
}

struct Failures {
    count: usize,
    window_start: Option<Instant>,
    locked_until: Option<Instant>,
}

pub struct Auth {
    gate: Gate,
    limits: Limits,
    failures: Mutex<Failures>,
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

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let longest = a.len().max(b.len());
    let mut diff = a.len() ^ b.len();
    for i in 0..longest {
        diff |= (a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0)) as usize;
    }
    diff == 0
}

fn bearer(headers: &HeaderMap) -> &str {
    headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .unwrap_or("")
}

impl Auth {
    pub fn new(gate: Gate, limits: Limits) -> Self {
        Auth {
            gate,
            limits,
            failures: Mutex::new(Failures {
                count: 0,
                window_start: None,
                locked_until: None,
            }),
        }
    }

    #[cfg(test)]
    pub fn open() -> Self {
        Auth::new(Gate::Open, Limits::default())
    }

    pub fn required(&self) -> bool {
        !matches!(self.gate, Gate::Open)
    }

    fn secret(&self) -> Option<String> {
        let Gate::TokenFile(path) = &self.gate else {
            return None;
        };
        let text = std::fs::read_to_string(path).ok()?;
        let line = text.lines().next()?.trim();
        (!line.is_empty()).then(|| line.to_string())
    }

    pub fn check(&self, headers: &HeaderMap) -> Result<(), Denial> {
        self.check_at(headers, Instant::now())
    }

    pub fn check_at(&self, headers: &HeaderMap, now: Instant) -> Result<(), Denial> {
        if !self.required() {
            return Ok(());
        }
        let Some(secret) = self.secret() else {
            return Err(Denial {
                status: StatusCode::SERVICE_UNAVAILABLE,
                message: "teacher password is not set up: the token file is missing, empty or unreadable, so control is disabled".into(),
            });
        };
        let mut failures = self.failures.lock().unwrap();
        if let Some(until) = failures.locked_until {
            if now < until {
                return Err(Denial {
                    status: StatusCode::TOO_MANY_REQUESTS,
                    message: format!(
                        "too many failed attempts: wait {} seconds; even the correct password is rejected during the lockout",
                        self.limits.lockout.as_secs()
                    ),
                });
            }
            *failures = Failures {
                count: 0,
                window_start: None,
                locked_until: None,
            };
        }
        if constant_time_eq(bearer(headers).as_bytes(), secret.as_bytes()) {
            failures.count = 0;
            failures.window_start = None;
            return Ok(());
        }
        if failures
            .window_start
            .is_none_or(|start| now.duration_since(start) > self.limits.window)
        {
            failures.window_start = Some(now);
            failures.count = 0;
        }
        failures.count += 1;
        if failures.count >= self.limits.max_failures {
            failures.locked_until = Some(now + self.limits.lockout);
        }
        Err(Denial {
            status: StatusCode::UNAUTHORIZED,
            message: "missing or wrong teacher password".into(),
        })
    }
}

pub async fn require_auth(State(auth): State<std::sync::Arc<Auth>>, request: Request, next: Next) -> Response {
    match auth.check(request.headers()) {
        Ok(()) => next.run(request).await,
        Err(denial) => denial.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(token: &str) -> HeaderMap {
        let mut map = HeaderMap::new();
        map.insert("authorization", format!("Bearer {token}").parse().unwrap());
        map
    }

    fn token_file(secret: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("paketod-token-{}-{secret}", std::process::id()));
        std::fs::write(&path, format!("{secret}\n")).unwrap();
        path
    }

    #[test]
    fn req_auth_004_lockout_after_five_failures_then_recovers_with_injected_clock() {
        let auth = Auth::new(Gate::TokenFile(token_file("dummy-unit-secret")), Limits::default());
        let start = Instant::now();
        for i in 0..5 {
            let denied = auth.check_at(&headers("wrong"), start + Duration::from_secs(i)).unwrap_err();
            assert_eq!(denied.status, StatusCode::UNAUTHORIZED);
        }
        let denied = auth
            .check_at(&headers("dummy-unit-secret"), start + Duration::from_secs(10))
            .unwrap_err();
        assert_eq!(denied.status, StatusCode::TOO_MANY_REQUESTS);
        assert!(denied.message.contains("30 seconds"));
        assert!(auth.check_at(&headers("dummy-unit-secret"), start + Duration::from_secs(35)).is_ok());
    }

    #[test]
    fn req_auth_004_failures_outside_the_window_do_not_accumulate() {
        let auth = Auth::new(Gate::TokenFile(token_file("dummy-window-secret")), Limits::default());
        let start = Instant::now();
        for i in 0..8 {
            let denied = auth
                .check_at(&headers("wrong"), start + Duration::from_secs(i * 61))
                .unwrap_err();
            assert_eq!(denied.status, StatusCode::UNAUTHORIZED);
        }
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
