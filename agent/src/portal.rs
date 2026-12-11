use axum::{
    Router,
    body::Bytes,
    extract::DefaultBodyLimit,
    http::{StatusCode, header},
    response::IntoResponse,
    routing::get,
};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, Sleep};

pub const MAX_BODY_BYTES: usize = 4096;
pub const MAX_CONNECTIONS: usize = 32;
pub const CONNECTION_DEADLINE: Duration = Duration::from_secs(8);

const FORM_PAGE: &str = "<!DOCTYPE html>\n<html lang=\"ru\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>Школьный портал (учебная страница)</title>\
<style>body{font-family:sans-serif;max-width:26em;margin:1em auto;padding:0 1em}\
.warn{background:#fff3cd;border:2px solid #c80;padding:.6em;border-radius:.4em}\
label{display:block;margin-top:.8em}input{width:100%;font-size:1.1em;padding:.4em;box-sizing:border-box}\
button{margin-top:1em;font-size:1.1em;padding:.5em 1em}small{color:#555}</style></head><body>\
<h1>Школьный портал</h1>\
<p class=\"warn\"><b>Это учебная страница лаборатории, а не настоящий сайт.</b> \
Придумайте любые логин и пароль. <b>НИКОГДА не вводите здесь настоящий пароль!</b></p>\
<form method=\"post\" action=\"/login\" autocomplete=\"off\">\
<label>Придуманный логин<input type=\"text\" name=\"user\" placeholder=\"например: pirat42\" autocomplete=\"off\" maxlength=\"40\"></label>\
<label>Придуманный пароль<input type=\"text\" name=\"password\" placeholder=\"например: kotik123\" autocomplete=\"off\" maxlength=\"40\">\
<small>Поле открытое (не точки), чтобы браузер не предлагал сохранить настоящий пароль. На настоящих сайтах вместо букв точки, но точки не защищают пароль в сети: по HTTP его всё равно видно.</small></label>\
<button type=\"submit\">Войти</button></form></body></html>";

const SENT_PAGE: &str = "<!DOCTYPE html>\n<html lang=\"ru\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>Отправлено</title></head><body style=\"font-family:sans-serif;max-width:26em;margin:1em auto;padding:0 1em\">\
<h1>Отправлено открыткой</h1>\
<p>Теперь найдите это письмо в Пакетопроводе: откройте его в интерфейсе лаборатории и найдите пакет HTTP POST.</p>\
<p><a href=\"/\">Назад к форме</a></p></body></html>";

fn page(body: &'static str) -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
            ),
        ],
        body,
    )
}

async fn form() -> impl IntoResponse {
    page(FORM_PAGE)
}

async fn submitted(_body: Bytes) -> impl IntoResponse {
    page(SENT_PAGE)
}

async fn not_found() -> impl IntoResponse {
    StatusCode::NOT_FOUND
}

pub fn router() -> Router {
    Router::new()
        .route("/", get(form))
        .route("/login", get(form).post(submitted))
        .fallback(not_found)
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
}

pub fn bind_address(text: &str) -> Result<SocketAddr, String> {
    let addr: SocketAddr = text
        .parse()
        .map_err(|_| format!("bad portal address {text:?}, expected ip:port such as 10.77.0.1:8080"))?;
    let allowed = match addr.ip() {
        IpAddr::V4(ip) => ip.is_loopback() || ip.is_private(),
        IpAddr::V6(ip) => ip.is_loopback() || (ip.segments()[0] & 0xfe00) == 0xfc00,
    };
    if !allowed {
        return Err(format!(
            "portal address {} refused: only a loopback or private (RFC1918/ULA) address is allowed, never 0.0.0.0, [::] or a public address",
            addr.ip()
        ));
    }
    Ok(addr)
}

struct Limited {
    stream: TcpStream,
    deadline: Pin<Box<Sleep>>,
    _permit: OwnedSemaphorePermit,
}

impl Limited {
    fn expired(&mut self, cx: &mut Context<'_>) -> bool {
        self.deadline.as_mut().poll(cx).is_ready()
    }
}

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "portal connection deadline")
}

impl AsyncRead for Limited {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.expired(cx) {
            return Poll::Ready(Err(timed_out()));
        }
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Limited {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if self.expired(cx) {
            return Poll::Ready(Err(timed_out()));
        }
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

struct CappedListener {
    inner: TcpListener,
    slots: Arc<Semaphore>,
    deadline: Duration,
}

impl axum::serve::Listener for CappedListener {
    type Io = Limited;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Limited, SocketAddr) {
        loop {
            let Ok((stream, addr)) = self.inner.accept().await else {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            let Ok(permit) = self.slots.clone().try_acquire_owned() else {
                drop(stream);
                continue;
            };
            let deadline = Box::pin(tokio::time::sleep_until(Instant::now() + self.deadline));
            return (Limited { stream, deadline, _permit: permit }, addr);
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
}

fn capped(inner: TcpListener, max_connections: usize, deadline: Duration) -> CappedListener {
    CappedListener { inner, slots: Arc::new(Semaphore::new(max_connections)), deadline }
}

pub async fn serve(addr: SocketAddr) -> io::Result<()> {
    let listener = capped(TcpListener::bind(addr).await?, MAX_CONNECTIONS, CONNECTION_DEADLINE);
    axum::serve(listener, router()).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpStream;

    fn start() -> SocketAddr {
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let addr = std_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let listener = TcpListener::from_std(std_listener).unwrap();
            axum::serve(capped(listener, MAX_CONNECTIONS, CONNECTION_DEADLINE), router()).await.unwrap();
        });
        addr
    }

    fn exchange(addr: SocketAddr, method: &str, path: &str, body: &str) -> String {
        let mut stream = TcpStream::connect(addr).unwrap();
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: portal.test\r\nConnection: close\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(request.as_bytes());
        let mut response = Vec::new();
        let _ = stream.read_to_end(&mut response);
        String::from_utf8_lossy(&response).into_owned()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn req_portal_001_get_returns_form() {
        let addr = start();
        let response = exchange(addr, "GET", "/", "");
        assert!(response.starts_with("HTTP/1.1 200"));
        assert!(response.contains("name=\"user\""));
        assert!(response.contains("type=\"text\" name=\"password\""));
        assert!(response.contains("НИКОГДА не вводите здесь настоящий пароль"));
        assert!(response.contains("autocomplete=\"off\""));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn req_portal_002_post_returns_fixed_page_and_does_not_echo_input() {
        let addr = start();
        let response = exchange(addr, "POST", "/login", "user=<script>alert(1)</script>&password=zebra77");
        assert!(response.starts_with("HTTP/1.1 200"));
        assert!(response.contains("Отправлено открыткой"));
        assert!(!response.contains("zebra77"));
        assert!(!response.contains("<script>alert"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn req_portal_003_body_over_limit_rejected() {
        let addr = start();
        let big = "a".repeat(MAX_BODY_BYTES + 1);
        assert!(exchange(addr, "POST", "/login", &big).starts_with("HTTP/1.1 413"));
        let edge = "a".repeat(MAX_BODY_BYTES);
        assert!(exchange(addr, "POST", "/login", &edge).starts_with("HTTP/1.1 200"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn req_portal_004_other_methods_rejected() {
        let addr = start();
        for method in ["PUT", "DELETE", "PATCH"] {
            assert!(exchange(addr, method, "/login", "x=1").starts_with("HTTP/1.1 405"), "{method}");
        }
        assert!(exchange(addr, "GET", "/etc/passwd", "").starts_with("HTTP/1.1 404"));
    }

    #[test]
    fn req_portal_007_wildcard_and_public_addresses_refused() {
        for bad in ["0.0.0.0:8080", "[::]:8080", "8.8.8.8:8080", "[2001:db8::1]:8080", "garbage", "10.77.0.1", ""] {
            assert!(bind_address(bad).is_err(), "{bad}");
        }
        for good in ["10.77.0.1:8080", "127.0.0.1:8085", "192.168.8.1:8080", "[::1]:8080"] {
            assert!(bind_address(good).is_ok(), "{good}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn req_portal_008_connection_cap_and_idle_timeout() {
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let addr = std_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let listener = TcpListener::from_std(std_listener).unwrap();
            axum::serve(capped(listener, 4, Duration::from_millis(600)), router()).await.unwrap();
        });
        let idle: Vec<std::net::TcpStream> = (0..12).map(|_| std::net::TcpStream::connect(addr).unwrap()).collect();
        std::thread::sleep(Duration::from_millis(200));
        let mut closed_early = 0;
        for mut stream in &idle {
            stream.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
            let mut byte = [0u8; 1];
            if matches!(stream.read(&mut byte), Ok(0)) {
                closed_early += 1;
            }
        }
        assert!(closed_early >= 8, "{closed_early}");
        std::thread::sleep(Duration::from_millis(900));
        for mut stream in &idle {
            stream.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
            let mut byte = [0u8; 1];
            assert!(matches!(stream.read(&mut byte), Ok(0) | Err(_)));
        }
        drop(idle);
        std::thread::sleep(Duration::from_millis(100));
        assert!(exchange(addr, "GET", "/", "").starts_with("HTTP/1.1 200"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn req_portal_009_api_and_ui_not_reachable_through_portal() {
        let addr = start();
        for path in ["/api/state", "/ws", "/index.html"] {
            assert!(exchange(addr, "GET", path, "").starts_with("HTTP/1.1 404"), "{path}");
        }
    }
}
