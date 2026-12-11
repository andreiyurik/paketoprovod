use axum::{
    Router,
    body::Bytes,
    extract::DefaultBodyLimit,
    http::{StatusCode, header},
    response::IntoResponse,
    routing::get,
};
use std::net::SocketAddr;

pub const MAX_BODY_BYTES: usize = 4096;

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
<small>Поле открытое (не точки), чтобы браузер не предлагал сохранить настоящий пароль.</small></label>\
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
                "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'",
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
    let addr: SocketAddr = text.parse().map_err(|_| format!("bad portal address: {text}"))?;
    if addr.ip().is_unspecified() {
        return Err("portal must be bound to a specific lab address, not 0.0.0.0".to_string());
    }
    Ok(addr)
}

pub async fn serve(addr: SocketAddr) -> std::io::Result<()> {
    let listener = tokio::net::TcpListener::bind(addr).await?;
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
            let listener = tokio::net::TcpListener::from_std(std_listener).unwrap();
            axum::serve(listener, router()).await.unwrap();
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
    fn req_portal_007_wildcard_address_refused() {
        assert!(bind_address("0.0.0.0:8080").is_err());
        assert_eq!(bind_address("10.77.0.1:8080").unwrap().port(), 8080);
    }
}
