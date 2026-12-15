mod auth;
mod capture;
mod demo;
mod history;
mod kind;
mod lab;
mod parse;
mod portal;
mod reassembly;
#[cfg(test)]
mod reassembly_tests;
mod retransmission;
#[cfg(test)]
mod retransmission_tests;

use axum::{
    Json, Router,
    extract::{
        FromRequest, Request, State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
};
use auth::{Auth, Gate, Limits};
use history::Hub;
use lab::{Backend, Chaos, LabError, LabState, SharedLab};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::sync::broadcast::{Receiver, error::RecvError};
use tower_http::services::ServeDir;

enum Source {
    Live(String),
    Replay(PathBuf),
    Demo,
}

struct Config {
    source: Source,
    listen: String,
    ui_dir: PathBuf,
    control: bool,
    lab_ctl: String,
    portal: Option<String>,
    token_file: Option<PathBuf>,
}

#[derive(Clone)]
struct AppState {
    hub: Hub,
    lab: SharedLab,
    backend: Backend,
    auth: Arc<Auth>,
}

#[derive(Serialize)]
struct Snapshot {
    mode: String,
    chaos: Chaos,
    simulated: bool,
    control: bool,
    proxy: String,
    degraded: bool,
    chaos_unknown: bool,
    control_error: Option<String>,
    auth_required: bool,
}

struct ApiJson<T>(T);

impl<S: Send + Sync, T: DeserializeOwned> FromRequest<S> for ApiJson<T> {
    type Rejection = (StatusCode, Json<serde_json::Value>);

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(request, state).await {
            Ok(Json(value)) => Ok(ApiJson(value)),
            Err(rejection) => Err((
                rejection.status(),
                Json(serde_json::json!({ "error": rejection.body_text() })),
            )),
        }
    }
}

#[derive(Deserialize)]
struct ModeRequest {
    mode: String,
    #[serde(default)]
    confirm: bool,
}

fn usage() -> ! {
    eprintln!(
        "usage: paketod (--iface <name> | --replay <file.pcap> | --demo) [--listen <addr:port>] [--ui <dir>] [--control] [--lab-ctl <path>] [--portal <lab-ip:port>] [--token-file <path>]"
    );
    std::process::exit(2);
}

fn parse_args() -> Config {
    parse_args_from(std::env::args().skip(1))
}

fn parse_args_from(args: impl Iterator<Item = String>) -> Config {
    let mut source = None;
    let mut listen = "0.0.0.0:8077".to_string();
    let mut ui_dir = PathBuf::from("ui");
    let mut control = false;
    let mut lab_ctl = "/usr/bin/lab-ctl".to_string();
    let mut portal = None;
    let mut token_file = None;
    let mut args = args;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--iface" => source = Some(Source::Live(args.next().unwrap_or_else(|| usage()))),
            "--replay" => {
                source = Some(Source::Replay(PathBuf::from(
                    args.next().unwrap_or_else(|| usage()),
                )))
            }
            "--demo" => source = Some(Source::Demo),
            "--listen" => listen = args.next().unwrap_or_else(|| usage()),
            "--ui" => ui_dir = PathBuf::from(args.next().unwrap_or_else(|| usage())),
            "--control" => control = true,
            "--lab-ctl" => lab_ctl = args.next().unwrap_or_else(|| usage()),
            "--portal" => portal = Some(args.next().unwrap_or_else(|| usage())),
            "--token-file" => token_file = Some(PathBuf::from(args.next().unwrap_or_else(|| usage()))),
            _ => usage(),
        }
    }
    Config {
        source: source.unwrap_or_else(|| usage()),
        listen,
        ui_dir,
        control,
        lab_ctl,
        portal,
        token_file,
    }
}

fn choose_backend(config: &Config) -> (Backend, Option<String>) {
    match (&config.source, config.control) {
        (Source::Demo, _) => (Backend::Simulated, None),
        (_, true) if config.token_file.is_none() => (
            Backend::Disabled,
            Some("control disabled: start the agent with --token-file so that control is protected by the teacher password".to_string()),
        ),
        (_, true) => (Backend::LabCtl(config.lab_ctl.clone()), None),
        (_, false) => (Backend::Disabled, None),
    }
}

fn snapshot(state: &AppState) -> Snapshot {
    let lab = state.lab.lock().unwrap();
    Snapshot {
        mode: lab.mode.clone(),
        chaos: lab.chaos,
        simulated: state.backend.is_simulated(),
        control: state.backend.is_enabled() && lab.control_error.is_none(),
        degraded: lab.mode == "mitm" && matches!(lab.proxy.as_str(), "down" | "unknown"),
        chaos_unknown: lab.chaos_unknown,
        control_error: lab.control_error.clone(),
        proxy: lab.proxy.clone(),
        auth_required: state.auth.required(),
    }
}

fn respond(state: &AppState, result: Result<(), LabError>) -> (StatusCode, Json<serde_json::Value>) {
    match result {
        Ok(()) => (StatusCode::OK, Json(serde_json::json!(snapshot(state)))),
        Err(err) => (
            if err.is_failure() {
                StatusCode::BAD_GATEWAY
            } else {
                StatusCode::BAD_REQUEST
            },
            Json(serde_json::json!({ "error": err.message() })),
        ),
    }
}

async fn blocking(
    task: impl FnOnce() -> Result<(), LabError> + Send + 'static,
) -> Result<(), LabError> {
    tokio::task::spawn_blocking(task)
        .await
        .unwrap_or_else(|err| Err(LabError::Failed(format!("lab task failed: {err}"))))
}

async fn get_state(State(state): State<AppState>) -> impl IntoResponse {
    let backend = state.backend.clone();
    let lab = state.lab.clone();
    let _ = tokio::task::spawn_blocking(move || backend.refresh_health(&lab)).await;
    Json(snapshot(&state))
}

async fn post_auth_check() -> StatusCode {
    StatusCode::NO_CONTENT
}

async fn post_chaos(State(state): State<AppState>, ApiJson(chaos): ApiJson<Chaos>) -> impl IntoResponse {
    let (backend, lab) = (state.backend.clone(), state.lab.clone());
    let result = blocking(move || backend.set_chaos(&lab, chaos)).await;
    respond(&state, result)
}

async fn post_chaos_off(State(state): State<AppState>) -> impl IntoResponse {
    let (backend, lab) = (state.backend.clone(), state.lab.clone());
    let result = blocking(move || backend.clear_chaos(&lab)).await;
    respond(&state, result)
}

async fn post_mode(
    State(state): State<AppState>,
    ApiJson(request): ApiJson<ModeRequest>,
) -> impl IntoResponse {
    let (backend, lab) = (state.backend.clone(), state.lab.clone());
    let result = blocking(move || backend.set_mode(&lab, &request.mode, request.confirm)).await;
    respond(&state, result)
}

fn same_origin(headers: &axum::http::HeaderMap) -> bool {
    let Some(origin) = headers.get("origin") else {
        return true;
    };
    let host = headers.get("host").and_then(|h| h.to_str().ok()).unwrap_or("");
    origin
        .to_str()
        .ok()
        .and_then(|o| o.split_once("://").map(|(_, rest)| rest))
        .is_some_and(|o| o == host)
}

async fn ws_handler(
    ws: WebSocketUpgrade,
    headers: axum::http::HeaderMap,
    State(state): State<AppState>,
) -> axum::response::Response {
    if !same_origin(&headers) {
        return axum::http::StatusCode::FORBIDDEN.into_response();
    }
    ws.on_upgrade(move |socket| serve_client(socket, state.hub.attach()))
}

async fn serve_client(mut socket: WebSocket, attached: (Vec<Arc<str>>, Receiver<Arc<str>>)) {
    let (history, mut rx) = attached;
    for json in history {
        if socket.send(Message::text(json.to_string())).await.is_err() {
            return;
        }
    }
    loop {
        match rx.recv().await {
            Ok(json) => {
                if socket.send(Message::text(json.to_string())).await.is_err() {
                    break;
                }
            }
            Err(RecvError::Lagged(_)) => break,
            Err(RecvError::Closed) => break,
        }
    }
}

#[tokio::main]
async fn main() {
    let config = parse_args();
    let hub = Hub::new();
    let lab: SharedLab = Arc::new(Mutex::new(LabState::default()));
    let (backend, refusal) = choose_backend(&config);
    if let Some(message) = refusal {
        eprintln!("{message}");
        lab.lock().unwrap().control_error = Some(message);
    }
    let gate = config.token_file.clone().map_or(Gate::Open, Gate::TokenFile);
    let auth = Arc::new(Auth::new(gate, Limits::default()));
    if let Some(text) = &config.portal {
        match portal::bind_address(text) {
            Ok(addr) => {
                tokio::spawn(async move {
                    if let Err(err) = portal::serve(addr).await {
                        eprintln!("training portal stopped on {addr}: {err}");
                    }
                });
                println!("training portal on http://{addr}");
            }
            Err(err) => eprintln!("training portal disabled: {err}"),
        }
    }
    let capture_hub = hub.clone();
    let capture_lab = lab.clone();
    std::thread::spawn(move || {
        let result = match config.source {
            Source::Live(iface) => capture::run_live(capture_hub, &iface),
            Source::Replay(path) => capture::run_replay(capture_hub, &path),
            Source::Demo => capture::run_demo(capture_hub, capture_lab),
        };
        if let Err(err) = result {
            eprintln!("capture stopped: {err}");
            std::process::exit(1);
        }
    });
    let adopt_backend = backend.clone();
    let adopt_lab = lab.clone();
    let _ = tokio::task::spawn_blocking(move || adopt_backend.adopt_state(&adopt_lab)).await;
    let state = AppState { hub, lab, backend, auth };
    let app = router(state, config.ui_dir);
    let listener = tokio::net::TcpListener::bind(&config.listen)
        .await
        .unwrap_or_else(|err| {
            eprintln!("cannot listen on {}: {err}", config.listen);
            std::process::exit(1);
        });
    println!("paketod listening on http://{}", config.listen);
    axum::serve(listener, app.into_make_service_with_connect_info::<std::net::SocketAddr>())
        .await
        .unwrap();
}

fn state_changing_routes() -> Vec<(&'static str, axum::routing::MethodRouter<AppState>)> {
    vec![
        ("/api/auth/check", post(post_auth_check)),
        ("/api/chaos", post(post_chaos)),
        ("/api/chaos/off", post(post_chaos_off)),
        ("/api/mode", post(post_mode)),
    ]
}

fn router(state: AppState, ui_dir: PathBuf) -> Router {
    let protected = state_changing_routes()
        .into_iter()
        .fold(Router::new(), |router, (path, handler)| router.route(path, handler))
        .route_layer(axum::middleware::from_fn_with_state(state.auth.clone(), auth::require_auth));
    Router::new()
        .route("/ws", get(ws_handler))
        .route("/api/state", get(get_state))
        .merge(protected)
        .fallback_service(ServeDir::new(ui_dir))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn req_portal_005_disabled_by_default() {
        let config = parse_args_from(["--demo".to_string()].into_iter());
        assert!(config.portal.is_none());
        let config = parse_args_from(["--demo", "--portal", "10.77.0.1:8080"].map(String::from).into_iter());
        assert_eq!(config.portal.as_deref(), Some("10.77.0.1:8080"));
    }

    fn serve(backend: Backend) -> std::net::SocketAddr {
        serve_with(backend, LabState::default())
    }

    fn serve_with(backend: Backend, initial: LabState) -> std::net::SocketAddr {
        serve_full(backend, initial, Auth::open())
    }

    fn serve_full(backend: Backend, initial: LabState, auth: Auth) -> std::net::SocketAddr {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let state = AppState {
            hub: Hub::new(),
            lab: Arc::new(Mutex::new(initial)),
            backend,
            auth: Arc::new(auth),
        };
        let app = router(state, PathBuf::from("."));
        std::thread::spawn(move || {
            tokio::runtime::Runtime::new().unwrap().block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                axum::serve(listener, app.into_make_service_with_connect_info::<std::net::SocketAddr>())
                    .await
                    .unwrap();
            });
        });
        addr
    }

    fn http(addr: std::net::SocketAddr, method: &str, path: &str, content_type: &str, body: &str) -> (u16, String) {
        http_with(addr, method, path, content_type, body, "")
    }

    fn http_with(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        content_type: &str,
        body: &str,
        extra_header: &str,
    ) -> (u16, String) {
        use std::io::{Read, Write};
        let mut stream = std::net::TcpStream::connect(addr).unwrap();
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: x\r\nContent-Type: {content_type}\r\n{extra_header}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(request.as_bytes()).unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        let status = response.split(' ').nth(1).unwrap().parse().unwrap();
        let body = response.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
        (status, body)
    }

    const DUMMY_SECRET: &str = "dummy-test-secret-0001";

    fn token_path(name: &str, content: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("paketod-auth-{}-{name}", std::process::id()));
        std::fs::write(&path, content).unwrap();
        path
    }

    fn serve_token(name: &str, content: &str, limits: Limits) -> std::net::SocketAddr {
        let auth = Auth::new(Gate::TokenFile(token_path(name, content)), limits);
        serve_full(Backend::Simulated, LabState::default(), auth)
    }

    fn bearer(token: &str) -> String {
        format!("Authorization: Bearer {token}\r\n")
    }

    fn post_chaos_with(addr: std::net::SocketAddr, header: &str) -> (u16, String) {
        http_with(addr, "POST", "/api/chaos", "application/json", "{\"delay\":10,\"jitter\":0,\"loss\":0}", header)
    }

    #[test]
    fn req_auth_001_post_without_token_is_401() {
        let addr = serve_token("001", &format!("{DUMMY_SECRET}\n"), Limits::default());
        for path in ["/api/chaos", "/api/chaos/off", "/api/mode", "/api/auth/check"] {
            let (status, text) = http(addr, "POST", path, "application/json", "{}");
            assert_eq!(status, 401, "{path}");
            assert!(json_error(&text), "{text}");
        }
    }

    #[test]
    fn req_auth_002_wrong_token_is_401() {
        let addr = serve_token("002", &format!("{DUMMY_SECRET}\n"), Limits::default());
        let (status, text) = post_chaos_with(addr, &bearer("dummy-test-secret-0002"));
        assert_eq!(status, 401);
        assert!(json_error(&text), "{text}");
        let (status, _) = post_chaos_with(addr, "Authorization: Basic abc\r\n");
        assert_eq!(status, 401);
    }

    #[test]
    fn req_auth_003_correct_token_passes() {
        let addr = serve_token("003", &format!("{DUMMY_SECRET}\n"), Limits::default());
        let (status, _) = post_chaos_with(addr, &bearer(DUMMY_SECRET));
        assert_eq!(status, 200);
        let (status, _) = http_with(addr, "POST", "/api/auth/check", "application/json", "", &bearer(DUMMY_SECRET));
        assert_eq!(status, 204);
        let (status, _) = http_with(addr, "POST", "/api/chaos/off", "application/json", "", &bearer(DUMMY_SECRET));
        assert_eq!(status, 200);
    }

    #[test]
    fn req_auth_004_lockout_after_five_failures_then_recovers() {
        let addr = serve_token("004", &format!("{DUMMY_SECRET}\n"), Limits::default());
        for _ in 0..5 {
            assert_eq!(post_chaos_with(addr, &bearer("wrong")).0, 401);
        }
        let (status, text) = post_chaos_with(addr, &bearer("wrong"));
        assert_eq!(status, 429);
        assert!(json_error(&text), "{text}");
        assert!(text.contains("the correct password still works"), "{text}");
        assert_eq!(post_chaos_with(addr, &bearer(DUMMY_SECRET)).0, 200);
        assert_eq!(http_with(addr, "POST", "/api/auth/check", "application/json", "", &bearer(DUMMY_SECRET)).0, 204);
    }

    #[test]
    fn req_auth_016_every_state_changing_route_requires_the_token() {
        let auth = Auth::new(Gate::TokenFile(token_path("016", &format!("{DUMMY_SECRET}\n"))), Limits::default());
        let addr = serve_full(Backend::Simulated, LabState::default(), auth);
        let routes = state_changing_routes();
        assert!(routes.len() >= 4);
        for (path, _) in routes {
            let (status, _) = http(addr, "POST", path, "application/json", "{}");
            assert_eq!(status, 401, "{path}");
        }
    }

    #[test]
    fn req_auth_005_missing_token_file_fails_closed_503() {
        let missing = std::env::temp_dir().join(format!("paketod-auth-{}-absent", std::process::id()));
        let _ = std::fs::remove_file(&missing);
        let cases = [
            serve_full(Backend::Simulated, LabState::default(), Auth::new(Gate::TokenFile(missing), Limits::default())),
            serve_token("005-empty", "\n", Limits::default()),
        ];
        for addr in cases {
            let (status, text) = post_chaos_with(addr, &bearer(DUMMY_SECRET));
            assert_eq!(status, 503);
            assert!(json_error(&text), "{text}");
            let (status, text) = http(addr, "GET", "/api/state", "application/json", "");
            assert_eq!(status, 200);
            assert!(text.contains("\"auth_required\":true"), "{text}");
        }
    }

    #[test]
    fn req_auth_006_state_and_ws_readable_without_token() {
        let addr = serve_token("006", &format!("{DUMMY_SECRET}\n"), Limits::default());
        let (status, text) = http(addr, "GET", "/api/state", "application/json", "");
        assert_eq!(status, 200);
        assert!(text.contains("\"auth_required\":true"), "{text}");
        use std::io::{Read, Write};
        let mut stream = std::net::TcpStream::connect(addr).unwrap();
        stream
            .write_all(
                b"GET /ws HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
            )
            .unwrap();
        let mut head = [0u8; 12];
        stream.read_exact(&mut head).unwrap();
        assert_eq!(&head, b"HTTP/1.1 101");
    }

    #[test]
    fn req_auth_007_control_without_token_file_is_disabled() {
        let config = parse_args_from(["--iface", "br-lab", "--control"].map(String::from).into_iter());
        let (backend, refusal) = choose_backend(&config);
        assert!(!backend.is_enabled());
        assert!(refusal.is_some_and(|m| m.contains("--token-file")));
        let config = parse_args_from(["--iface", "br-lab", "--control", "--token-file", "/x"].map(String::from).into_iter());
        let (backend, refusal) = choose_backend(&config);
        assert!(backend.is_enabled() && refusal.is_none());
        let initial = LabState {
            control_error: Some("control disabled: start the agent with --token-file".into()),
            ..LabState::default()
        };
        let addr = serve_with(Backend::Disabled, initial);
        let (_, text) = http(addr, "GET", "/api/state", "application/json", "");
        assert!(text.contains("\"control\":false"), "{text}");
        assert!(text.contains("--token-file"), "{text}");
    }

    #[test]
    fn req_auth_008_demo_mode_needs_no_token() {
        let config = parse_args_from(["--demo", "--control"].map(String::from).into_iter());
        let (backend, refusal) = choose_backend(&config);
        assert!(backend.is_simulated() && refusal.is_none());
        let addr = serve(Backend::Simulated);
        assert_eq!(post_chaos_with(addr, "").0, 200);
        let (_, text) = http(addr, "GET", "/api/state", "application/json", "");
        assert!(text.contains("\"auth_required\":false"), "{text}");
        assert_eq!(http(addr, "POST", "/api/auth/check", "application/json", "").0, 204);
    }

    #[test]
    fn req_auth_009_token_never_appears_in_responses() {
        let limits = Limits {
            max_failures: 2,
            ..Limits::default()
        };
        let addr = serve_token("009", &format!("{DUMMY_SECRET}\n"), limits);
        let probe = "dummy-probe-value-xyz";
        let mut texts = Vec::new();
        for header in [bearer(probe), bearer(probe), bearer(probe), bearer(DUMMY_SECRET)] {
            let (_, text) = post_chaos_with(addr, &header);
            texts.push(text);
        }
        texts.push(http(addr, "GET", "/api/state", "application/json", "").1);
        for text in texts {
            assert!(!text.contains(probe), "{text}");
            assert!(!text.contains(DUMMY_SECRET), "{text}");
        }
    }

    fn json_error(body: &str) -> bool {
        let body = body.trim_start_matches(|c: char| c.is_ascii_hexdigit() || c.is_whitespace());
        serde_json::from_str::<serde_json::Value>(body.trim_end_matches(|c: char| c == '0' || c.is_whitespace()))
            .is_ok_and(|v| v["error"].is_string())
    }

    #[test]
    fn req_lab_014_malformed_bodies_give_json_errors() {
        let addr = serve(Backend::Simulated);
        for (path, content_type, body) in [
            ("/api/mode", "application/json", "{not json"),
            ("/api/mode", "application/json", "{\"mode\": 5}"),
            ("/api/mode", "application/json", "{}"),
            ("/api/mode", "text/plain", "{\"mode\":\"passive\"}"),
            ("/api/chaos", "application/json", "{\"delay\": \"x\", \"jitter\": 0, \"loss\": 0}"),
        ] {
            let (status, text) = http(addr, "POST", path, content_type, body);
            assert!((400..500).contains(&status), "{path} {body}: {status}");
            assert!(json_error(&text), "{path} {body}: {text}");
        }
    }

    #[test]
    fn req_lab_015_failed_mitm_returns_json_error_and_state_stays_passive() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("paketod-api-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("lab-ctl");
        std::fs::write(
            &path,
            "#!/bin/sh\ncase \"$1\" in mitm) echo 'proxy is not accepting connections' >&2; exit 1;; *) printf 'mode=passive\\nproxy=none\\nnetem=none\\n';; esac\n",
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        let addr = serve(Backend::LabCtl(path.to_string_lossy().to_string()));
        let (status, text) = http(addr, "POST", "/api/mode", "application/json", "{\"mode\":\"mitm\",\"confirm\":true}");
        assert_eq!(status, 502);
        assert!(text.contains("proxy is not accepting connections"), "{text}");
        let (status, text) = http(addr, "GET", "/api/state", "application/json", "");
        assert_eq!(status, 200);
        assert!(text.contains("\"mode\":\"passive\""), "{text}");
    }

    #[test]
    fn req_lab_016_degraded_proxy_is_visible_in_api_state() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("paketod-deg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("lab-ctl");
        std::fs::write(
            &path,
            "#!/bin/sh\ncase \"$1\" in status) printf 'mode=mitm\\nproxy=down\\nnetem=none\\n';; esac\n",
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        let initial = LabState {
            mode: "mitm".into(),
            proxy: "ok".into(),
            ..LabState::default()
        };
        let addr = serve_with(Backend::LabCtl(path.to_string_lossy().to_string()), initial);
        let (_, text) = http(addr, "GET", "/api/state", "application/json", "");
        assert!(text.contains("\"degraded\":true"), "{text}");
        assert!(text.contains("\"proxy\":\"down\""), "{text}");
    }

    #[test]
    fn req_lab_023_unavailable_control_and_unknown_chaos_are_visible() {
        let initial = LabState {
            chaos_unknown: true,
            control_error: Some("lab-ctl unavailable: cannot run".into()),
            ..LabState::default()
        };
        let addr = serve_with(Backend::LabCtl("/nonexistent/lab-ctl".into()), initial);
        let (status, text) = http(addr, "GET", "/api/state", "application/json", "");
        assert_eq!(status, 200);
        assert!(text.contains("\"control\":false"), "{text}");
        assert!(text.contains("\"chaos_unknown\":true"), "{text}");
        assert!(text.contains("lab-ctl unavailable"), "{text}");
    }
}
