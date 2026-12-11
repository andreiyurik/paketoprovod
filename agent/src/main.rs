mod capture;
mod demo;
mod history;
mod lab;
mod parse;
mod portal;
mod reassembly;
#[cfg(test)]
mod reassembly_tests;

use axum::{
    Json, Router,
    extract::{
        State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
};
use history::Hub;
use lab::{Backend, Chaos, LabState, SharedLab};
use serde::{Deserialize, Serialize};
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
}

#[derive(Clone)]
struct AppState {
    hub: Hub,
    lab: SharedLab,
    backend: Backend,
}

#[derive(Serialize)]
struct Snapshot {
    mode: String,
    chaos: Chaos,
    simulated: bool,
    control: bool,
}

#[derive(Deserialize)]
struct ModeRequest {
    mode: String,
    #[serde(default)]
    confirm: bool,
}

fn usage() -> ! {
    eprintln!(
        "usage: paketod (--iface <name> | --replay <file.pcap> | --demo) [--listen <addr:port>] [--ui <dir>] [--control] [--lab-ctl <path>] [--portal <lab-ip:port>]"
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
    }
}

fn snapshot(state: &AppState) -> Snapshot {
    let lab = state.lab.lock().unwrap();
    Snapshot {
        mode: lab.mode.clone(),
        chaos: lab.chaos,
        simulated: state.backend.is_simulated(),
        control: state.backend.is_enabled(),
    }
}

fn respond(state: &AppState, result: Result<(), String>) -> (StatusCode, Json<serde_json::Value>) {
    match result {
        Ok(()) => (StatusCode::OK, Json(serde_json::json!(snapshot(state)))),
        Err(message) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": message })),
        ),
    }
}

async fn get_state(State(state): State<AppState>) -> impl IntoResponse {
    Json(snapshot(&state))
}

async fn post_chaos(State(state): State<AppState>, Json(chaos): Json<Chaos>) -> impl IntoResponse {
    let result = state.backend.set_chaos(&state.lab, chaos);
    respond(&state, result)
}

async fn post_chaos_off(State(state): State<AppState>) -> impl IntoResponse {
    let result = state.backend.clear_chaos(&state.lab);
    respond(&state, result)
}

async fn post_mode(
    State(state): State<AppState>,
    Json(request): Json<ModeRequest>,
) -> impl IntoResponse {
    let result = state.backend.set_mode(&state.lab, &request.mode, request.confirm);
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
    let backend = match (&config.source, config.control) {
        (Source::Demo, _) => Backend::Simulated,
        (_, true) => Backend::LabCtl(config.lab_ctl.clone()),
        (_, false) => Backend::Disabled,
    };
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
    let state = AppState { hub, lab, backend };
    let app = Router::new()
        .route("/ws", get(ws_handler))
        .route("/api/state", get(get_state))
        .route("/api/chaos", post(post_chaos))
        .route("/api/chaos/off", post(post_chaos_off))
        .route("/api/mode", post(post_mode))
        .fallback_service(ServeDir::new(config.ui_dir))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind(&config.listen)
        .await
        .unwrap_or_else(|err| {
            eprintln!("cannot listen on {}: {err}", config.listen);
            std::process::exit(1);
        });
    println!("paketod listening on http://{}", config.listen);
    axum::serve(listener, app).await.unwrap();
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
}
