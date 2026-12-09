mod capture;
mod demo;
mod parse;

use axum::{
    Router,
    extract::{
        State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    response::IntoResponse,
    routing::get,
};
use std::path::PathBuf;
use tokio::sync::broadcast::{self, Receiver, Sender, error::RecvError};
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
}

fn usage() -> ! {
    eprintln!("usage: paketod (--iface <name> | --replay <file.pcap> | --demo) [--listen <addr:port>] [--ui <dir>]");
    std::process::exit(2);
}

fn parse_args() -> Config {
    let mut source = None;
    let mut listen = "0.0.0.0:8077".to_string();
    let mut ui_dir = PathBuf::from("ui");
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--iface" => source = Some(Source::Live(args.next().unwrap_or_else(|| usage()))),
            "--replay" => {
                source = Some(Source::Replay(PathBuf::from(args.next().unwrap_or_else(|| usage()))))
            }
            "--demo" => source = Some(Source::Demo),
            "--listen" => listen = args.next().unwrap_or_else(|| usage()),
            "--ui" => ui_dir = PathBuf::from(args.next().unwrap_or_else(|| usage())),
            _ => usage(),
        }
    }
    Config {
        source: source.unwrap_or_else(|| usage()),
        listen,
        ui_dir,
    }
}

async fn ws_handler(ws: WebSocketUpgrade, State(tx): State<Sender<String>>) -> impl IntoResponse {
    ws.on_upgrade(move |socket| serve_client(socket, tx.subscribe()))
}

async fn serve_client(mut socket: WebSocket, mut rx: Receiver<String>) {
    loop {
        match rx.recv().await {
            Ok(json) => {
                if socket.send(Message::text(json)).await.is_err() {
                    break;
                }
            }
            Err(RecvError::Lagged(_)) => continue,
            Err(RecvError::Closed) => break,
        }
    }
}

#[tokio::main]
async fn main() {
    let config = parse_args();
    let (tx, _) = broadcast::channel::<String>(1024);
    let capture_tx = tx.clone();
    std::thread::spawn(move || {
        let result = match config.source {
            Source::Live(iface) => capture::run_live(capture_tx, &iface),
            Source::Replay(path) => capture::run_replay(capture_tx, &path),
            Source::Demo => capture::run_demo(capture_tx),
        };
        if let Err(err) = result {
            eprintln!("capture stopped: {err}");
            std::process::exit(1);
        }
    });
    let app = Router::new()
        .route("/ws", get(ws_handler))
        .fallback_service(ServeDir::new(config.ui_dir))
        .with_state(tx);
    let listener = tokio::net::TcpListener::bind(&config.listen)
        .await
        .unwrap_or_else(|err| {
            eprintln!("cannot listen on {}: {err}", config.listen);
            std::process::exit(1);
        });
    println!("paketod listening on http://{}", config.listen);
    axum::serve(listener, app).await.unwrap();
}
