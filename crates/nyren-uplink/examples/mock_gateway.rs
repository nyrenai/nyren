//! A minimal control plane for local runs: prints every line a VM sends and sends commands typed on stdin.
//!
//! `cargo run -p nyren-uplink --example mock_gateway -- 0.0.0.0:7070` (NDJSON over TCP), or
//! `-- --wss 0.0.0.0:7443 cert.pem key.pem` (the `wss://` uplink: one text frame per line).
//!
//! stdin: `thaw|kill|stop_unit|freeze <incident_id>`, `licence valid|grace|invalid|off`
//! (answer every `licence_request` that way from now on, and once right away), or a raw JSON line.

use std::sync::Arc;

use futures_util::{SinkExt, StreamExt};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, mpsc};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};

type Writer = Arc<Mutex<Option<mpsc::UnboundedSender<String>>>>;

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (addr, tls) = match args.as_slice() {
        [flag, addr, cert, key] if flag == "--wss" => (addr.clone(), Some(acceptor(cert, key))),
        [addr] => (addr.clone(), None),
        _ => ("0.0.0.0:7070".to_owned(), None),
    };
    let listener = TcpListener::bind(&addr).await?;
    eprintln!(
        "listening on {addr}{}",
        if tls.is_some() { " (wss)" } else { "" }
    );
    let current: Writer = Arc::default();
    let licence: Arc<Mutex<Option<&'static str>>> = Arc::default();

    let writer = current.clone();
    let mode = licence.clone();
    tokio::spawn(async move {
        let mut stdin = BufReader::new(tokio::io::stdin()).lines();
        let mut n = 0;
        while let Ok(Some(input)) = stdin.next_line().await {
            let input = input.trim();
            if input.is_empty() {
                continue;
            }
            let line = if input.starts_with('{') {
                input.to_owned()
            } else {
                let mut parts = input.split_whitespace();
                let (Some(action), Some(incident)) = (parts.next(), parts.next()) else {
                    eprintln!("usage: thaw|kill|stop_unit|freeze <incident_id>");
                    continue;
                };
                if action == "licence" {
                    let m = match incident {
                        "valid" => Some("valid"),
                        "grace" => Some("grace"),
                        "invalid" => Some("invalid"),
                        _ => None,
                    };
                    *mode.lock().await = m;
                    eprintln!("licence answers: {}", m.unwrap_or("off"));
                    let Some(line) = m.map(licence_line) else {
                        continue;
                    };
                    send(&writer, line).await;
                    continue;
                }
                n += 1;
                serde_json::json!({
                    "v": 1,
                    "msg": "command",
                    "command_id": format!("cmd-{n:04}"),
                    "incident_id": incident,
                    "action": action,
                })
                .to_string()
            };
            send(&writer, line).await;
        }
    });

    loop {
        let (stream, peer) = listener.accept().await?;
        eprintln!("connected: {peer}");
        let (tx, rx) = mpsc::unbounded_channel();
        *current.lock().await = Some(tx.clone());
        let mode = licence.clone();
        let tls = tls.clone();
        tokio::spawn(async move {
            let res = match tls {
                Some(tls) => serve_wss(stream, tls, rx, tx, mode).await,
                None => serve_tcp(stream, rx, tx, mode)
                    .await
                    .map_err(|e| e.to_string()),
            };
            eprintln!("disconnected: {peer} {res:?}");
        });
    }
}

fn acceptor(cert: &str, key: &str) -> tokio_rustls::TlsAcceptor {
    let certs = CertificateDer::pem_file_iter(cert)
        .expect("cert")
        .collect::<Result<Vec<_>, _>>()
        .expect("cert");
    let key = PrivateKeyDer::from_pem_file(key).expect("key");
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("cert and key");
    tokio_rustls::TlsAcceptor::from(Arc::new(cfg))
}

async fn on_line(
    line: &str,
    tx: &mpsc::UnboundedSender<String>,
    mode: &Mutex<Option<&'static str>>,
) {
    println!("<< {line}");
    if line.contains("\"licence_request\"")
        && let Some(m) = *mode.lock().await
    {
        let l = licence_line(m);
        println!(">> {l}");
        let _ = tx.send(l);
    }
}

async fn serve_tcp(
    stream: TcpStream,
    mut rx: mpsc::UnboundedReceiver<String>,
    tx: mpsc::UnboundedSender<String>,
    mode: Arc<Mutex<Option<&'static str>>>,
) -> std::io::Result<()> {
    let (r, mut w) = stream.into_split();
    tokio::spawn(async move {
        while let Some(line) = rx.recv().await {
            if w.write_all(format!("{line}\n").as_bytes()).await.is_err() {
                break;
            }
        }
    });
    read_lines(r, &tx, &mode).await
}

async fn read_lines(
    r: impl AsyncRead + Unpin,
    tx: &mpsc::UnboundedSender<String>,
    mode: &Mutex<Option<&'static str>>,
) -> std::io::Result<()> {
    let mut lines = BufReader::new(r).lines();
    while let Some(line) = lines.next_line().await? {
        on_line(&line, tx, mode).await;
    }
    Ok(())
}

/// One text frame per line, as the daemon's `wss://` uplink speaks it.
async fn serve_wss(
    stream: TcpStream,
    tls: tokio_rustls::TlsAcceptor,
    mut rx: mpsc::UnboundedReceiver<String>,
    tx: mpsc::UnboundedSender<String>,
    mode: Arc<Mutex<Option<&'static str>>>,
) -> Result<(), String> {
    let tls = tls.accept(stream).await.map_err(|e| e.to_string())?;
    let ws = tokio_tungstenite::accept_hdr_async(tls, |req: &Request, res: Response| {
        let h = |n: &str| {
            req.headers()
                .get(n)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("-")
        };
        let auth = if h("authorization").starts_with("Bearer ") {
            "Bearer (set)"
        } else {
            "none"
        };
        eprintln!(
            "upgrade {} authorization={auth} machine-id={} agent-version={}",
            req.uri(),
            h(nyren_uplink::MACHINE_ID_HEADER),
            h(nyren_uplink::AGENT_VERSION_HEADER)
        );
        Ok(res)
    })
    .await
    .map_err(|e| e.to_string())?;
    let (mut sink, mut stream) = ws.split();
    tokio::spawn(async move {
        while let Some(line) = rx.recv().await {
            if sink.send(Message::text(line)).await.is_err() {
                break;
            }
        }
    });
    while let Some(m) = stream.next().await {
        match m.map_err(|e| e.to_string())? {
            Message::Text(t) => on_line(t.as_str(), &tx, &mode).await,
            Message::Close(c) => return Err(format!("closed {c:?}")),
            _ => {}
        }
    }
    Ok(())
}

fn licence_line(mode: &str) -> String {
    let (valid, grace) = match mode {
        "valid" => (true, false),
        "grace" => (false, true),
        _ => (false, false),
    };
    serde_json::json!({
        "v": 1,
        "msg": "licence",
        "vm_id": "mock",
        "valid": valid,
        "grace": grace,
        "detail": format!("mock control plane: {mode}"),
    })
    .to_string()
}

async fn send(writer: &Writer, line: String) {
    match writer.lock().await.as_ref() {
        Some(tx) => {
            println!(">> {line}");
            if tx.send(line).is_err() {
                eprintln!("send failed: VM gone");
            }
        }
        None => eprintln!("no VM connected"),
    }
}
