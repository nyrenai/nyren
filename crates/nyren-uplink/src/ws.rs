//! The uplink over a WebSocket with TLS (`wss://`), for a control plane a Worker terminates.
//! One text frame per NDJSON line, without its newline, both ways; the lines are the same as
//! over TCP. The session above sees a byte stream: [`Ws::connect`] bridges it to the socket.

use std::io;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use rustls::ClientConfig;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};
use tokio::time::Instant;
use tokio_tungstenite::tungstenite;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::{Connector, MaybeTlsStream, WebSocketStream};
use tracing::{debug, warn};

use crate::{BoxFuture, Conn, Transport};

/// The daemon's machine id (`/etc/machine-id`, the messages' `vm_id`) in the upgrade request.
pub const MACHINE_ID_HEADER: &str = "x-nyren-machine-id";
pub const AGENT_VERSION_HEADER: &str = "x-nyren-agent-version";
/// A ping goes out at this interval.
pub const PING_EVERY: Duration = Duration::from_secs(20);
/// With no frame of any kind from the control plane for this long, the link is dropped.
pub const DEAD_AFTER: Duration = Duration::from_secs(60);

const MAX_LINE: usize = nyren_proto::MAX_LINE_BYTES;

/// Certificate roots: the compiled-in webpki roots and the system store. Verification is
/// always on.
pub fn tls_config() -> Arc<ClientConfig> {
    static CFG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    CFG.get_or_init(|| {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let native = rustls_native_certs::load_native_certs();
        let (added, _) = roots.add_parsable_certificates(native.certs);
        debug!("tls: {added} system roots");
        with_roots(roots)
    })
    .clone()
}

// ring keeps the build free of cmake and the binary small; X25519 stays available.
#[allow(deprecated)]
pub fn with_roots(roots: rustls::RootCertStore) -> Arc<ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    Arc::new(
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("ring supports the default protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// The control plane answered the upgrade with an HTTP status instead of switching protocols.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub status: u16,
    /// The control plane's own message (`{"error":{"message":…}}`), printable and cut short.
    pub message: Option<String>,
}

impl Refused {
    pub fn new(status: u16, body: Option<&[u8]>) -> Self {
        let message = body
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(b).ok())
            .and_then(|v| v.get("error")?.get("message")?.as_str().map(str::to_owned))
            .map(|m| {
                m.chars()
                    .filter(|c| !c.is_control())
                    .take(200)
                    .collect::<String>()
            })
            .filter(|m| !m.trim().is_empty());
        Refused { status, message }
    }

    /// What the status means for this machine, in plain words.
    pub fn reason(&self) -> &'static str {
        match self.status {
            401 => "the licence key is missing or not recognised",
            403 => {
                "the licence key is not valid for this machine, or this machine id is registered to another organisation"
            }
            409 => {
                "another machine with the same machine id (/etc/machine-id) is connected; a VM cloned from a template keeps the template's id"
            }
            426 | 400 => "the address is not a nyren control plane uplink",
            429 => "too many connection attempts; retrying",
            s if s >= 500 => "the control plane is unavailable; retrying",
            _ => "the control plane refused the connection",
        }
    }
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HTTP {}: {}", self.status, self.reason())?;
        if let Some(m) = &self.message {
            write!(f, " (control plane: {m})")?;
        }
        Ok(())
    }
}

impl std::error::Error for Refused {}

pub struct Ws {
    pub url: String,
    pub licence_key: Option<String>,
    pub vm_id: String,
    pub agent_version: String,
    pub tls: Arc<ClientConfig>,
    pub ping_every: Duration,
    pub dead_after: Duration,
}

impl Ws {
    pub fn new(
        url: impl Into<String>,
        licence_key: Option<String>,
        vm_id: impl Into<String>,
    ) -> Self {
        Ws {
            url: url.into(),
            licence_key,
            vm_id: vm_id.into(),
            agent_version: env!("CARGO_PKG_VERSION").into(),
            tls: tls_config(),
            ping_every: PING_EVERY,
            dead_after: DEAD_AFTER,
        }
    }
}

fn header(v: &str) -> io::Result<HeaderValue> {
    HeaderValue::from_str(v).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
}

impl Transport for Ws {
    fn connect(&self) -> BoxFuture<'_, io::Result<Box<dyn Conn>>> {
        Box::pin(async move {
            let mut req = self
                .url
                .as_str()
                .into_client_request()
                .map_err(io::Error::other)?;
            let h = req.headers_mut();
            if let Some(key) = &self.licence_key {
                h.insert("authorization", header(&format!("Bearer {key}"))?);
            }
            h.insert(MACHINE_ID_HEADER, header(&self.vm_id)?);
            h.insert(AGENT_VERSION_HEADER, header(&self.agent_version)?);
            let (ws, _) = tokio_tungstenite::connect_async_tls_with_config(
                req,
                None,
                true,
                Some(Connector::Rustls(self.tls.clone())),
            )
            .await
            .map_err(|e| match e {
                tungstenite::Error::Http(res) => {
                    io::Error::other(Refused::new(res.status().as_u16(), res.body().as_deref()))
                }
                e => io::Error::other(e),
            })?;
            let (ours, theirs) = tokio::io::duplex(2 * MAX_LINE);
            tokio::spawn(pump(ws, theirs, self.ping_every, self.dead_after));
            Ok(Box::new(ours) as Box<dyn Conn>)
        })
    }
}

/// Lines written by the session go out as frames, frames come back as lines. Returns, and so
/// ends the session's stream, when either side closes or the link goes quiet.
async fn pump(
    ws: WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>,
    io: DuplexStream,
    ping_every: Duration,
    dead_after: Duration,
) {
    let (mut sink, mut stream) = ws.split();
    let (r, mut w) = tokio::io::split(io);
    let mut r = BufReader::new(r);
    let mut ping = tokio::time::interval_at(Instant::now() + ping_every, ping_every);
    let mut seen = Instant::now();
    let mut buf = Vec::new();
    let why = loop {
        buf.clear();
        tokio::select! {
            n = r.read_until(b'\n', &mut buf) => {
                match n {
                    Ok(0) | Err(_) => {
                        let close = CloseFrame { code: CloseCode::Normal, reason: "".into() };
                        let _ = sink.send(Message::Close(Some(close))).await;
                        break "session ended".to_owned();
                    }
                    Ok(_) => {}
                }
                if buf.last() == Some(&b'\n') {
                    buf.pop();
                }
                let text = match String::from_utf8(std::mem::take(&mut buf)) {
                    Ok(t) => t,
                    Err(_) => continue,
                };
                if let Err(e) = sink.send(Message::text(text)).await {
                    break format!("send: {e}");
                }
            }
            m = stream.next() => {
                seen = Instant::now();
                let data = match m {
                    Some(Ok(Message::Text(t))) => t.as_bytes().to_vec(),
                    Some(Ok(Message::Binary(b))) => b.to_vec(),
                    Some(Ok(Message::Close(c))) => break format!("closed by the control plane: {c:?}"),
                    Some(Ok(_)) => continue,
                    Some(Err(e)) => break format!("read: {e}"),
                    None => break "closed".into(),
                };
                if let Err(e) = forward(&mut w, &data).await {
                    break format!("session: {e}");
                }
            }
            _ = ping.tick() => {
                if seen.elapsed() >= dead_after {
                    break format!("nothing from the control plane for {}s", dead_after.as_secs());
                }
                if let Err(e) = sink.send(Message::Ping(Vec::new().into())).await {
                    break format!("ping: {e}");
                }
            }
        }
    };
    debug!("websocket link ended: {why}");
}

/// Each line of a frame to the session, newline-terminated; an oversized line is dropped.
async fn forward(w: &mut (impl AsyncWriteExt + Unpin), data: &[u8]) -> io::Result<()> {
    for line in data.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
        if line.len() + 1 > MAX_LINE {
            warn!("dropped an oversized frame from the control plane");
            continue;
        }
        let mut out = Vec::with_capacity(line.len() + 1);
        out.extend_from_slice(line);
        out.push(b'\n');
        w.write_all(&out).await?;
    }
    Ok(())
}
