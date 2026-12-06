//! The uplink over `wss://` against a local TLS WebSocket server with a throwaway CA.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use nyren_proto::{CommandAction, Down, Up, decode_line, encode_line};
use nyren_uplink::{
    Call, Config, Conn, MACHINE_ID_HEADER, RecordingContain, Refused, Transport, Uplink, Ws,
    with_roots,
};
use rcgen::{CertificateParams, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};

const WAIT: Duration = Duration::from_secs(5);

struct Pki {
    acceptor: TlsAcceptor,
    client: Arc<rustls::ClientConfig>,
}

#[allow(deprecated)]
fn pki() -> Pki {
    let key = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let der: CertificateDer<'static> = cert.der().clone();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der.clone()).unwrap();
    let server = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![der],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    )
    .unwrap();
    Pki {
        acceptor: TlsAcceptor::from(Arc::new(server)),
        client: with_roots(roots),
    }
}

type Sock = WebSocketStream<TlsStream<TcpStream>>;

/// Accepts one upgrade; returns the socket and the request's (authorization, machine id).
async fn accept(l: &TcpListener, pki: &Pki) -> (Sock, Option<String>, Option<String>) {
    let (tcp, _) = timeout(WAIT, l.accept()).await.unwrap().unwrap();
    let tls = pki.acceptor.accept(tcp).await.unwrap();
    let seen = Arc::new(Mutex::new((None, None)));
    let s = seen.clone();
    let ws = tokio_tungstenite::accept_hdr_async(tls, move |req: &Request, res: Response| {
        let h = |n: &str| {
            req.headers()
                .get(n)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
        };
        *s.lock().unwrap() = (h("authorization"), h(MACHINE_ID_HEADER));
        Ok(res)
    })
    .await
    .unwrap();
    let (a, m) = seen.lock().unwrap().clone();
    (ws, a, m)
}

async fn next_text(ws: &mut Sock) -> String {
    loop {
        match timeout(WAIT, ws.next()).await.unwrap().unwrap().unwrap() {
            Message::Text(t) => return t.to_string(),
            Message::Close(c) => panic!("closed: {c:?}"),
            _ => {}
        }
    }
}

async fn next_up(ws: &mut Sock) -> Up {
    let t = next_text(ws).await;
    assert!(
        !t.ends_with('\n'),
        "a frame carries the line without its newline"
    );
    decode_line(t.as_bytes()).unwrap()
}

async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    (l, format!("wss://localhost:{port}/v1/uplink"))
}

fn ws(url: &str, pki: &Pki) -> Ws {
    let mut w = Ws::new(url, Some("nyren_lic_test".into()), "vm-test");
    w.tls = pki.client.clone();
    w
}

fn fixtures() -> Vec<(String, String)> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../nyren-proto/fixtures");
    let mut out: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .map(|p| {
            let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
            (
                p.file_name().unwrap().to_string_lossy().into_owned(),
                v.to_string(),
            )
        })
        .collect();
    out.sort();
    assert!(out.len() > 20);
    out
}

#[tokio::test]
async fn every_fixture_round_trips_one_frame_per_line() {
    let pki = pki();
    let (l, url) = listener().await;
    let t = ws(&url, &pki);
    let (conn, server) = tokio::join!(t.connect(), accept(&l, &pki));
    let mut conn: Box<dyn Conn> = conn.unwrap();
    let (mut sock, auth, machine) = server;
    assert_eq!(auth.as_deref(), Some("Bearer nyren_lic_test"));
    assert_eq!(machine.as_deref(), Some("vm-test"));

    let all = fixtures();
    for (_, line) in &all {
        conn.write_all(format!("{line}\n").as_bytes())
            .await
            .unwrap();
    }
    for (name, line) in &all {
        assert_eq!(&next_text(&mut sock).await, line, "{name} up");
    }

    let (r, _w) = tokio::io::split(conn);
    let mut lines = BufReader::new(r).lines();
    for (_, line) in &all {
        sock.send(Message::text(line.clone())).await.unwrap();
    }
    // A frame with a trailing newline, and a binary frame, read the same.
    sock.send(Message::text(format!("{}\n", all[0].1)))
        .await
        .unwrap();
    sock.send(Message::binary(all[1].1.clone().into_bytes()))
        .await
        .unwrap();
    for (name, line) in all.iter().chain(&all[..2]) {
        let got = timeout(WAIT, lines.next_line())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(&got, line, "{name} down");
    }
}

#[tokio::test]
async fn untrusted_certificate_is_refused() {
    let pki = pki();
    let other = self::pki();
    let (l, url) = listener().await;
    let t = ws(&url, &other);
    let server = tokio::spawn(async move {
        let (tcp, _) = l.accept().await.unwrap();
        let _ = pki.acceptor.accept(tcp).await;
    });
    assert!(timeout(WAIT, t.connect()).await.unwrap().is_err());
    server.await.unwrap();
}

fn cfg(url: &str) -> Config {
    let mut c = Config::new(url);
    c.heartbeat_every = Duration::from_millis(50);
    c.backoff_min = Duration::from_millis(20);
    c.backoff_max = Duration::from_millis(100);
    c.machine_id_path = "/nonexistent/machine-id".into();
    c.fallback_vm_id = "vm-test".into();
    c
}

fn batch(n: u64) -> nyren_proto::NyrenEvent {
    nyren_proto::NyrenEvent::new(
        format!("evt-{n}"),
        "2026-12-03T12:00:00.000Z",
        "vm-test",
        nyren_proto::EventBody::SignalBatch(nyren_proto::SignalBatch {
            window_ms: 250,
            counts: Default::default(),
            score: 0.1,
        }),
    )
}

#[tokio::test]
async fn uplink_over_wss_heartbeats_commands_and_reconnects_without_loss() {
    let pki = pki();
    let (l, url) = listener().await;
    let rec = Arc::new(Mutex::new(RecordingContain::default()));
    let up = Uplink::with_transport(cfg(&url), ws(&url, &pki), rec.clone());

    let (mut sock, _, _) = accept(&l, &pki).await;
    let mut first = None;
    while first.is_none() {
        if let Up::Heartbeat(h) = next_up(&mut sock).await {
            first = Some(h.seq);
        }
    }

    sock.send(Message::text(
        String::from_utf8(encode_line(&Down::command(
            "c1",
            "inc-1",
            CommandAction::Thaw,
        )))
        .unwrap()
        .trim_end()
        .to_owned(),
    ))
    .await
    .unwrap();
    loop {
        if let Up::Reply(r) = next_up(&mut sock).await {
            assert_eq!(r.command_id, "c1");
            break;
        }
    }
    assert!(matches!(rec.lock().unwrap().calls[0], Call::Act { .. }));

    // The control plane goes away; events made meanwhile arrive once, in order, after reconnect.
    drop(sock);
    tokio::time::sleep(Duration::from_millis(200)).await;
    for n in 0..20 {
        up.send_event(batch(n));
    }
    let (mut sock, _, _) = accept(&l, &pki).await;
    let mut got = Vec::new();
    while got.len() < 20 {
        if let Up::Event(e) = next_up(&mut sock).await {
            got.push(e.event.event_id.clone());
        }
    }
    assert_eq!(got, (0..20).map(|n| format!("evt-{n}")).collect::<Vec<_>>());
    loop {
        if let Up::Heartbeat(h) = next_up(&mut sock).await {
            assert!(h.seq > first.unwrap());
            break;
        }
    }
}

#[tokio::test]
async fn a_silent_link_is_dropped_and_redialled() {
    let pki = pki();
    let (l, url) = listener().await;
    let mut t = ws(&url, &pki);
    t.ping_every = Duration::from_millis(50);
    t.dead_after = Duration::from_millis(200);
    let _up = Uplink::with_transport(
        cfg(&url),
        t,
        Arc::new(Mutex::new(RecordingContain::default())),
    );
    // Accept, then never read: no pong, no frames. The daemon gives up and dials again.
    let (_quiet, _, _) = accept(&l, &pki).await;
    let (mut sock, _, _) = accept(&l, &pki).await;
    next_up(&mut sock).await;
}

/// Answers one upgrade with `status` and the control plane's JSON error body.
async fn refuse(l: &TcpListener, pki: &Pki, status: u16, message: &str) {
    use tokio::io::AsyncReadExt;
    let (tcp, _) = timeout(WAIT, l.accept()).await.unwrap().unwrap();
    let mut tls = pki.acceptor.accept(tcp).await.unwrap();
    let mut req = Vec::new();
    let mut buf = [0u8; 1024];
    while !req.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = tls.read(&mut buf).await.unwrap();
        assert!(n > 0);
        req.extend_from_slice(&buf[..n]);
    }
    let body = serde_json::json!({ "error": { "code": "x", "message": message } }).to_string();
    let res = format!(
        "HTTP/1.1 {status} No\r\nx-marker: MARKER-FROM-A-HEADER\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    tls.write_all(res.as_bytes()).await.unwrap();
    tls.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_refused_upgrade_carries_its_status_and_nothing_from_the_body() {
    let pki = pki();
    let (l, url) = listener().await;
    let t = ws(&url, &pki);
    let server = tokio::spawn(async move {
        refuse(
            &l,
            &pki,
            403,
            "MARKER-FROM-THE-BODY\u{7}",
        )
        .await
    });
    let e = match timeout(WAIT, t.connect()).await.unwrap() {
        Ok(_) => panic!("connected"),
        Err(e) => e,
    };
    server.await.unwrap();
    let r = e.get_ref().unwrap().downcast_ref::<Refused>().unwrap();
    assert_eq!(r.status, 403);
    assert_eq!(
        e.to_string(),
        format!("HTTP 403: {}", Refused { status: 403 }.reason())
    );
    assert!(!e.to_string().contains("MARKER"));
}

#[tokio::test]
async fn the_status_file_follows_refused_then_accepted() {
    let pki = pki();
    let (l, url) = listener().await;
    let path = std::env::temp_dir().join(format!(
        "nyren-uplink-status-{}-{}",
        std::process::id(),
        line!()
    ));
    let _ = std::fs::remove_file(&path);
    let mut c = cfg(&url);
    c.status_path = Some(path.clone());
    let _up = Uplink::with_transport(
        c,
        ws(&url, &pki),
        Arc::new(Mutex::new(RecordingContain::default())),
    );
    let read = |want: &'static str| {
        let path = path.clone();
        async move {
            loop {
                if let Ok(s) = std::fs::read_to_string(&path)
                    && s.split(' ').nth(1) == Some(want)
                {
                    return s;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    };
    refuse(&l, &pki, 503, "x").await;
    let s = timeout(WAIT, read("failed")).await.unwrap();
    assert!(s.contains(" failed 503 HTTP 503: "), "{s}");
    refuse(&l, &pki, 401, "unknown licence key").await;
    let s = timeout(WAIT, read("refused")).await.unwrap();
    let pid = std::process::id().to_string();
    let f: Vec<&str> = s.trim_end().splitn(4, ' ').collect();
    assert_eq!(&f[..3], &[pid.as_str(), "refused", "401"]);
    assert_eq!(f[3], "HTTP 401: the licence key is missing or not recognised");
    assert!(s.ends_with('\n') && s.lines().count() == 1);
    let (mut sock, _, _) = accept(&l, &pki).await;
    next_up(&mut sock).await;
    let s = timeout(WAIT, read("accepted")).await.unwrap();
    assert_eq!(s, format!("{pid} accepted 0 -\n"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode & 0o022, 0, "not writable by group or others: {mode:o}");
    }
    let _ = std::fs::remove_file(&path);
}

/// An HTTPS server answering one request per entry of `answers` (chunked); returns the requests.
async fn https_serve(l: TcpListener, pki: Pki, answers: Vec<(u16, String)>) -> Vec<String> {
    use tokio::io::AsyncReadExt;
    let mut reqs = Vec::new();
    for (status, body) in answers {
        let (tcp, _) = l.accept().await.unwrap();
        let mut s = pki.acceptor.accept(tcp).await.unwrap();
        let mut req = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            let n = s.read(&mut buf).await.unwrap();
            req.extend_from_slice(&buf[..n]);
            let text = String::from_utf8_lossy(&req);
            if let Some(i) = text.find("\r\n\r\n") {
                let len: usize = text
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length: ")
                            .map(|v| v.trim().parse().unwrap())
                    })
                    .unwrap();
                if req.len() >= i + 4 + len {
                    break;
                }
            }
        }
        let res = format!(
            "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ntransfer-encoding: chunked\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
            body.len()
        );
        s.write_all(res.as_bytes()).await.unwrap();
        s.shutdown().await.ok();
        reqs.push(String::from_utf8(req).unwrap());
    }
    reqs
}

fn retry() -> nyren_uplink::FpRetry {
    nyren_uplink::FpRetry {
        attempts: 3,
        budget: WAIT,
        timeout: Duration::from_secs(2),
        backoff: Duration::from_millis(20),
    }
}

fn verdict(check: &str, inc: &str, extra: serde_json::Value) -> String {
    let mut v = serde_json::json!({
        "v": 1, "msg": "fp_verdict", "check_id": check, "incident_id": inc,
        "approved": false, "reasons": "", "model": "m", "ms": 5
    });
    v.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    v.to_string()
}

fn gateway_uplink(pki: &Pki) -> Uplink {
    let mut c = cfg("127.0.0.1:1");
    c.licence_key = Some("nyren_lic_test".into());
    c.tls = Some(pki.client.clone());
    Uplink::with_transport(
        c,
        nyren_uplink::Tcp("127.0.0.1:1".into()),
        Arc::new(Mutex::new(RecordingContain::default())),
    )
}

#[tokio::test]
async fn fp_check_via_the_gateway_retries_like_the_uplink() {
    let pki = pki();
    let up = gateway_uplink(&pki);
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let answers = vec![
        (
            200,
            verdict(
                "fp-inc-1-0",
                "inc-1",
                serde_json::json!({"error": "provider 502"}),
            ),
        ),
        (
            200,
            verdict(
                "fp-inc-1-0",
                "inc-1",
                serde_json::json!({"approved": true, "verdict": "false_positive", "confidence": 0.97}),
            ),
        ),
    ];
    let server = tokio::spawn(https_serve(l, pki, answers));
    let pending = up.fp_request_gateway(
        &format!("https://localhost:{port}/"),
        "inc-1",
        serde_json::json!({"x": 1}),
    );
    let (v, attempts) = pending.wait(retry()).await;
    let v = v.unwrap();
    assert!(v.approved);
    assert_eq!(v.verdict.as_deref(), Some("false_positive"));
    assert_eq!(attempts, 2);
    let reqs = server.await.unwrap();
    for (n, req) in reqs.iter().enumerate() {
        assert!(req.starts_with("POST /v1/fp-check HTTP/1.1\r\n"), "{req}");
        assert!(req.contains("Authorization: Bearer nyren_lic_test\r\n"));
        let body: serde_json::Value =
            serde_json::from_str(req.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(body["msg"], "fp_check");
        assert_eq!(body["check_id"], "fp-inc-1-0");
        assert_eq!(body["context"]["x"], 1);
        assert_eq!(
            body.get("attempt").and_then(|a| a.as_u64()),
            (n > 0).then_some(2)
        );
    }
}

#[tokio::test]
async fn fp_check_via_the_gateway_refusal_ends_and_failures_run_out() {
    // A refusal (with its HTTP status) is an answer: no retry.
    let pki = pki();
    let up = gateway_uplink(&pki);
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let refused = verdict(
        "fp-inc-2-0",
        "inc-2",
        serde_json::json!({"refused": "rate_limited"}),
    );
    let server = tokio::spawn(https_serve(l, pki, vec![(429, refused)]));
    let (v, attempts) = up
        .fp_request_gateway(
            &format!("https://localhost:{port}"),
            "inc-2",
            serde_json::json!({}),
        )
        .wait(retry())
        .await;
    assert_eq!(v.unwrap().refused.as_deref(), Some("rate_limited"));
    assert_eq!(attempts, 1);
    server.await.unwrap();

    // Answers for another check, every attempt: stays an error after all attempts.
    let pki = self::pki();
    let up = gateway_uplink(&pki);
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let other = || (200, verdict("other", "inc-3", serde_json::json!({})));
    let server = tokio::spawn(https_serve(l, pki, vec![other(), other(), other()]));
    let (v, attempts) = up
        .fp_request_gateway(
            &format!("https://localhost:{port}"),
            "inc-3",
            serde_json::json!({}),
        )
        .wait(retry())
        .await;
    assert!(v.unwrap_err().contains("not this check"));
    assert_eq!(attempts, 3);
    server.await.unwrap();
}
