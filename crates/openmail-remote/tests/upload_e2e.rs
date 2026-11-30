//! End-to-end tests of the upload route over a real TCP listener and a real attachment service.
#![allow(clippy::unwrap_used, clippy::expect_used)]
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use axum::Router;
use openmail_attach::{AttachmentLimits, AttachmentRef, AttachmentService, ContentPolicy, Scanner};
use openmail_remote::http::{HttpConfig, Readiness, router, serve_listener};
use openmail_remote::upload_router;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const PDF: &[u8] = b"%PDF-1.7\n1 0 obj<</Type/Catalog>>endobj\n%%EOF\n";
const MAX: usize = 1024;

struct Harness {
    addr: SocketAddr,
    svc: Arc<AttachmentService>,
    clock: Arc<AtomicI64>,
    _dir: tempfile::TempDir,
}

struct Reply {
    status: u16,
    head: String,
    body: String,
}

impl Reply {
    fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body).unwrap_or_else(|e| panic!("not JSON ({e}): {}", self.body))
    }
    /// Case-insensitive name match; the value keeps its case (nonces are case-sensitive).
    fn header(&self, name: &str) -> Option<String> {
        self.head.lines().find_map(|l| {
            let (n, v) = l.split_once(':')?;
            n.trim()
                .eq_ignore_ascii_case(name)
                .then(|| v.trim().to_owned())
        })
    }
}

fn hex(b: &[u8]) -> String {
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

async fn start() -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let clock = Arc::new(AtomicI64::new(
        time::OffsetDateTime::now_utc().unix_timestamp(),
    ));
    let c = Arc::clone(&clock);
    let limits = AttachmentLimits {
        max_attachment_bytes: MAX,
        ..AttachmentLimits::default()
    };
    let svc = Arc::new(
        AttachmentService::open(
            dir.path(),
            limits,
            ContentPolicy::default(),
            Scanner::BuiltinOnly,
        )
        .unwrap()
        .with_clock(Arc::new(move || c.load(Ordering::SeqCst))),
    );
    let mut cfg = HttpConfig::new("127.0.0.1:0".parse().unwrap());
    cfg.upload_routes = Some(upload_router(Arc::clone(&svc)));
    let readiness = Readiness::default();
    let app = router(cfg, Router::new(), readiness.clone()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve_listener(
        listener,
        app,
        readiness,
        std::future::pending(),
    ));
    Harness {
        addr,
        svc,
        clock,
        _dir: dir,
    }
}

impl Harness {
    fn token(&self, expected: Option<&str>) -> String {
        self.svc
            .create_upload("work", "tester", None, None, expected, None)
            .unwrap()
            .token
    }
}

async fn read_reply(s: &mut TcpStream) -> Reply {
    let mut raw = Vec::new();
    // The server may reset the socket after an early 413; whatever arrived before is the reply.
    let _ = tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut raw)).await;
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    Reply {
        status,
        head: head.to_owned(),
        body: body.to_owned(),
    }
}

async fn request(addr: SocketAddr, method: &str, path: &str, extra: &str, body: &[u8]) -> Reply {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {}\r\n{extra}\r\n",
        body.len()
    );
    s.write_all(head.as_bytes()).await.unwrap();
    s.write_all(body).await.unwrap();
    read_reply(&mut s).await
}

async fn put(h: &Harness, token: &str, query: &str, body: &[u8]) -> Reply {
    request(
        h.addr,
        "PUT",
        &format!("/upload/{token}{query}"),
        "Content-Type: application/pdf\r\n",
        body,
    )
    .await
}

fn assert_error(r: &Reply, status: u16, code: &str) {
    assert_eq!(r.status, status, "{}", r.body);
    assert_eq!(r.json()["error"]["code"], code);
}

#[tokio::test]
async fn happy_path_stores_exact_bytes() {
    let h = start().await;
    let token = h.token(None);
    let r = put(&h, &token, "?filename=Order.pdf", PDF).await;
    assert_eq!(r.status, 201, "{}", r.body);
    let j = r.json();
    assert_eq!(j["sha256"], hex(PDF));
    assert_eq!(j["size_bytes"], PDF.len());
    assert_eq!(j["status"], "READY");
    assert_eq!(j["filename"], "Order.pdf");
    assert_eq!(j["av_scanned"], false);
    assert!(j["expires_at"].as_str().is_some_and(|s| s.contains('T')));
    let id = j["attachment_id"].as_str().unwrap();
    let got = h
        .svc
        .resolve(
            "work",
            &[AttachmentRef {
                id: id.into(),
                ..AttachmentRef::default()
            }],
        )
        .unwrap();
    assert_eq!(got[0].data, PDF);
    assert_eq!(hex(&got[0].data), j["sha256"].as_str().unwrap());
    assert!(!r.body.contains(&token));
}

#[tokio::test]
async fn replayed_unknown_and_expired_tokens_are_all_404() {
    let h = start().await;
    let token = h.token(None);
    assert_eq!(put(&h, &token, "", PDF).await.status, 201);
    let replay = put(&h, &token, "", PDF).await;
    assert_error(&replay, 404, "ATTACHMENT_NOT_FOUND");
    let unknown = put(&h, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "", PDF).await;
    assert_error(&unknown, 404, "ATTACHMENT_NOT_FOUND");
    let expired_token = h.token(None);
    h.clock.fetch_add(16 * 60, Ordering::SeqCst);
    let expired = put(&h, &expired_token, "", PDF).await;
    assert_error(&expired, 404, "ATTACHMENT_NOT_FOUND");
    assert_eq!(
        replay.json()["error"]["message"],
        expired.json()["error"]["message"]
    );
    assert_eq!(
        replay.json()["error"]["message"],
        unknown.json()["error"]["message"]
    );
}

#[tokio::test]
async fn oversize_by_content_length_is_413_and_session_survives() {
    let h = start().await;
    let token = h.token(None);
    let big = vec![b'a'; MAX + 1];
    assert_error(
        &put(&h, &token, "", &big).await,
        413,
        "ATTACHMENT_TOO_LARGE",
    );
    assert_eq!(put(&h, &token, "", PDF).await.status, 201);
}

#[tokio::test]
async fn oversize_chunked_stream_is_413_and_session_survives() {
    let h = start().await;
    let token = h.token(None);
    let mut s = TcpStream::connect(h.addr).await.unwrap();
    let head = format!(
        "PUT /upload/{token} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n"
    );
    s.write_all(head.as_bytes()).await.unwrap();
    let chunk = vec![b'a'; 800];
    for _ in 0..2 {
        // The server may answer 413 and close mid-stream; later writes are allowed to fail.
        let _ = s
            .write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
            .await;
        let _ = s.write_all(&chunk).await;
        let _ = s.write_all(b"\r\n").await;
    }
    let _ = s.write_all(b"0\r\n\r\n").await;
    let r = read_reply(&mut s).await;
    assert_error(&r, 413, "ATTACHMENT_TOO_LARGE");
    assert_eq!(put(&h, &token, "", PDF).await.status, 201);
}

#[tokio::test]
async fn checksum_mismatch_is_409_then_correct_bytes_succeed() {
    let h = start().await;
    let token = h.token(Some(&hex(PDF)));
    assert_error(
        &put(&h, &token, "", b"%PDF-1.4 something else\n").await,
        409,
        "ATTACHMENT_CHECKSUM_MISMATCH",
    );
    assert_eq!(put(&h, &token, "", PDF).await.status, 201);
}

#[tokio::test]
async fn executable_named_pdf_is_quarantined() {
    let h = start().await;
    let token = h.token(None);
    let mut exe = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00".to_vec();
    exe.extend_from_slice(&[0u8; 64]);
    let r = put(&h, &token, "?filename=invoice.pdf", &exe).await;
    assert_eq!(r.status, 201, "{}", r.body);
    let j = r.json();
    assert_eq!(j["status"], "QUARANTINED");
    assert!(j["scan_detail"].as_str().is_some_and(|d| !d.is_empty()));
}

#[tokio::test]
async fn get_page_is_self_contained_with_csp_and_does_not_consume_the_token() {
    let h = start().await;
    let token = h.token(None);
    let r = request(h.addr, "GET", &format!("/upload/{token}"), "", b"").await;
    assert_eq!(r.status, 200);
    let csp = r.header("content-security-policy").expect("CSP header");
    assert!(
        csp.contains("default-src 'none'")
            && csp.contains("connect-src 'self'")
            && csp.contains("frame-ancestors 'none'")
    );
    let nonce = csp
        .split("script-src 'nonce-")
        .nth(1)
        .unwrap()
        .split('\'')
        .next()
        .unwrap()
        .to_owned();
    assert!(!nonce.is_empty());
    assert!(r.body.contains(&format!("nonce=\"{nonce}\"")));
    assert!(
        !r.body.contains("http://") && !r.body.contains("https://"),
        "page must not reference external URLs"
    );
    assert!(
        !r.body.contains(&token),
        "token must not be templated into the page"
    );
    // Unknown tokens get the identical generic page.
    assert_eq!(
        request(h.addr, "GET", "/upload/nope", "", b"").await.status,
        200
    );
    assert_eq!(put(&h, &token, "", PDF).await.status, 201);
}

#[tokio::test]
async fn all_responses_carry_security_headers_and_ignore_origin_and_auth() {
    let h = start().await;
    let token = h.token(None);
    let replies = [
        request(h.addr, "GET", &format!("/upload/{token}"), "", b"").await,
        request(
            h.addr,
            "PUT",
            &format!("/upload/{token}"),
            "Origin: https://evil.example\r\n",
            PDF,
        )
        .await,
        request(h.addr, "PUT", &format!("/upload/{token}"), "", PDF).await,
    ];
    assert_eq!(
        replies[1].status, 201,
        "no Origin/bearer check on the capability route"
    );
    for r in &replies {
        assert_eq!(r.header("cache-control").as_deref(), Some("no-store"));
        assert_eq!(r.header("referrer-policy").as_deref(), Some("no-referrer"));
        assert_eq!(
            r.header("x-content-type-options").as_deref(),
            Some("nosniff")
        );
        assert_eq!(r.header("x-frame-options").as_deref(), Some("DENY"));
    }
}

#[tokio::test]
async fn client_disconnect_mid_body_leaves_session_retryable() {
    let h = start().await;
    let token = h.token(None);
    {
        let mut s = TcpStream::connect(h.addr).await.unwrap();
        let head = format!(
            "PUT /upload/{token} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 500\r\n\r\n"
        );
        s.write_all(head.as_bytes()).await.unwrap();
        s.write_all(&[b'x'; 100]).await.unwrap();
        s.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
    } // socket dropped with 400 bytes outstanding
    let mut last = 0;
    for _ in 0..40 {
        let r = put(&h, &token, "", PDF).await;
        last = r.status;
        if last == 201 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("session never became retryable, last status {last}");
}
