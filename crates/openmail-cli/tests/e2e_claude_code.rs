//! The agent workflow against the REAL binary over its HTTP transport (stdio is read-only by
//! design, so a client that drafts or sends uses HTTP with a scoped bearer token):
//!   1. `openmail-mcp attachments add` registers a locally generated file (operator CLI route), and
//!   2. the agent asks for a one-time upload link, a PUT sends a second file to the real route,
//!   3. both ids go into a draft over MCP, and the drafts are read back from the real IMAP server.
//!
//! Requires docker (GreenMail).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::print_stderr,
    dead_code
)]

#[path = "support/infra.rs"]
mod infra;

use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use futures::TryStreamExt as _;
use infra::{Greenmail, TestPki};
use mail_parser::MessageParser;
use rmcp::ServiceExt;
use rmcp::model::{CallToolRequestParams, CallToolResult};
use rmcp::transport::streamable_http_client::{
    StreamableHttpClientTransport, StreamableHttpClientTransportConfig,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn sha(b: &[u8]) -> String {
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn ok(r: &CallToolResult) -> Value {
    assert_ne!(r.is_error, Some(true), "unexpected error: {r:?}");
    r.structured_content.clone().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_files_reach_a_draft_through_cli_registration_and_the_http_upload_route() {
    let gm = Greenmail::start(&[("alice", "pw")]);
    let dir = tempfile::tempdir().unwrap();
    let pki = TestPki::generate(dir.path());
    let imap_port = pki.proxy(gm.port).await;
    gm.admin("alice", "pw")
        .await
        .create("Drafts")
        .await
        .unwrap();
    let config = dir.path().join("config.toml");
    std::fs::write(
        &config,
        format!(
            "version = 1\n[[account]]\nid = \"alice\"\ndisplay_name = \"Alice\"\nemail = \"alice@localhost\"\nauth = \"password\"\nusername = \"alice\"\nread_only = false\n\
credential = {{ kind = \"env\", var = \"E2E_PW\" }}\nimap = {{ host = \"localhost\", port = {imap_port}, tls = \"implicit\" }}\n\
permissions = {{ drafts = true }}\nfolders = {{ drafts = \"Drafts\" }}\n"
        ),
    )
    .unwrap();
    let state = dir.path().join("state");
    let token_file = dir.path().join("token");
    std::fs::write(&token_file, "e2e-bearer-token-not-a-real-secret").unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&token_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let port = free_port();
    let base = format!("https://127.0.0.1:{port}");
    let cert =
        rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned(), "localhost".to_owned()])
            .unwrap();
    let (cert_path, key_path) = (dir.path().join("tls.crt"), dir.path().join("tls.key"));
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();
    let env = |c: &mut Command| {
        c.env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("SSL_CERT_FILE", &pki.ca_pem_path)
            .env("E2E_PW", "pw")
            .env("OPENMAIL_STATE_DIR", &state)
            .env("OPENMAIL_HTTP_AUTH_TOKEN_FILE", &token_file)
            .env("OPENMAIL_HTTP_STATIC_ACTIONS", "read,draft")
            .env("OPENMAIL_HTTP_TLS_CERT", &cert_path)
            .env("OPENMAIL_HTTP_TLS_KEY", &key_path)
            .env("OPENMAIL_ATTACH_PUBLIC_URL", &base);
    };
    let bin = env!("CARGO_BIN_EXE_openmail-mcp");

    // 1. Operator-CLI registration of a file generated on disk.
    let pdf: Vec<u8> = [
        b"%PDF-1.7\n".as_slice(),
        &(0..90_000u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 11) as u8)
            .collect::<Vec<_>>(),
        b"\n%%EOF\n",
    ]
    .concat();
    let file = dir.path().join("Insertion Order.pdf");
    std::fs::write(&file, &pdf).unwrap();
    let mut add = Command::new(bin);
    add.arg("--config")
        .arg(&config)
        .args(["attachments", "add", "--account", "alice", "--json"])
        .arg(&file);
    env(&mut add);
    let out = add.output().unwrap();
    assert!(
        out.status.success(),
        "add failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let added: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(added["sha256"], sha(&pdf));
    let cli_id = added["attachment_id"].as_str().unwrap().to_owned();

    // 2. Start the real HTTP server (loopback; bearer auth).
    let mut serve = Command::new(bin);
    serve
        .arg("--config")
        .arg(&config)
        .args(["serve", "--transport", "http", "--bind"])
        .arg(format!("127.0.0.1:{port}"));
    env(&mut serve);
    serve.stdout(Stdio::null()).stderr(Stdio::null());
    let _server = Server(serve.spawn().unwrap());
    let http = reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_pem(cert.cert.pem().as_bytes()).unwrap())
        .build()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while http
        .get(format!("{base}/healthz"))
        .send()
        .await
        .map_or(true, |r| !r.status().is_success())
    {
        assert!(Instant::now() < deadline, "server did not start");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let transport = StreamableHttpClientTransport::with_client(
        http.clone(),
        StreamableHttpClientTransportConfig::with_uri(format!("{base}/mcp"))
            .auth_header("e2e-bearer-token-not-a-real-secret"),
    );
    let c = ().serve(transport).await.unwrap();
    let call = |tool: &'static str, args: Value| {
        let Value::Object(m) = args else {
            unreachable!()
        };
        c.call_tool(CallToolRequestParams::new(tool).with_arguments(m))
    };

    // The CLI-registered file is visible to the agent's account.
    assert_eq!(
        ok(&call(
            "mail_get_attachment_status",
            json!({"account":"alice","attachment_id":cli_id})
        )
        .await
        .unwrap())["status"],
        "READY"
    );

    // 3. One-time upload link: the user (here: a PUT) sends a second file to the real route.
    let xlsx_like: Vec<u8> = (0..40_000u32)
        .map(|i| (i.wrapping_mul(40503) >> 3) as u8)
        .collect();
    let xlsx = [b"PK\x03\x04".as_slice(), &xlsx_like].concat();
    let session = ok(&call("mail_create_attachment_upload", json!({"account":"alice","filename":"Q3 Report.csv","expected_sha256": sha(b"a,b\r\n1,2\r\n")})).await.unwrap());
    let url = session["upload_url"].as_str().unwrap().to_owned();
    assert!(url.starts_with(&format!("{base}/upload/")));
    // Wrong bytes first: rejected, link stays usable (retry).
    let bad = http.put(&url).body(xlsx.clone()).send().await.unwrap();
    assert_eq!(bad.status(), 409);
    let good = http
        .put(&url)
        .body(b"a,b\r\n1,2\r\n".to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(good.status(), 201, "{}", good.text().await.unwrap());
    // Replay of a used link.
    assert_eq!(
        http.put(&url)
            .body(b"a,b\r\n1,2\r\n".to_vec())
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    let fin = ok(&call(
        "mail_finalize_attachment_upload",
        json!({"account":"alice","upload_id":session["upload_id"]}),
    )
    .await
    .unwrap());
    assert_eq!(fin["status"], "COMPLETE");
    let up_id = fin["attachment"]["attachment_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 4. Both ids into a draft; read it back from the real server.
    ok(&call("mail_create_draft", json!({
        "account":"alice","to":[{"email":"pm@acme.example"}],"subject":"Insertion Order","text":"Attached.",
        "attachments":[{"attachment_id":cli_id},{"attachment_id":up_id}],
    })).await.unwrap());
    // A draft-only deployment does not even advertise the send tools.
    let send = call("mail_send_approved", json!({"account":"alice","to":[{"email":"x@y.example"}],"subject":"s","text":"t","user_confirmed":true})).await;
    assert!(
        send.is_err(),
        "send tool must not exist without send permission"
    );

    let mut s = gm.admin("alice", "pw").await;
    s.select("Drafts").await.unwrap();
    let f: Vec<_> = s
        .uid_fetch("1:*", "BODY.PEEK[]")
        .await
        .unwrap()
        .try_collect()
        .await
        .unwrap();
    assert_eq!(f.len(), 1);
    let m = MessageParser::default()
        .parse(f[0].body().unwrap())
        .unwrap();
    let got: Vec<(String, String)> = m
        .attachments()
        .map(|a| (a.attachment_name().unwrap().to_owned(), sha(&a.decoded())))
        .collect();
    assert!(
        got.contains(&("Insertion Order.pdf".to_owned(), sha(&pdf))),
        "{got:?}"
    );
    assert!(
        got.contains(&("Q3 Report.csv".to_owned(), sha(b"a,b\r\n1,2\r\n"))),
        "{got:?}"
    );
}
