//! Full-stack attachment delivery with nothing mocked on the mail path: the real MCP server and
//! tools, real attachment storage, real SQLite approvals and outbox, the real SMTP client over TLS
//! to a real server (GreenMail), delivery into a second mailbox, and IMAP reads of the recipient's
//! Inbox, the sender's Sent and Drafts folders. Requires docker (GreenMail image).
//! Wiring is in-process (not the binary) because the SMTP client trusts a private test CA only
//! through injected roots.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::print_stderr,
    dead_code
)]

#[path = "support/infra.rs"]
mod infra;

use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine;
use futures::TryStreamExt as _;
use infra::{Greenmail, TestPki};
use mail_parser::MessageParser;
use openmail_attach::{AttachmentLimits, AttachmentService, ContentPolicy, Scanner};
use openmail_core::backend::SecretSource;
use openmail_core::config::{Config, CredentialRef, Limits};
use openmail_core::ids::AccountId;
use openmail_imap::ImapBackend;
use openmail_mcp::{Outgoing, RateLimits, SmtpOutgoing, build_server_with};
use openmail_security::{
    Action, ApprovalMode, ApprovalVerifier, HumanConfirmation, PendingApprovals, PendingId,
    PolicyConsumer, Principal, SendPolicyStore, SqliteApprovalStore, SystemClock,
};
use openmail_smtp::{SmtpClient, SmtpOptions, SqliteOutbox};
use rmcp::ServiceExt;
use rmcp::model::{CallToolRequestParams, CallToolResult};
use rmcp::service::{RoleClient, RunningService};
use secrecy::SecretString;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio_rustls::rustls::pki_types::CertificateDer;

type Client = RunningService<RoleClient, ()>;
const PW: &str = "secret";

struct Fixed;
impl SecretSource for Fixed {
    fn resolve(&self, _: &CredentialRef) -> openmail_core::Result<SecretString> {
        Ok(SecretString::from(PW))
    }
}

fn sha(b: &[u8]) -> String {
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

fn blob(seed: u32, len: usize) -> Vec<u8> {
    (0..len as u32)
        .map(|i| (i.wrapping_add(seed).wrapping_mul(2_654_435_761) >> 9) as u8)
        .collect()
}

/// Stored (uncompressed) zip with the given entries: a structurally valid OOXML-style container.
fn zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let (mut out, mut cd) = (Vec::new(), Vec::new());
    for (name, data) in entries {
        let off = out.len() as u32;
        let crc = {
            let mut c = 0xFFFF_FFFFu32;
            for b in *data {
                c ^= u32::from(*b);
                for _ in 0..8 {
                    c = if c & 1 == 1 {
                        (c >> 1) ^ 0xEDB8_8320
                    } else {
                        c >> 1
                    };
                }
            }
            !c
        };
        for (hdr, central) in [
            (b"PK\x03\x04".as_slice(), false),
            (b"PK\x01\x02".as_slice(), true),
        ] {
            let buf = if central { &mut cd } else { &mut out };
            buf.extend(hdr);
            if central {
                buf.extend([20, 0]);
            }
            buf.extend([20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            buf.extend(crc.to_le_bytes());
            buf.extend((data.len() as u32).to_le_bytes());
            buf.extend((data.len() as u32).to_le_bytes());
            buf.extend((name.len() as u16).to_le_bytes());
            buf.extend([0, 0]);
            if central {
                buf.extend([0u8; 12]);
                buf.extend(off.to_le_bytes());
            }
            buf.extend(name.as_bytes());
            if !central {
                buf.extend(*data);
            }
        }
    }
    let cd_off = out.len() as u32;
    out.extend(&cd);
    out.extend(b"PK\x05\x06\0\0\0\0");
    out.extend((entries.len() as u16).to_le_bytes());
    out.extend((entries.len() as u16).to_le_bytes());
    out.extend((cd.len() as u32).to_le_bytes());
    out.extend(cd_off.to_le_bytes());
    out.extend([0, 0]);
    out
}

struct Stack {
    gm: Greenmail,
    client: Client,
    pending: PendingApprovals<SystemClock>,
    _dir: tempfile::TempDir,
}

fn pem_to_der(pem: &str) -> Vec<u8> {
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    base64::engine::general_purpose::STANDARD
        .decode(body)
        .unwrap()
}

async fn stack() -> Stack {
    let gm = Greenmail::start(&[("alice", PW), ("bob", PW)]);
    let dir = tempfile::tempdir().unwrap();
    let pki = TestPki::generate(dir.path());
    let imap_port = pki.proxy(gm.port).await;
    let smtp_port = pki.proxy(gm.smtp_port).await;
    let pem = std::fs::read(&pki.ca_pem_path).unwrap();
    let der = CertificateDer::from(pem_to_der(&String::from_utf8(pem.clone()).unwrap()));
    // Folders the account needs.
    let mut admin = gm.admin("alice", PW).await;
    for f in ["Drafts", "Sent"] {
        admin.create(f).await.unwrap();
    }
    let toml = format!(
        r#"version = 1
[[account]]
id = "alice"
display_name = "Alice"
email = "alice@localhost"
auth = "password"
username = "alice"
read_only = false
credential = {{ kind = "env", var = "UNUSED" }}
imap = {{ host = "localhost", port = {imap_port}, tls = "implicit" }}
smtp = {{ host = "localhost", port = {smtp_port}, tls = "implicit" }}
permissions = {{ drafts = true, send = true }}
folders = {{ drafts = "Drafts", sent = "Sent" }}
"#
    );
    let config = Arc::new(Config::from_toml(&toml).unwrap());
    let backend = ImapBackend::with_extra_roots(
        config.accounts.clone(),
        Limits::default(),
        Arc::new(Fixed),
        &[der],
    )
    .unwrap();

    let approvals_db = dir.path().join("approvals.db");
    let store = Arc::new(SqliteApprovalStore::open(&approvals_db).unwrap());
    let verifier = ApprovalVerifier::new(store, SystemClock::new());
    let policy = Arc::new(SendPolicyStore::open(&dir.path().join("send-policy.db")).unwrap());
    let consumer = PolicyConsumer::new(
        ApprovalMode::OwnerOnly,
        policy,
        verifier,
        SystemClock::new(),
        20,
    );
    let requests = PendingApprovals::open(&approvals_db, SystemClock::new()).unwrap();
    let smtp = SmtpClient::new(
        SqliteOutbox::open(&dir.path().join("outbox.db")).unwrap(),
        Fixed,
        SmtpOptions {
            extra_root_certs_pem: vec![pem],
            ..SmtpOptions::default()
        },
    );
    let outgoing = Arc::new(SmtpOutgoing::new(smtp, consumer, requests)) as Arc<dyn Outgoing>;
    let svc = Arc::new(
        AttachmentService::open(
            &dir.path().join("attachments"),
            AttachmentLimits::default(),
            ContentPolicy::default(),
            Scanner::BuiltinOnly,
        )
        .unwrap(),
    );
    let principal = Principal::new(
        "agent",
        [AccountId::new("alice").unwrap()],
        [Action::Read, Action::Draft, Action::Send],
    );
    let (server_io, client_io) = tokio::io::duplex(4 * 1024 * 1024);
    let server = build_server_with(config, backend, principal, RateLimits::default())
        .with_outgoing(outgoing)
        .with_attachments(svc, None);
    tokio::spawn(async move {
        if let Ok(r) = server.serve(server_io).await {
            let _ = r.waiting().await;
        }
    });
    // The owner's own handle on the same approvals database (what the CLI uses).
    let owner = PendingApprovals::open(&approvals_db, SystemClock::new()).unwrap();
    Stack {
        gm,
        client: ().serve(client_io).await.unwrap(),
        pending: owner,
        _dir: dir,
    }
}

async fn call(c: &Client, tool: &str, args: Value) -> CallToolResult {
    let Value::Object(m) = args else { panic!() };
    c.call_tool(CallToolRequestParams::new(tool.to_owned()).with_arguments(m))
        .await
        .unwrap()
}
fn ok(r: &CallToolResult) -> Value {
    assert_ne!(r.is_error, Some(true), "unexpected error: {r:?}");
    r.structured_content.clone().unwrap()
}
fn err(r: &CallToolResult) -> Value {
    assert_eq!(r.is_error, Some(true), "expected error: {r:?}");
    r.structured_content.as_ref().unwrap()["error"].clone()
}

async fn upload(c: &Client, name: &str, ctype: &str, bytes: &[u8]) -> String {
    let v = ok(&call(
        c,
        "mail_upload_attachment",
        json!({
            "account": "alice", "filename": name, "content_type": ctype,
            "data_base64": base64::engine::general_purpose::STANDARD.encode(bytes),
            "expected_sha256": sha(bytes),
        }),
    )
    .await);
    assert_eq!(v["status"], "READY", "{v}");
    v["attachment_id"].as_str().unwrap().to_owned()
}

fn compose(subject: &str, ids: &[&str]) -> Value {
    let atts: Vec<Value> = ids.iter().map(|i| json!({ "attachment_id": i })).collect();
    let mut v = json!({
        "account": "alice", "to": [{ "email": "bob@localhost" }], "subject": subject,
        "text": "Please find the documents attached.", "user_confirmed": true,
    });
    if !atts.is_empty() {
        v["attachments"] = json!(atts);
    }
    v
}

/// Sends `args`, has the owner approve the pending request out of band, sends again.
async fn send_with_owner_approval(s: &Stack, args: Value, files_owner_must_see: usize) -> Value {
    let denied = err(&call(&s.client, "mail_send_approved", args.clone()).await);
    assert_eq!(denied["code"], "SEND_NOT_APPROVED");
    let id = PendingId::parse(denied["request_id"].as_str().unwrap()).unwrap();
    let item = s.pending.get(&id).unwrap().unwrap();
    assert_eq!(
        item.attachments.len(),
        files_owner_must_see,
        "owner sees every file"
    );
    let token = s
        .pending
        .grant(&id, &HumanConfirmation::typed_id(&id, id.as_str()).unwrap())
        .unwrap();
    let mut approved = args;
    approved["approval_id"] = json!(token.as_str());
    ok(&call(&s.client, "mail_send_approved", approved).await)
}

async fn fetch_all(gm: &Greenmail, user: &str, folder: &str) -> Vec<Vec<u8>> {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let mut s = gm.admin(user, PW).await;
        if s.select(folder).await.is_ok() {
            let f: Vec<_> = s
                .uid_fetch("1:*", "BODY.PEEK[]")
                .await
                .unwrap()
                .try_collect()
                .await
                .unwrap();
            if !f.is_empty() || Instant::now() > deadline {
                return f.iter().map(|m| m.body().unwrap().to_vec()).collect();
            }
        } else if Instant::now() > deadline {
            return vec![];
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

fn attachments_of(raw: &[u8]) -> Vec<(String, String)> {
    let m = MessageParser::default().parse(raw).unwrap();
    m.attachments()
        .map(|a| {
            (
                a.attachment_name().unwrap_or("").to_owned(),
                sha(&a.decoded()),
            )
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attachments_travel_from_upload_through_approval_and_smtp_to_the_recipient_and_sent_folder()
{
    let s = stack().await;

    // Scenario A: a generated insertion order.
    let pdf = [b"%PDF-1.7\n".as_slice(), &blob(1, 150_000), b"\n%%EOF\n"].concat();
    let id = upload(
        &s.client,
        "Insertion Order – Sauna Ranked.pdf",
        "application/pdf",
        &pdf,
    )
    .await;
    let sent = send_with_owner_approval(&s, compose("Insertion Order", &[&id]), 1).await;
    assert_eq!(
        (sent["sent"].as_bool(), sent["attachment_count"].as_u64()),
        (Some(true), Some(1))
    );
    assert_eq!(sent["sent_copy"], "saved");
    let inbox = fetch_all(&s.gm, "bob", "INBOX").await;
    assert_eq!(inbox.len(), 1, "recipient received exactly one message");
    assert_eq!(
        attachments_of(&inbox[0]),
        vec![("Insertion Order – Sauna Ranked.pdf".to_owned(), sha(&pdf))]
    );
    let sent_box = fetch_all(&s.gm, "alice", "Sent").await;
    assert_eq!(sent_box.len(), 1);
    assert_eq!(
        attachments_of(&sent_box[0]),
        attachments_of(&inbox[0]),
        "Sent copy has the same attachment"
    );
    assert!(
        sent_box[0].windows(6).any(|w| w == b"Date: "),
        "complete message stored"
    );

    // Replaying the identical, already-approved request must not deliver a second copy.
    let replay = call(
        &s.client,
        "mail_send_approved",
        compose("Insertion Order", &[&id]),
    )
    .await;
    assert_eq!(
        err(&replay)["code"],
        "SEND_NOT_APPROVED",
        "approval was single-use"
    );
    assert_eq!(fetch_all(&s.gm, "bob", "INBOX").await.len(), 1);

    // Scenario B: three commercial documents, all shown to the owner and all intact.
    let docx = zip(&[
        ("[Content_Types].xml", b"<Types/>"),
        ("word/document.xml", &blob(2, 6000)),
    ]);
    let xlsx = zip(&[
        ("[Content_Types].xml", b"<Types/>"),
        ("xl/workbook.xml", &blob(3, 9000)),
    ]);
    let inv = [b"%PDF-1.4\n".as_slice(), &blob(4, 40_000)].concat();
    let ids = [
        upload(&s.client, "Invoice.pdf", "application/pdf", &inv).await,
        upload(
            &s.client,
            "Agreement.docx",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            &docx,
        )
        .await,
        upload(
            &s.client,
            "Report.xlsx",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            &xlsx,
        )
        .await,
    ];
    send_with_owner_approval(
        &s,
        compose("Commercial documents", &[&ids[0], &ids[1], &ids[2]]),
        3,
    )
    .await;
    let inbox = fetch_all(&s.gm, "bob", "INBOX").await;
    assert_eq!(inbox.len(), 2);
    let got = attachments_of(&inbox[1]);
    for (n, b) in [
        ("Invoice.pdf", &inv),
        ("Agreement.docx", &docx),
        ("Report.xlsx", &xlsx),
    ] {
        assert!(
            got.contains(&(n.to_owned(), sha(b))),
            "{n} missing or altered: {got:?}"
        );
    }

    // Scenario C: approval tampering. Approve file A, then try to send a different file under the
    // same name; nothing may be delivered.
    let a = upload(
        &s.client,
        "Contract.pdf",
        "application/pdf",
        b"%PDF-1.7 genuine terms",
    )
    .await;
    let denied = err(&call(&s.client, "mail_send_approved", compose("Contract", &[&a])).await);
    let rid = PendingId::parse(denied["request_id"].as_str().unwrap()).unwrap();
    let token = s
        .pending
        .grant(
            &rid,
            &HumanConfirmation::typed_id(&rid, rid.as_str()).unwrap(),
        )
        .unwrap();
    let b = upload(
        &s.client,
        "Contract.pdf",
        "application/pdf",
        b"%PDF-1.7 ALTERED terms $99999",
    )
    .await;
    let mut tampered = compose("Contract", &[&b]);
    tampered["approval_id"] = json!(token.as_str());
    assert_eq!(
        err(&call(&s.client, "mail_send_approved", tampered).await)["code"],
        "SEND_NOT_APPROVED"
    );
    assert_eq!(
        fetch_all(&s.gm, "bob", "INBOX").await.len(),
        2,
        "tampered message was not delivered"
    );

    // Scenario D (server side): a draft with an attachment is a normal MIME message another client
    // can open; editing the body keeps the file; the draft then sends with the file.
    let d = ok(&call(
        &s.client,
        "mail_create_draft",
        json!({
            "account": "alice", "to": [{ "email": "bob@localhost" }], "subject": "Draft with file",
            "text": "v1", "attachments": [{ "attachment_id": id }],
        }),
    )
    .await);
    let d2 = ok(&call(&s.client, "mail_update_draft", json!({
        "message_ref": d["message_ref"], "to": [{ "email": "bob@localhost" }], "subject": "Draft with file", "text": "v2 body edited",
    })).await);
    let drafts = fetch_all(&s.gm, "alice", "Drafts").await;
    assert_eq!(drafts.len(), 1, "update replaces the draft");
    assert_eq!(
        attachments_of(&drafts[0]),
        vec![("Insertion Order – Sauna Ranked.pdf".to_owned(), sha(&pdf))],
        "edit kept the attachment"
    );
    send_with_owner_approval(&s, json!({ "message_ref": d2["message_ref"] }), 1).await;
    let inbox = fetch_all(&s.gm, "bob", "INBOX").await;
    assert_eq!(inbox.len(), 3);
    assert_eq!(
        attachments_of(&inbox[2]),
        vec![("Insertion Order – Sauna Ranked.pdf".to_owned(), sha(&pdf))]
    );

    // Scenario G: an ordinary attachment-free email is unchanged.
    let plain = send_with_owner_approval(&s, compose("Plain note", &[]), 0).await;
    assert_eq!(plain["attachment_count"], 0);
    let inbox = fetch_all(&s.gm, "bob", "INBOX").await;
    assert_eq!(inbox.len(), 4);
    assert!(attachments_of(&inbox[3]).is_empty());
}
