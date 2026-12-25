//! Attachment tools over the real MCP protocol: a real AttachmentService (SQLite + files), the
//! real approval verifier, in-memory mail backend and SMTP double. Proves the flows an agent
//! uses and the guarantees around them: bytes reach the draft/send unchanged, approvals bind
//! the files, other accounts cannot touch them, blocked files never get through.
#![allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "support/fake.rs"]
mod fake;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use fake::{FakeBackend, UID_VALIDITY, msg_ref};
use openmail_attach::{AttachmentLimits, AttachmentService, ContentPolicy, Scanner};
use openmail_core::config::{AccountConfig, Config};
use openmail_core::ids::AccountId;
use openmail_core::model::{AttachmentMeta, DraftInput};
use openmail_mcp::{BoxFuture, Outgoing, RateLimits, build_server_with};
use openmail_security::approval::{ApprovalGrantor, GrantDecision, SendIntent};
use openmail_security::{
    Action, ApprovalIssuer, ApprovalVerifier, InMemoryApprovalStore, Principal, SystemClock,
};
use openmail_smtp::{
    ApprovalConsumer, ApprovalProof, SendOutcome, SendRequest, SendRequestDescriptor, SmtpLimits,
};
use rmcp::ServiceExt;
use rmcp::model::{CallToolRequestParams, CallToolResult};
use rmcp::service::{RoleClient, RunningService};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

type Client = RunningService<RoleClient, ()>;

const PDF: &[u8] = b"%PDF-1.7\n1 0 obj<</Type/Catalog>>endobj\nInsertion order $500\n%%EOF\n";

const CONFIG: &str = r#"
version = 1
[[account]]
id = "work"
display_name = "Work"
email = "me@work.example"
auth = "password"
credential = { kind = "env", var = "W" }
imap = { host = "imap.work.example", port = 993, tls = "implicit" }
smtp = { host = "smtp.work.example", port = 587, tls = "start_tls" }
read_only = false
permissions = { organize = true, drafts = true, send = true }
folders = { drafts = "Drafts" }

[[account]]
id = "other"
display_name = "Other"
email = "me@other.example"
auth = "password"
credential = { kind = "env", var = "O" }
imap = { host = "imap.other.example", port = 993, tls = "implicit" }
smtp = { host = "smtp.other.example", port = 587, tls = "start_tls" }
read_only = false
permissions = { organize = true, drafts = true, send = true }
folders = { drafts = "Drafts" }
"#;

fn sha(b: &[u8]) -> String {
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

#[derive(Debug)]
struct TestOutgoing {
    verifier: ApprovalVerifier<InMemoryApprovalStore, SystemClock>,
    issuer: ApprovalIssuer<InMemoryApprovalStore, SystemClock>,
    limits: Mutex<SmtpLimits>,
    attempts: AtomicUsize,
    sent: Mutex<Vec<SendRequest>>,
    pending: Mutex<Vec<(String, String, SendRequestDescriptor)>>,
}

impl TestOutgoing {
    fn new() -> Arc<Self> {
        let store = Arc::new(InMemoryApprovalStore::default());
        Arc::new(Self {
            verifier: ApprovalVerifier::new(Arc::clone(&store), SystemClock::new()),
            issuer: ApprovalIssuer::new(store, SystemClock::new()),
            limits: Mutex::default(),
            attempts: AtomicUsize::new(0),
            sent: Mutex::default(),
            pending: Mutex::default(),
        })
    }
    fn owner_grants(&self, request_id: &str) -> String {
        struct Yes;
        impl ApprovalGrantor for Yes {
            fn review(&self, _: &SendIntent) -> openmail_core::Result<GrantDecision> {
                Ok(GrantDecision::Approve)
            }
        }
        let pending = self.pending.lock().unwrap();
        let (_, who, d) = pending
            .iter()
            .find(|(id, _, _)| id == request_id)
            .expect("pending id");
        let intent = SendIntent::from_descriptor(who, d).unwrap();
        self.issuer
            .issue(&Yes, &intent, Duration::from_secs(300))
            .unwrap()
            .as_str()
            .to_owned()
    }
    fn pending_descriptor(&self, id: &str) -> SendRequestDescriptor {
        self.pending
            .lock()
            .unwrap()
            .iter()
            .find(|(i, _, _)| i == id)
            .unwrap()
            .2
            .clone()
    }
}

impl Outgoing for TestOutgoing {
    fn consumer(&self) -> &dyn ApprovalConsumer {
        &self.verifier
    }
    fn request_approval(
        &self,
        principal: &str,
        d: &SendRequestDescriptor,
    ) -> openmail_core::Result<String> {
        let mut p = self.pending.lock().unwrap();
        let id = format!("pending-{}", p.len() + 1);
        p.push((id.clone(), principal.to_owned(), d.clone()));
        Ok(id)
    }
    fn preflight(&self, _: &AccountConfig, r: &SendRequest) -> openmail_core::Result<()> {
        r.validate(&self.limits.lock().unwrap())
    }
    fn send<'a>(
        &'a self,
        _a: &'a AccountConfig,
        request: SendRequest,
        _p: ApprovalProof,
    ) -> BoxFuture<'a, openmail_core::Result<SendOutcome>> {
        Box::pin(async move {
            self.attempts.fetch_add(1, Ordering::SeqCst);
            self.sent.lock().unwrap().push(request);
            Ok(SendOutcome::Sent {
                message_id: "<sent-1@work.example>".into(),
                raw: Vec::new(),
            })
        })
    }
}

struct Rig {
    client: Client,
    drafts: Arc<Mutex<Vec<DraftInput>>>,
    out: Arc<TestOutgoing>,
    _dir: tempfile::TempDir,
}

async fn rig_with(
    backend: FakeBackend,
    limits: AttachmentLimits,
    base_url: Option<&str>,
    p: Principal,
) -> Rig {
    let dir = tempfile::tempdir().unwrap();
    let svc = Arc::new(
        AttachmentService::open(
            dir.path(),
            limits,
            ContentPolicy::default(),
            Scanner::BuiltinOnly,
        )
        .unwrap(),
    );
    let drafts = Arc::clone(&backend.created_drafts);
    let out = TestOutgoing::new();
    let (server_io, client_io) = tokio::io::duplex(2 * 1024 * 1024);
    let server = build_server_with(
        Arc::new(Config::from_toml(CONFIG).unwrap()),
        backend,
        p,
        RateLimits::default(),
    )
    .with_outgoing(Arc::clone(&out) as Arc<dyn Outgoing>)
    .with_attachments(svc, base_url.map(str::to_owned));
    tokio::spawn(async move {
        if let Ok(running) = server.serve(server_io).await {
            let _ = running.waiting().await;
        }
    });
    Rig {
        client: ().serve(client_io).await.unwrap(),
        drafts,
        out,
        _dir: dir,
    }
}

fn agent() -> Principal {
    Principal::new(
        "agent",
        ["work", "other"]
            .iter()
            .map(|a| AccountId::new(*a).unwrap()),
        [Action::Read, Action::Draft, Action::Send],
    )
}

async fn rig() -> Rig {
    rig_with(
        FakeBackend::default(),
        AttachmentLimits::default(),
        Some("https://mail.example.com/"),
        agent(),
    )
    .await
}

async fn call(c: &Client, tool: &str, args: Value) -> CallToolResult {
    let Value::Object(map) = args else {
        panic!("object")
    };
    c.call_tool(CallToolRequestParams::new(tool.to_owned()).with_arguments(map))
        .await
        .unwrap()
}

fn ok(r: &CallToolResult) -> Value {
    assert_ne!(r.is_error, Some(true), "unexpected error: {r:?}");
    r.structured_content.clone().expect("structured")
}

fn err(r: &CallToolResult) -> Value {
    assert_eq!(r.is_error, Some(true), "expected error: {r:?}");
    r.structured_content.as_ref().expect("structured")["error"].clone()
}

async fn upload(
    c: &Client,
    account: &str,
    name: &str,
    ctype: &str,
    bytes: &[u8],
) -> CallToolResult {
    call(
        c,
        "mail_upload_attachment",
        json!({
            "account": account, "filename": name, "content_type": ctype,
            "data_base64": base64::engine::general_purpose::STANDARD.encode(bytes),
        }),
    )
    .await
}

async fn upload_pdf(c: &Client, account: &str) -> String {
    let v = ok(&upload(c, account, "Insertion Order.pdf", "application/pdf", PDF).await);
    assert_eq!(v["status"], "READY");
    v["attachment_id"].as_str().unwrap().to_owned()
}

fn compose(att: &str, confirmed: bool) -> Value {
    let mut v = json!({
        "account": "work", "to": [{ "email": "pm@acme.example" }], "subject": "Insertion Order",
        "text": "Please find the insertion order attached.",
        "attachments": [{ "attachment_id": att }],
    });
    if confirmed {
        v["user_confirmed"] = json!(true);
    }
    v
}

#[tokio::test]
async fn upload_returns_metadata_without_echoing_bytes() {
    let r = rig().await;
    let res = upload(
        &r.client,
        "work",
        "Insertion Order.pdf",
        "application/pdf",
        PDF,
    )
    .await;
    let v = ok(&res);
    assert_eq!(v["size_bytes"], PDF.len());
    assert_eq!(v["sha256"], sha(PDF));
    assert_eq!(v["content_type"], "application/pdf");
    assert_eq!(
        v["scan"]["status"], "passed_policy",
        "must not say clean when no antivirus ran"
    );
    assert_eq!(
        v["scan"]["av_scanned"], false,
        "no AV configured must be said plainly"
    );
    assert!(v["attachment_id"].as_str().unwrap().starts_with("att_"));
    let text = serde_json::to_string(&res).unwrap();
    assert!(
        !text.contains(&base64::engine::general_purpose::STANDARD.encode(PDF)),
        "bytes must not be echoed"
    );
}

#[tokio::test]
async fn draft_carries_the_uploaded_file_byte_for_byte() {
    let r = rig().await;
    let id = upload_pdf(&r.client, "work").await;
    ok(&call(&r.client, "mail_create_draft", json!({
        "account": "work", "to": [{ "email": "pm@acme.example" }], "subject": "IO", "text": "see attached",
        "attachments": [{ "attachment_id": id }],
    })).await);
    let d = r.drafts.lock().unwrap();
    assert_eq!(d[0].attachments.len(), 1);
    assert_eq!(d[0].attachments[0].data, PDF);
    assert_eq!(d[0].attachments[0].filename, "Insertion Order.pdf");
    assert_eq!(d[0].attachments[0].content_type, "application/pdf");
}

#[tokio::test]
async fn compose_send_shows_the_manifest_then_sends_only_after_confirmation_and_approval() {
    let r = rig().await;
    let id = upload_pdf(&r.client, "work").await;

    // 1. No confirmation: nothing sent, preview lists the file.
    let first = err(&call(&r.client, "mail_send_approved", compose(&id, false)).await);
    assert_eq!(first["code"], "SEND_NOT_APPROVED");
    let prev = &first["preview"];
    assert_eq!(prev["attachment_count"], 1);
    assert_eq!(prev["attachments"][0]["filename"], "Insertion Order.pdf");
    assert_eq!(prev["attachments"][0]["size_bytes"], PDF.len());
    assert_eq!(prev["attachments"][0]["sha256"], sha(PDF));
    assert!(
        prev["attachments"][0]["scan"]
            .as_str()
            .unwrap()
            .contains("NOT virus-scanned")
    );
    assert!(prev["estimated_message_bytes"].as_u64().unwrap() > PDF.len() as u64);
    assert_eq!(r.out.attempts.load(Ordering::SeqCst), 0);

    // 2. Confirmed, but the owner has not approved: a pending request carrying the manifest.
    let denied = err(&call(&r.client, "mail_send_approved", compose(&id, true)).await);
    assert_eq!(denied["code"], "SEND_NOT_APPROVED");
    let req_id = denied["request_id"].as_str().unwrap().to_owned();
    let desc = r.out.pending_descriptor(&req_id);
    assert_eq!(desc.attachments().len(), 1);
    assert_eq!(desc.attachments()[0].filename, "Insertion Order.pdf");
    assert_eq!(desc.attachments()[0].size, PDF.len() as u64);
    assert_eq!(r.out.attempts.load(Ordering::SeqCst), 0);

    // 3. Owner approves out of band; the same call now sends, with the exact bytes.
    let token = r.out.owner_grants(&req_id);
    let mut approved = compose(&id, true);
    approved["approval_id"] = json!(token);
    let sent = ok(&call(&r.client, "mail_send_approved", approved).await);
    assert_eq!(sent["sent"], true);
    assert_eq!(sent["attachment_count"], 1);
    let got = r.out.sent.lock().unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].attachments[0].data, PDF);
    assert_eq!(sha(&got[0].attachments[0].data), sha(PDF));
}

#[tokio::test]
async fn an_approval_for_one_file_does_not_authorize_a_different_file() {
    let r = rig().await;
    let a = upload_pdf(&r.client, "work").await;
    let denied = err(&call(&r.client, "mail_send_approved", compose(&a, true)).await);
    let token = r.out.owner_grants(denied["request_id"].as_str().unwrap());
    // Same message and filename, but different bytes behind a different attachment id.
    let other = ok(&upload(
        &r.client,
        "work",
        "Insertion Order.pdf",
        "application/pdf",
        b"%PDF-1.7 TAMPERED $50000",
    )
    .await);
    let mut swapped = compose(other["attachment_id"].as_str().unwrap(), true);
    swapped["approval_id"] = json!(token.clone());
    assert_eq!(
        err(&call(&r.client, "mail_send_approved", swapped).await)["code"],
        "SEND_NOT_APPROVED"
    );
    assert_eq!(
        r.out.attempts.load(Ordering::SeqCst),
        0,
        "swapped file must not be sent"
    );
    // The failed attempt did not burn the approval: the genuine message still goes out.
    let mut genuine = compose(&a, true);
    genuine["approval_id"] = json!(token);
    ok(&call(&r.client, "mail_send_approved", genuine).await);
    assert_eq!(r.out.attempts.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn an_unsendable_message_neither_requests_nor_spends_an_approval() {
    let r = rig().await;
    let id = upload_pdf(&r.client, "work").await;
    let set_cap = |max_attachment_bytes| {
        *r.out.limits.lock().unwrap() = SmtpLimits {
            max_attachment_bytes,
            ..SmtpLimits::default()
        };
    };

    // The SMTP side would refuse the file: the owner is not asked to approve it.
    set_cap(PDF.len() - 1);
    let refused = err(&call(&r.client, "mail_send_approved", compose(&id, true)).await);
    assert_eq!(refused["code"], "LIMIT_EXCEEDED");
    assert!(r.out.pending.lock().unwrap().is_empty());

    // An approval granted earlier survives the refusal and still sends once the cap allows it.
    set_cap(PDF.len());
    let denied = err(&call(&r.client, "mail_send_approved", compose(&id, true)).await);
    let mut approved = compose(&id, true);
    approved["approval_id"] = json!(r.out.owner_grants(denied["request_id"].as_str().unwrap()));
    set_cap(PDF.len() - 1);
    let refused = err(&call(&r.client, "mail_send_approved", approved.clone()).await);
    assert_eq!(refused["code"], "LIMIT_EXCEEDED");
    assert_eq!(r.out.attempts.load(Ordering::SeqCst), 0);
    set_cap(PDF.len());
    let sent = ok(&call(&r.client, "mail_send_approved", approved).await);
    assert_eq!(sent["sent"], true);
    assert_eq!(r.out.attempts.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn other_accounts_cannot_see_use_or_delete_an_attachment() {
    let r = rig().await;
    let id = upload_pdf(&r.client, "work").await;
    for (tool, args) in [
        (
            "mail_get_attachment_status",
            json!({ "account": "other", "attachment_id": id }),
        ),
        (
            "mail_delete_uploaded_attachment",
            json!({ "account": "other", "attachment_id": id }),
        ),
    ] {
        let e = err(&call(&r.client, tool, args).await);
        assert_eq!(e["code"], "ATTACHMENT_NOT_FOUND", "{tool}");
        assert!(
            e["recovery"].as_str().is_some(),
            "{tool}: actionable recovery hint"
        );
    }
    let cross = json!({
        "account": "other", "to": [{ "email": "x@y.example" }], "subject": "s", "text": "t",
        "attachments": [{ "attachment_id": id }],
    });
    assert_eq!(
        err(&call(&r.client, "mail_create_draft", cross).await)["code"],
        "ATTACHMENT_NOT_FOUND"
    );
    assert!(r.drafts.lock().unwrap().is_empty());
    let listed = ok(&call(
        &r.client,
        "mail_list_uploaded_attachments",
        json!({ "account": "other" }),
    )
    .await);
    assert_eq!(listed["attachments"], json!([]));
    // Still intact for its owner account.
    assert_eq!(
        ok(&call(
            &r.client,
            "mail_get_attachment_status",
            json!({ "account": "work", "attachment_id": id })
        )
        .await)["status"],
        "READY"
    );
}

#[tokio::test]
async fn guessed_or_malformed_ids_look_like_unknown_ones() {
    let r = rig().await;
    for id in [
        "att_00000000000000000000000000000000",
        "../../etc/passwd",
        "att_%00",
        "att_ffffffffffffffffffffffffffffffff",
    ] {
        let e = err(&call(
            &r.client,
            "mail_get_attachment_status",
            json!({ "account": "work", "attachment_id": id }),
        )
        .await);
        assert_eq!(e["code"], "ATTACHMENT_NOT_FOUND", "{id}");
    }
}

#[tokio::test]
async fn blocked_content_is_refused_with_a_reason_and_recovery_hint() {
    let r = rig().await;
    let e = err(&upload(
        &r.client,
        "work",
        "invoice.pdf",
        "application/pdf",
        b"MZ\x90\0\x03\0\0\0 definitely not a pdf",
    )
    .await);
    assert_eq!(e["code"], "ATTACHMENT_QUARANTINED");
    assert!(e["message"].as_str().unwrap().contains("executable"));
    assert!(e["recovery"].as_str().unwrap().contains("never be sent"));
    let blocked = e["attachment_id"].as_str().unwrap();
    // Even knowing the id, it cannot be put on a message.
    let used = err(&call(&r.client, "mail_send_approved", compose(blocked, true)).await);
    assert_eq!(used["code"], "ATTACHMENT_QUARANTINED");
    assert_eq!(r.out.attempts.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn size_and_encoding_are_validated_before_work_is_done() {
    let r = rig().await;
    let huge = "A".repeat(900_000); // 675 kB decoded: over the 700 KiB? no, so shrink the limit below
    let small = AttachmentLimits {
        max_inline_upload_bytes: 100,
        ..AttachmentLimits::default()
    };
    let rs = rig_with(FakeBackend::default(), small, None, agent()).await;
    let e = err(&call(&rs.client, "mail_upload_attachment", json!({
        "account": "work", "filename": "a.bin", "content_type": "application/octet-stream", "data_base64": huge,
    })).await);
    assert_eq!(e["code"], "ATTACHMENT_TOO_LARGE");
    assert!(e["recovery"].as_str().is_some());
    let bad = err(&call(&r.client, "mail_upload_attachment", json!({
        "account": "work", "filename": "a.pdf", "content_type": "application/pdf", "data_base64": "not base64 !!!",
    })).await);
    assert_eq!(bad["code"], "INVALID_INPUT");
    let data_uri = err(&call(&r.client, "mail_upload_attachment", json!({
        "account": "work", "filename": "a.pdf", "content_type": "application/pdf", "data_base64": "data:application/pdf;base64,JVBERg==",
    })).await);
    assert_eq!(data_uri["code"], "INVALID_INPUT");
    let wrong_sum = err(&call(&r.client, "mail_upload_attachment", json!({
        "account": "work", "filename": "a.pdf", "content_type": "application/pdf",
        "data_base64": base64::engine::general_purpose::STANDARD.encode(PDF), "expected_sha256": "00".repeat(32),
    })).await);
    assert_eq!(wrong_sum["code"], "ATTACHMENT_CHECKSUM_MISMATCH");
}

fn draft_message(uid: u32, to: &str, subject: &str, text: &str) -> openmail_core::model::Message {
    use openmail_core::model::{Address, Flags, Message, MessageBody, MessageSummary, Untrusted};
    let addr = |e: &str| Address {
        name: None,
        email: e.into(),
    };
    Message {
        summary: MessageSummary {
            reference: msg_ref_in("work", "Drafts", uid),
            message_id: None,
            subject: Untrusted(subject.into()),
            from: vec![addr("me@work.example")],
            to: vec![addr(to)],
            date: None,
            flags: Flags {
                draft: true,
                ..Flags::default()
            },
            has_attachments: false,
            size: None,
        },
        cc: vec![],
        in_reply_to: None,
        references: vec![],
        body: MessageBody {
            text: Some(Untrusted(text.into())),
            html_sanitized: None,
            truncated: false,
        },
        attachments: vec![],
    }
}

fn draft_with_attachment(uid: u32) -> openmail_core::model::Message {
    let mut m = draft_message(uid, "pm@acme.example", "Existing", "body");
    m.attachments = vec![AttachmentMeta {
        index: 0,
        filename: Some("inv.pdf".into()),
        content_type: "application/pdf".into(),
        size: 14,
        inline: false,
        content_id: None,
    }];
    m
}

#[tokio::test]
async fn updating_a_draft_keeps_removes_or_replaces_its_attachments_explicitly() {
    let backend = FakeBackend {
        extra_messages: vec![draft_with_attachment(77)],
        ..FakeBackend::default()
    };
    let r = rig_with(backend, AttachmentLimits::default(), None, agent()).await;
    let draft_ref = msg_ref_in("work", "Drafts", 77).encode();
    let base = |extra: Value| {
        let mut v = json!({ "message_ref": draft_ref, "to": [{ "email": "pm@acme.example" }], "subject": "S", "text": "new body" });
        v.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        v
    };
    // Omitted: the existing file survives the rebuild instead of vanishing.
    ok(&call(&r.client, "mail_update_draft", base(json!({}))).await);
    {
        let d = r.drafts.lock().unwrap();
        assert_eq!(d.last().unwrap().attachments.len(), 1);
        assert_eq!(d.last().unwrap().attachments[0].filename, "inv.pdf");
        assert_eq!(d.last().unwrap().attachments[0].data, b"%PDF-1.4 hello");
    }
    // Explicit empty list: removed, on purpose.
    ok(&call(
        &r.client,
        "mail_update_draft",
        base(json!({ "attachments": [] })),
    )
    .await);
    assert!(
        r.drafts
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .attachments
            .is_empty()
    );
    // Explicit list: replaced by exactly that.
    let id = upload_pdf(&r.client, "work").await;
    ok(&call(
        &r.client,
        "mail_update_draft",
        base(json!({ "attachments": [{ "attachment_id": id }] })),
    )
    .await);
    let d = r.drafts.lock().unwrap();
    assert_eq!(d.last().unwrap().attachments.len(), 1);
    assert_eq!(d.last().unwrap().attachments[0].data, PDF);
}

fn msg_ref_in(account: &str, folder: &str, uid: u32) -> openmail_core::ids::MessageRef {
    openmail_core::ids::MessageRef {
        account: AccountId::new(account).unwrap(),
        folder: folder.into(),
        uid_validity: UID_VALIDITY,
        uid,
    }
}

#[tokio::test]
async fn sending_a_saved_draft_includes_its_attachments_and_screens_them() {
    let backend = FakeBackend {
        extra_messages: vec![draft_with_attachment(77)],
        ..FakeBackend::default()
    };
    let r = rig_with(backend, AttachmentLimits::default(), None, agent()).await;
    let draft_ref = msg_ref_in("work", "Drafts", 77).encode();
    let denied = err(&call(
        &r.client,
        "mail_send_approved",
        json!({ "message_ref": draft_ref }),
    )
    .await);
    let desc = r
        .out
        .pending_descriptor(denied["request_id"].as_str().unwrap());
    assert_eq!(
        desc.attachments().len(),
        1,
        "the approver sees the draft's file"
    );
    assert_eq!(desc.attachments()[0].filename, "inv.pdf");
    assert!(
        desc.attachments()[0]
            .scan
            .as_deref()
            .unwrap()
            .contains("static policy")
    );

    // A draft whose attachment is really an executable is refused, not silently sent.
    let mut evil = draft_message(78, "pm@acme.example", "x", "y");
    evil.attachments = draft_with_attachment(78).attachments;
    let backend = FakeBackend {
        extra_messages: vec![evil],
        attachment_filename: "invoice.pdf".into(),
        attachment_bytes: b"MZ\x90\0\x03\0\0\0 evil".to_vec(),
        ..FakeBackend::default()
    };
    let r2 = rig_with(backend, AttachmentLimits::default(), None, agent()).await;
    let blocked = err(&call(
        &r2.client,
        "mail_send_approved",
        json!({ "message_ref": msg_ref_in("work", "Drafts", 78).encode() }),
    )
    .await);
    assert_eq!(blocked["code"], "ATTACHMENT_QUARANTINED");
    assert_eq!(r2.out.attempts.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn forwarding_can_keep_drop_or_select_attachments() {
    let r = rig().await;
    let src = msg_ref("work", 2, UID_VALIDITY).encode(); // fake message 2 has attachment index 0
    let fwd = |extra: Value| {
        let mut v = json!({ "message_ref": src, "to": [{ "email": "boss@work.example" }] });
        v.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        v
    };
    let count = |id: &str| r.out.pending_descriptor(id).attachments().len();
    let default = err(&call(&r.client, "mail_forward_approved", fwd(json!({}))).await);
    assert_eq!(
        count(default["request_id"].as_str().unwrap()),
        1,
        "default behaviour unchanged: forwards the original"
    );
    let none = err(&call(
        &r.client,
        "mail_forward_approved",
        fwd(json!({ "include_attachments": false })),
    )
    .await);
    assert_eq!(count(none["request_id"].as_str().unwrap()), 0);
    let picked = err(&call(
        &r.client,
        "mail_forward_approved",
        fwd(json!({ "attachment_indices": [0] })),
    )
    .await);
    assert_eq!(count(picked["request_id"].as_str().unwrap()), 1);
    let bad = err(&call(
        &r.client,
        "mail_forward_approved",
        fwd(json!({ "attachment_indices": [9] })),
    )
    .await);
    assert_eq!(bad["code"], "INVALID_INPUT");
    assert_eq!(
        r.out.attempts.load(Ordering::SeqCst),
        0,
        "forwards always need the owner"
    );
}

#[tokio::test]
async fn reuse_received_attachment_respects_accounts_and_flags() {
    let r = rig().await;
    let src = msg_ref("work", 2, UID_VALIDITY).encode();
    let v = ok(&call(
        &r.client,
        "mail_reuse_received_attachment",
        json!({ "account": "work", "message_ref": src, "index": 0 }),
    )
    .await);
    assert_eq!(v["source"], "received");
    assert_eq!(v["status"], "READY");
    assert_eq!(v["sha256"], sha(b"%PDF-1.4 hello"));
    // Cross-account needs the explicit flag.
    let denied = err(&call(
        &r.client,
        "mail_reuse_received_attachment",
        json!({ "account": "other", "message_ref": src, "index": 0 }),
    )
    .await);
    assert_eq!(denied["code"], "ACCESS_DENIED");
    let allowed = ok(&call(
        &r.client,
        "mail_reuse_received_attachment",
        json!({ "account": "other", "message_ref": src, "index": 0, "allow_cross_account": true }),
    )
    .await);
    assert_eq!(allowed["status"], "READY");
    // A principal without Read on the source account cannot copy from it even with the flag.
    let no_read = Principal::new(
        "agent2",
        [
            AccountId::new("work").unwrap(),
            AccountId::new("other").unwrap(),
        ],
        [Action::Draft, Action::Send],
    );
    let r2 = rig_with(
        FakeBackend::default(),
        AttachmentLimits::default(),
        None,
        no_read,
    )
    .await;
    let e = err(&call(
        &r2.client,
        "mail_reuse_received_attachment",
        json!({ "account": "work", "message_ref": src, "index": 0 }),
    )
    .await);
    assert_eq!(e["code"], "ACCESS_DENIED");
}

#[tokio::test]
async fn upload_links_need_a_public_url_and_finalize_reports_progress() {
    let none = rig_with(
        FakeBackend::default(),
        AttachmentLimits::default(),
        None,
        agent(),
    )
    .await;
    assert_eq!(
        err(&call(
            &none.client,
            "mail_create_attachment_upload",
            json!({ "account": "work" })
        )
        .await)["code"],
        "UNSUPPORTED"
    );

    let r = rig().await;
    let s = ok(&call(
        &r.client,
        "mail_create_attachment_upload",
        json!({ "account": "work", "filename": "Contract.pdf" }),
    )
    .await);
    let url = s["upload_url"].as_str().unwrap();
    assert!(url.starts_with("https://mail.example.com/upload/"), "{url}");
    assert!(
        !url.contains("//upload"),
        "trailing slash of the base is trimmed"
    );
    assert_eq!(s["max_bytes"], 10 * 1024 * 1024);
    let upload_id = s["upload_id"].as_str().unwrap();
    assert!(
        !url.contains(upload_id),
        "the capability token is not the public upload id"
    );
    let waiting = ok(&call(
        &r.client,
        "mail_finalize_attachment_upload",
        json!({ "account": "work", "upload_id": upload_id }),
    )
    .await);
    assert_eq!(waiting["status"], "PENDING_UPLOAD");
    assert!(waiting["attachment"].is_null());
    // Another account cannot even poll it.
    assert_eq!(
        err(&call(
            &r.client,
            "mail_finalize_attachment_upload",
            json!({ "account": "other", "upload_id": upload_id })
        )
        .await)["code"],
        "ATTACHMENT_NOT_FOUND"
    );
}

#[tokio::test]
async fn list_reports_limits_usage_and_deleting_frees_quota() {
    let r = rig().await;
    let id = upload_pdf(&r.client, "work").await;
    let l = ok(&call(
        &r.client,
        "mail_list_uploaded_attachments",
        json!({ "account": "work" }),
    )
    .await);
    assert_eq!(l["stored_count"], 1);
    assert_eq!(l["stored_bytes"], PDF.len());
    assert_eq!(l["limits"]["max_attachments_per_message"], 10);
    assert_eq!(l["limits"]["http_upload_available"], true);
    assert_eq!(l["limits"]["antivirus_configured"], false);
    ok(&call(
        &r.client,
        "mail_delete_uploaded_attachment",
        json!({ "account": "work", "attachment_id": id }),
    )
    .await);
    let l = ok(&call(
        &r.client,
        "mail_list_uploaded_attachments",
        json!({ "account": "work" }),
    )
    .await);
    assert_eq!(l["stored_bytes"], 0);
    assert_eq!(
        err(&call(&r.client, "mail_send_approved", compose(&id, true)).await)["code"],
        "ATTACHMENT_NOT_FOUND"
    );
}

#[tokio::test]
async fn too_many_attachments_or_bytes_in_one_message_is_rejected_before_approval() {
    let limits = AttachmentLimits {
        max_attachments_per_message: 2,
        ..AttachmentLimits::default()
    };
    let r = rig_with(FakeBackend::default(), limits, None, agent()).await;
    let mut refs = vec![];
    for i in 0..3 {
        let v = ok(&upload(
            &r.client,
            "work",
            &format!("f{i}.pdf"),
            "application/pdf",
            PDF,
        )
        .await);
        refs.push(json!({ "attachment_id": v["attachment_id"] }));
    }
    let mut args = compose("x", true);
    args["attachments"] = json!(refs);
    assert_eq!(
        err(&call(&r.client, "mail_send_approved", args).await)["code"],
        "LIMIT_EXCEEDED"
    );
    assert!(
        r.out.pending.lock().unwrap().is_empty(),
        "no approval request for an invalid message"
    );
}

#[tokio::test]
async fn attachments_without_a_service_say_unsupported_not_silently_ignored() {
    let (server_io, client_io) = tokio::io::duplex(1024 * 1024);
    let server = build_server_with(
        Arc::new(Config::from_toml(CONFIG).unwrap()),
        FakeBackend::default(),
        agent(),
        RateLimits::default(),
    );
    tokio::spawn(async move {
        if let Ok(running) = server.serve(server_io).await {
            let _ = running.waiting().await;
        }
    });
    let c = ().serve(client_io).await.unwrap();
    let e = err(&call(
        &c,
        "mail_create_draft",
        json!({
            "account": "work", "to": [{ "email": "a@b.example" }], "subject": "s", "text": "t",
            "attachments": [{ "attachment_id": "att_00000000000000000000000000000000" }],
        }),
    )
    .await);
    assert_eq!(e["code"], "UNSUPPORTED");
    // And the plain, attachment-free draft flow is untouched.
    ok(&call(&c, "mail_create_draft", json!({ "account": "work", "to": [{ "email": "a@b.example" }], "subject": "s", "text": "t" })).await);
}
