//! Attachment-bearing drafts and Sent copies against a real IMAP server (GreenMail): the bytes
//! that go in must be the bytes that come out, through the same BODYSTRUCTURE path the send and
//! draft-preservation code uses. Skips loudly without docker; OPENMAIL_REQUIRE_DOCKER=1 fails.
#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]

#[path = "greenmail/harness.rs"]
mod harness;

use futures::TryStreamExt;
use harness::*;
use mail_parser::MessageParser;
use openmail_core::ErrorCode;
use openmail_core::backend::{AttachmentSource, MailBackend, MailDrafts, SentFolder};
use openmail_core::config::{AccountConfig, Limits, TlsMode};
use openmail_core::ids::AccountId;
use openmail_core::model::{Address, AttachmentMeta, DraftAttachment, DraftInput, PageRequest};
use openmail_imap::ImapBackend;
use openmail_smtp::builder::build_message;
use openmail_smtp::{Attachment, SendRequest, SmtpLimits};

const PW: &str = "secret";
const MAX: usize = 20 * 1024 * 1024;

fn id() -> AccountId {
    AccountId::new("alice").unwrap()
}

fn addr(e: &str) -> Address {
    Address {
        name: None,
        email: e.into(),
    }
}

struct Env {
    gm: Greenmail,
    proxy: TlsProxy,
}

async fn env() -> Option<Env> {
    let gm = Greenmail::start(&[("alice", PW)])?;
    let proxy = TlsProxy::spawn(gm.port, Mode::Implicit, false).await;
    Some(Env { gm, proxy })
}

fn backend(env: &Env) -> ImapBackend {
    let mut c: AccountConfig = account("alice", "alice", "PW", env.proxy.port, TlsMode::Implicit);
    c.read_only = false;
    c.permissions.drafts = true;
    c.permissions.send = true;
    c.folders.drafts = Some("Drafts".into());
    c.folders.sent = Some("Sent".into());
    ImapBackend::with_extra_roots(
        vec![c],
        Limits::default(),
        secrets(&[("PW", PW)]),
        std::slice::from_ref(&env.proxy.cert),
    )
    .unwrap()
}

fn blob(seed: u32, len: usize) -> Vec<u8> {
    (0..len as u32)
        .map(|i| (i.wrapping_add(seed).wrapping_mul(2_654_435_761) >> 9) as u8)
        .collect()
}

fn part(name: &str, ctype: &str, data: &[u8]) -> DraftAttachment {
    DraftAttachment {
        filename: name.into(),
        content_type: ctype.into(),
        data: data.to_vec(),
        content_id: None,
    }
}

async fn raw_of(env: &Env, folder: &str, uid: u32) -> Vec<u8> {
    let mut s = env.gm.admin("alice", PW).await;
    s.select(folder).await.unwrap();
    let f: Vec<_> = s
        .uid_fetch(uid.to_string(), "BODY.PEEK[]")
        .await
        .unwrap()
        .try_collect()
        .await
        .unwrap();
    f[0].body().expect("body").to_vec()
}

/// Reads every attachment of `r` back through the backend and returns (meta, bytes).
async fn read_back(
    b: &ImapBackend,
    r: &openmail_core::ids::MessageRef,
) -> Vec<(AttachmentMeta, Vec<u8>)> {
    let m = b.get_message(r, 0).await.unwrap();
    let mut out = vec![];
    for meta in m.attachments {
        let a = b.get_attachment(r, meta.index, MAX).await.unwrap();
        out.push((meta, a.bytes));
    }
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn draft_attachments_survive_a_real_imap_roundtrip_byte_for_byte() {
    let Some(env) = env().await else { return };
    let mut admin = env.gm.admin("alice", PW).await;
    admin.create("Drafts").await.unwrap();
    admin.create("Sent").await.unwrap();
    let b = backend(&env);
    let a = id();

    let pdf = blob(1, 300_000);
    let csv = b"name,amount\r\nAcme,500\r\n".to_vec();
    let png = blob(2, 3_000);
    let unicode = blob(3, 4_321);
    let draft = DraftInput {
        to: vec![addr("pm@acme.example")],
        subject: "Insertion Order".into(),
        text: Some("Please find the order attached.".into()),
        html: Some(r#"<p>Logo: <img src="cid:logo@openmail"></p>"#.into()),
        attachments: vec![
            part("Insertion Order.pdf", "application/pdf", &pdf),
            part("data.csv", "text/csv", &csv),
            part(
                "Rechnung_Müller_数据 (final).pdf",
                "application/pdf",
                &unicode,
            ),
            DraftAttachment {
                content_id: Some("logo@openmail".into()),
                ..part("logo.png", "image/png", &png)
            },
        ],
        ..DraftInput::default()
    };
    let r1 = b.create_draft(&a, draft).await.unwrap();

    // What the server stored is a standards-shaped message an independent parser understands.
    let raw = raw_of(&env, "Drafts", r1.uid).await;
    let parsed = MessageParser::default().parse(&raw).unwrap();
    assert_eq!(
        parsed.root_part().content_type().unwrap().subtype(),
        Some("mixed")
    );
    assert_eq!(parsed.attachments().count(), 4);

    // And OpenMail's own read path (BODYSTRUCTURE → section fetch → decode) returns identical bytes.
    let back = read_back(&b, &r1).await;
    assert_eq!(back.len(), 4);
    let by_name = |n: &str| {
        back.iter()
            .find(|(m, _)| m.filename.as_deref() == Some(n))
            .unwrap_or_else(|| {
                panic!(
                    "missing {n}: {:?}",
                    back.iter().map(|(m, _)| &m.filename).collect::<Vec<_>>()
                )
            })
    };
    assert!(by_name("Insertion Order.pdf").1 == pdf, "pdf bytes differ");
    assert!(
        by_name("data.csv").1 == csv,
        "csv: {:?} vs {:?}",
        String::from_utf8_lossy(&by_name("data.csv").1),
        String::from_utf8_lossy(&csv)
    );
    assert!(
        by_name("Rechnung_Müller_数据 (final).pdf").1 == unicode,
        "unicode-named file differs"
    );
    let logo = by_name("logo.png");
    assert!(logo.1 == png);
    assert!(
        logo.0.inline && logo.0.content_id.as_deref() == Some("logo@openmail"),
        "{:?}",
        logo.0
    );
    assert_eq!(
        by_name("Insertion Order.pdf").0.content_type,
        "application/pdf"
    );

    // Replace the file set: the new draft has exactly the new files; the old reference is gone.
    let only_csv = DraftInput {
        to: vec![addr("pm@acme.example")],
        subject: "Insertion Order v2".into(),
        text: Some("v2".into()),
        attachments: vec![part("data.csv", "text/csv", &csv)],
        ..DraftInput::default()
    };
    let r2 = b.update_draft(&r1, only_csv).await.unwrap();
    assert_ne!(r2.uid, r1.uid);
    let back2 = read_back(&b, &r2).await;
    assert_eq!(back2.len(), 1);
    assert!(back2[0].1 == csv);
    assert!(
        b.get_message(&r1, 0).await.is_err(),
        "replaced draft is gone"
    );

    // Remove all attachments: a plain text draft remains.
    let r3 = b
        .update_draft(
            &r2,
            DraftInput {
                to: vec![addr("pm@acme.example")],
                subject: "v3".into(),
                text: Some("v3".into()),
                ..DraftInput::default()
            },
        )
        .await
        .unwrap();
    assert!(read_back(&b, &r3).await.is_empty());
    // Exactly one draft remains in the folder throughout.
    assert_eq!(admin.select("Drafts").await.unwrap().exists, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_draft_made_by_another_client_keeps_its_files_when_read_back_for_preservation() {
    let Some(env) = env().await else { return };
    let mut admin = env.gm.admin("alice", PW).await;
    admin.create("Drafts").await.unwrap();
    // A draft authored elsewhere (SnappyMail-style): base64 PDF with an RFC 2231 encoded name.
    let pdf = blob(7, 50_000);
    let msg = openmail_smtp::builder::build_message(
        &SendRequest {
            idempotency_key: "k".into(),
            from: addr("alice@example.com"),
            to: vec![addr("bob@example.org")],
            cc: vec![],
            bcc: vec![],
            subject: "From another client".into(),
            text: Some("hello".into()),
            html: None,
            attachments: vec![Attachment::new(
                "Contrat – signé.pdf",
                "application/pdf",
                pdf.clone(),
            )],
            in_reply_to: None,
            references: vec![],
        },
        "<foreign@example.com>",
    )
    .unwrap();
    admin
        .append("Drafts", Some("(\\Draft)"), None, msg.raw)
        .await
        .unwrap();
    let b = backend(&env);
    let a = id();
    let listed = b
        .list_messages(
            &a,
            "Drafts",
            PageRequest {
                cursor: None,
                limit: 10,
            },
        )
        .await
        .unwrap();
    let r = listed.items[0].reference.clone();
    let back = read_back(&b, &r).await;
    assert_eq!(back.len(), 1);
    assert_eq!(back[0].0.filename.as_deref(), Some("Contrat – signé.pdf"));
    assert!(back[0].1 == pdf);
}

#[tokio::test(flavor = "multi_thread")]
async fn sent_copy_is_the_message_that_was_submitted_with_working_attachments() {
    let Some(env) = env().await else { return };
    let mut admin = env.gm.admin("alice", PW).await;
    admin.create("Sent").await.unwrap();
    let b = backend(&env);
    let a = id();
    let xlsx = blob(11, 80_000);
    let built = build_message(
        &SendRequest {
            idempotency_key: "k".into(),
            from: addr("alice@example.com"),
            to: vec![addr("pm@acme.example")],
            cc: vec![],
            bcc: vec![addr("hidden@acme.example")],
            subject: "Report".into(),
            text: Some("report attached".into()),
            html: None,
            attachments: vec![Attachment::new(
                "Report.xlsx",
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                xlsx.clone(),
            )],
            in_reply_to: Some("<orig@example.org>".into()),
            references: vec!["<orig@example.org>".into()],
        },
        "<sent-1@example.com>",
    )
    .unwrap();
    b.append_sent(&a, built.raw.clone()).await.unwrap();
    let stored = raw_of(&env, "Sent", 1).await;
    assert!(
        stored == built.raw,
        "the Sent copy must be byte-identical to what was submitted"
    );
    let m = MessageParser::default().parse(&stored).unwrap();
    assert_eq!(
        m.attachments().next().unwrap().attachment_name(),
        Some("Report.xlsx")
    );
    assert!(m.attachments().next().unwrap().decoded().as_ref() == xlsx.as_slice());
    assert!(
        !String::from_utf8_lossy(&stored).contains("hidden@acme.example"),
        "Bcc stays out of the Sent copy's headers"
    );
    assert!(String::from_utf8_lossy(&stored).contains("In-Reply-To: <orig@example.org>"));
}

#[tokio::test(flavor = "multi_thread")]
async fn draft_size_limits_follow_the_configured_smtp_limits() {
    let Some(env) = env().await else { return };
    let mut admin = env.gm.admin("alice", PW).await;
    admin.create("Drafts").await.unwrap();
    // One MiB over the built-in per-file default.
    let big = blob(7, SmtpLimits::default().max_attachment_bytes + 1024 * 1024);
    let draft = DraftInput {
        to: vec![addr("pm@acme.example")],
        subject: "Large file".into(),
        text: Some("Attached.".into()),
        attachments: vec![part("scan.bin", "application/octet-stream", &big)],
        ..DraftInput::default()
    };

    let refused = backend(&env)
        .create_draft(&id(), draft.clone())
        .await
        .unwrap_err();
    assert_eq!(refused.code(), ErrorCode::LimitExceeded);

    let raised = backend(&env).with_draft_limits(SmtpLimits {
        max_attachment_bytes: big.len(),
        ..SmtpLimits::default()
    });
    let r = raised.create_draft(&id(), draft).await.unwrap();
    let m = raised.get_message(&r, 0).await.unwrap();
    let stored = raised
        .get_attachment(&r, m.attachments[0].index, big.len())
        .await
        .unwrap();
    assert!(stored.bytes == big, "stored file differs from the original");
}
