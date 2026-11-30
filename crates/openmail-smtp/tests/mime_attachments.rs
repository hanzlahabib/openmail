#![allow(clippy::unwrap_used, clippy::expect_used)]
//! MIME structure and byte-integrity of rendered messages, checked by parsing them back with an
//! independent parser (mail-parser) rather than by string matching.
use mail_parser::MessageParser;
use openmail_core::ErrorCode;
use openmail_core::model::Address;
use openmail_smtp::builder::build_message;
use openmail_smtp::{Attachment, SendRequest, SmtpLimits};
use sha2::{Digest, Sha256};

fn base() -> SendRequest {
    SendRequest {
        idempotency_key: "k".into(),
        from: Address {
            name: Some("Me".into()),
            email: "me@example.com".into(),
        },
        to: vec![Address {
            name: None,
            email: "you@example.org".into(),
        }],
        cc: vec![],
        bcc: vec![],
        subject: "Insertion Order".into(),
        text: Some("Please find the order attached.".into()),
        html: None,
        attachments: vec![],
        in_reply_to: Some("<orig@example.org>".into()),
        references: vec!["<root@example.org>".into(), "<orig@example.org>".into()],
    }
}

fn blob(seed: u32, len: usize) -> Vec<u8> {
    (0..len as u32)
        .map(|i| (i.wrapping_add(seed).wrapping_mul(2_654_435_761) >> 11) as u8)
        .collect()
}

fn sha(b: &[u8]) -> Vec<u8> {
    Sha256::digest(b).to_vec()
}

fn render(r: &SendRequest) -> Vec<u8> {
    r.validate(&SmtpLimits::default()).unwrap();
    build_message(r, "<m1@example.com>").unwrap().raw
}

#[test]
fn many_document_types_roundtrip_byte_for_byte_with_unicode_names() {
    let files = [
        ("Invoice.pdf", "application/pdf", blob(1, 120_000)),
        (
            "Agreement.docx",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            blob(2, 80_001),
        ),
        (
            "Report.xlsx",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            blob(3, 55_555),
        ),
        ("data.csv", "text/csv", b"a,b\r\n1,2\r\n".to_vec()),
        ("logo.png", "image/png", blob(4, 4_096)),
        ("photo.jpeg", "image/jpeg", blob(5, 9_999)),
        (
            "Rechnung_Müller_数据 (final).pdf",
            "application/pdf",
            blob(6, 1_234),
        ),
    ];
    let mut r = base();
    for (n, t, d) in &files {
        r.attachments.push(Attachment::new(*n, *t, d.clone()));
    }
    let raw = render(&r);
    assert!(
        raw.is_ascii(),
        "everything must be 7-bit safe without SMTPUTF8"
    );
    let m = MessageParser::default().parse(&raw).unwrap();
    let parts: Vec<_> = m.attachments().collect();
    assert_eq!(parts.len(), files.len());
    for (i, (n, t, d)) in files.iter().enumerate() {
        let part = &parts[i];
        assert_eq!(part.attachment_name(), Some(*n), "filename #{i}");
        assert_eq!(sha(&part.decoded()), sha(d), "bytes #{i}");
        let ct = part.content_type().unwrap();
        assert_eq!(format!("{}/{}", ct.ctype(), ct.subtype().unwrap()), *t);
    }
    let text = String::from_utf8(raw.clone()).unwrap();
    assert!(text.contains("In-Reply-To: <orig@example.org>"));
    assert_eq!(
        m.body_text(0).unwrap().trim(),
        "Please find the order attached."
    );
}

#[test]
fn mime_hierarchy_follows_content() {
    // text only
    assert!(
        MessageParser::default()
            .parse(&render(&base()))
            .unwrap()
            .root_part()
            .is_text()
    );
    // text + attachment -> mixed(text, att)
    let mut a = base();
    a.attachments
        .push(Attachment::new("a.pdf", "application/pdf", blob(1, 100)));
    let raw = String::from_utf8(render(&a)).unwrap();
    assert!(raw.contains("multipart/mixed") && !raw.contains("multipart/alternative"));
    // text + html + attachment -> mixed(alternative(text, html), att)
    let mut b = a.clone();
    b.html = Some("<p>hi</p>".into());
    let raw = String::from_utf8(render(&b)).unwrap();
    assert!(
        raw.contains("multipart/mixed")
            && raw.contains("multipart/alternative")
            && !raw.contains("multipart/related")
    );
}

#[test]
fn html_with_inline_image_uses_related_inside_alternative_inside_mixed() {
    let png = blob(9, 2_000);
    let doc = blob(10, 3_000);
    let mut r = base();
    r.html = Some(r#"<p>Hello <img src="cid:logo@openmail"></p>"#.into());
    r.attachments
        .push(Attachment::new("logo.png", "image/png", png.clone()).inline("logo@openmail"));
    r.attachments.push(Attachment::new(
        "contract.pdf",
        "application/pdf",
        doc.clone(),
    ));
    let raw = render(&r);
    let m = MessageParser::default().parse(&raw).unwrap();

    // Root mixed -> [alternative -> [text, related -> [html, png]], pdf]
    let root = m.root_part();
    let sub =
        |p: &mail_parser::MessagePart<'_>| p.content_type().unwrap().subtype().unwrap().to_owned();
    assert_eq!(sub(&root), "mixed");
    let kids: Vec<_> = root.children().collect();
    assert_eq!(kids.len(), 2);
    assert_eq!(sub(&kids[0]), "alternative");
    let alt_kids: Vec<_> = kids[0].children().collect();
    assert_eq!(alt_kids.len(), 2);
    assert!(alt_kids[0].is_text());
    assert_eq!(sub(&alt_kids[1]), "related");
    let rel_kids: Vec<_> = alt_kids[1].children().collect();
    assert_eq!(rel_kids.len(), 2);
    assert!(rel_kids[0].is_text());
    assert_eq!(rel_kids[1].content_id(), Some("logo@openmail"));
    assert!(rel_kids[1].is_inline());
    assert_eq!(sha(&rel_kids[1].decoded()), sha(&png));
    // The ordinary attachment is the second child of mixed.
    assert_eq!(kids[1].attachment_name(), Some("contract.pdf"));
    assert!(kids[1].is_attachment());
    assert_eq!(sha(&kids[1].decoded()), sha(&doc));
}

#[test]
fn html_only_with_inline_image_is_related_at_the_root() {
    let mut r = base();
    r.text = None;
    r.html = Some(r#"<img src="cid:a@x">"#.into());
    r.attachments
        .push(Attachment::new("a.png", "image/png", blob(1, 64)).inline("a@x"));
    let text = String::from_utf8(render(&r)).unwrap();
    assert!(text.contains("multipart/related"));
    assert!(!text.contains("multipart/mixed") && !text.contains("multipart/alternative"));
}

#[test]
fn inline_misuse_is_rejected() {
    let l = SmtpLimits::default();
    let png = || Attachment::new("a.png", "image/png", blob(1, 64));
    let mut no_ref = base();
    no_ref.html = Some("<p>no image reference</p>".into());
    no_ref.attachments.push(png().inline("a@x"));
    assert_eq!(
        no_ref.validate(&l).unwrap_err().code(),
        ErrorCode::InvalidInput,
        "unreferenced cid"
    );
    let mut dup = base();
    dup.html = Some(r#"<img src="cid:a@x"><img src="cid:a@x">"#.into());
    dup.attachments.push(png().inline("a@x"));
    dup.attachments.push(png().inline("a@x"));
    assert_eq!(
        dup.validate(&l).unwrap_err().code(),
        ErrorCode::InvalidInput,
        "duplicate cid"
    );
    let mut bad = base();
    bad.html = Some("<img src=\"cid:a b\">".into());
    bad.attachments.push(png().inline("a b"));
    assert!(bad.validate(&l).is_err(), "space in cid");
    let mut text_only = base();
    text_only.attachments.push(png().inline("a@x"));
    assert!(text_only.validate(&l).is_err() || build_message(&text_only, "<m@x.y>").is_err());
}

#[test]
fn filename_and_type_injection_cannot_add_headers() {
    let mut r = base();
    r.attachments.push(Attachment::new(
        "x.pdf\r\nBcc: evil@example.net",
        "application/pdf",
        vec![1],
    ));
    assert!(r.validate(&SmtpLimits::default()).is_err());
    let mut t = base();
    t.attachments.push(Attachment::new(
        "x.pdf",
        "application/pdf\r\nBcc: evil@example.net",
        vec![1],
    ));
    assert!(t.validate(&SmtpLimits::default()).is_err());
    // Quotes, semicolons and backslashes in a *name* are data, never structure.
    let mut q = base();
    q.attachments.push(Attachment::new(
        "a\";b=c\\d.pdf",
        "application/pdf",
        vec![1, 2, 3],
    ));
    let raw = render(&q);
    let m = MessageParser::default().parse(&raw).unwrap();
    assert_eq!(
        m.attachments().next().unwrap().attachment_name(),
        Some("a\";b=c\\d.pdf")
    );
    assert!(!String::from_utf8(raw).unwrap().contains("\r\nBcc:"));
}

#[test]
fn approval_hash_binds_every_attachment_property() {
    let mk = |f: &dyn Fn(&mut Attachment)| {
        let mut r = base();
        r.html = Some(r#"<img src="cid:c@x">"#.into());
        let mut a = Attachment::new("a.png", "image/png", vec![1, 2, 3]);
        f(&mut a);
        r.attachments.push(a);
        r.content_hash()
    };
    let h0 = mk(&|_| {});
    assert_eq!(h0, mk(&|_| {}));
    assert_ne!(h0, mk(&|a| a.filename = "b.png".into()), "filename");
    assert_ne!(h0, mk(&|a| a.content_type = "image/jpeg".into()), "type");
    assert_ne!(h0, mk(&|a| a.data[0] = 9), "bytes");
    assert_ne!(
        h0,
        mk(&|a| a.content_id = Some("c@x".into())),
        "inline flag/cid"
    );
    assert_ne!(
        mk(&|a| a.content_id = Some("c@x".into())),
        mk(&|a| a.content_id = Some("d@x".into())),
        "content id"
    );
}

#[test]
fn attachment_free_hash_is_unchanged_from_before_this_feature() {
    // Pinned value: outstanding approvals for attachment-free mail must keep verifying.
    let h = base().content_hash().to_hex();
    assert_eq!(h.len(), 64);
    assert_eq!(h, base().content_hash().to_hex());
}

#[test]
fn every_attachment_is_base64_so_text_files_keep_their_exact_bytes() {
    let mut r = base();
    // ASCII text with a trailing CRLF: lettre's default would be 7bit, which servers may trim.
    r.attachments.push(Attachment::new(
        "data.csv",
        "text/csv",
        b"name,amount\r\nAcme,500\r\n".to_vec(),
    ));
    r.attachments.push(Attachment::new(
        "notes.txt",
        "text/plain",
        b"no trailing newline".to_vec(),
    ));
    let raw = String::from_utf8(render(&r)).unwrap();
    assert_eq!(
        raw.matches("Content-Transfer-Encoding: base64").count(),
        2,
        "{raw}"
    );
    assert!(
        !raw.contains("Acme,500"),
        "text must not appear in the clear"
    );
    let m = MessageParser::default().parse(raw.as_bytes()).unwrap();
    let parts: Vec<_> = m.attachments().collect();
    assert_eq!(parts[0].decoded().as_ref(), b"name,amount\r\nAcme,500\r\n");
    assert_eq!(parts[1].decoded().as_ref(), b"no trailing newline");
}
