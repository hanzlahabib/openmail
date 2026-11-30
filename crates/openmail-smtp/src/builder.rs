//! RFC 5322 message construction on top of lettre's builder. Bcc recipients go into
//! the SMTP envelope only; they never appear in any header.
use lettre::Message;
use lettre::address::{Address as LettreAddress, Envelope};
use lettre::message::Body as MimeBody;
use lettre::message::header::{ContentTransferEncoding, ContentType};
use lettre::message::{Attachment as MimeAttachment, Mailbox, MultiPart, SinglePart};
use openmail_core::model::Address;
use openmail_core::{Error, ErrorCode, Result};

use crate::request::{Attachment, SendRequest};

/// A fully built message plus the envelope to hand to the SMTP session.
#[derive(Debug)]
pub struct BuiltMessage {
    pub raw: Vec<u8>,
    pub envelope: Envelope,
    pub message_id: String,
}

fn invalid(msg: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidInput, msg)
}

fn parse_address(email: &str) -> Result<LettreAddress> {
    // Error text intentionally omits nothing sensitive: addresses are not secrets, but keep it terse.
    let bad = || invalid(format!("invalid email address '{email}'"));
    // Punycode the domain ourselves so IDN recipients work on servers without SMTPUTF8
    // (lettre only validates the Unicode domain and would otherwise require SMTPUTF8).
    let (user, domain) = email.rsplit_once('@').ok_or_else(bad)?;
    let domain = if domain.is_ascii() {
        domain.to_owned()
    } else {
        idna::domain_to_ascii(domain).map_err(|_| bad())?
    };
    format!("{user}@{domain}").parse().map_err(|_| bad())
}

fn mailbox(a: &Address) -> Result<Mailbox> {
    Ok(Mailbox::new(
        a.name.clone().filter(|n| !n.is_empty()),
        parse_address(&a.email)?,
    ))
}

/// Domain part used for Message-ID and EHLO; the validated account address is the source.
pub fn address_domain(email: &str) -> Option<&str> {
    email
        .rsplit_once('@')
        .map(|(_, d)| d)
        .filter(|d| !d.is_empty())
}

/// From must be the account's own address or an explicitly configured alias
/// (case-insensitive; the display name is not part of the identity).
pub fn validate_sender(from: &Address, account_email: &str, aliases: &[String]) -> Result<()> {
    let ok = from.email.eq_ignore_ascii_case(account_email)
        || aliases.iter().any(|a| from.email.eq_ignore_ascii_case(a));
    if ok {
        Ok(())
    } else {
        Err(Error::new(
            ErrorCode::AccessDenied,
            "From address is not this account's address or a configured alias",
        ))
    }
}

/// `<uuid@domain>`: random so it is unique across restarts, domain so replies and
/// bounces thread against the sending identity.
pub fn generate_message_id(account_email: &str) -> Result<String> {
    let domain = address_domain(account_email)
        .ok_or_else(|| Error::new(ErrorCode::ConfigInvalid, "account email has no domain"))?;
    Ok(format!("<{}@{domain}>", uuid::Uuid::new_v4().simple()))
}

enum Body {
    Single(SinglePart),
    Multi(MultiPart),
}

fn attachment_part(a: &Attachment) -> Result<SinglePart> {
    let ct = ContentType::parse(&a.content_type).map_err(|_| {
        invalid(format!(
            "invalid content type for attachment '{}'",
            a.filename
        ))
    })?;
    // Always base64: lettre would send ASCII text such as CSV as `7bit`, and 7bit/8bit text may be
    // re-wrapped or lose its trailing newline in transit or when an IMAP server serves the part,
    // so the recipient's file would not hash like the original.
    let body = MimeBody::new_with_encoding(a.data.clone(), ContentTransferEncoding::Base64)
        .map_err(|_| invalid(format!("cannot encode attachment '{}'", a.filename)))?;
    Ok(match &a.content_id {
        Some(cid) => {
            MimeAttachment::new_inline_with_name(cid.clone(), a.filename.clone()).body(body, ct)
        }
        None => MimeAttachment::new(a.filename.clone()).body(body, ct),
    })
}

/// Chooses the MIME hierarchy from the content (RFC 2046 §5.1, RFC 2387); a wrapper is
/// omitted whenever it would hold a single child:
///
/// ```text
/// multipart/mixed                      only with ordinary attachments
///   multipart/alternative              only with both text and html
///     text/plain
///     multipart/related                only with inline images
///       text/html
///       image/*  (Content-ID, Content-Disposition: inline)
///   attachment…
/// ```
fn render_body(request: &SendRequest) -> Result<Body> {
    let (inline, regular): (Vec<&Attachment>, Vec<&Attachment>) = request
        .attachments
        .iter()
        .partition(|a| a.content_id.is_some());
    if !inline.is_empty() && request.html.is_none() {
        return Err(invalid("inline images need an html body"));
    }
    let html = match &request.html {
        Some(h) if inline.is_empty() => Some(Body::Single(SinglePart::html(h.clone()))),
        Some(h) => {
            let mut related = MultiPart::related().singlepart(SinglePart::html(h.clone()));
            for a in &inline {
                related = related.singlepart(attachment_part(a)?);
            }
            Some(Body::Multi(related))
        }
        None => None,
    };
    let text = request.text.as_ref().map(|t| SinglePart::plain(t.clone()));
    let main = match (text, html) {
        (Some(t), Some(h)) => {
            let alt = MultiPart::alternative().singlepart(t);
            Body::Multi(match h {
                Body::Single(s) => alt.singlepart(s),
                Body::Multi(m) => alt.multipart(m),
            })
        }
        (Some(t), None) => Body::Single(t),
        (None, Some(h)) => h,
        (None, None) => return Err(invalid("message needs a text or html body")),
    };
    if regular.is_empty() {
        return Ok(main);
    }
    let mixed = MultiPart::mixed();
    let mut mixed = match main {
        Body::Single(s) => mixed.singlepart(s),
        Body::Multi(m) => mixed.multipart(m),
    };
    for a in regular {
        mixed = mixed.singlepart(attachment_part(a)?);
    }
    Ok(Body::Multi(mixed))
}

pub fn build_message(request: &SendRequest, message_id: &str) -> Result<BuiltMessage> {
    let from = mailbox(&request.from)?;
    let mut builder = Message::builder()
        .from(from.clone())
        .subject(request.subject.clone())
        .date_now()
        .message_id(Some(message_id.to_owned()));
    for a in &request.to {
        builder = builder.to(mailbox(a)?);
    }
    for a in &request.cc {
        builder = builder.cc(mailbox(a)?);
    }
    if let Some(id) = &request.in_reply_to {
        builder = builder.in_reply_to(id.clone());
    }
    if !request.references.is_empty() {
        // lettre's `references()` replaces rather than appends: pass the whole chain at once.
        builder = builder.references(request.references.join(" "));
    }

    let recipients = request
        .to
        .iter()
        .chain(&request.cc)
        .chain(&request.bcc)
        .map(|a| parse_address(&a.email))
        .collect::<Result<Vec<_>>>()?;
    let envelope =
        Envelope::new(Some(from.email.clone()), recipients).map_err(|e| invalid(e.to_string()))?;
    builder = builder.envelope(envelope.clone());

    let message = match render_body(request)? {
        Body::Single(p) => builder.singlepart(p),
        Body::Multi(m) => builder.multipart(m),
    }
    .map_err(|e| invalid(format!("cannot build message: {e}")))?;

    Ok(BuiltMessage {
        raw: message.formatted(),
        envelope,
        message_id: message_id.to_owned(),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn base() -> SendRequest {
        SendRequest {
            idempotency_key: "k".into(),
            from: Address {
                name: Some("Ünï Sender".into()),
                email: "me@example.com".into(),
            },
            to: vec![Address {
                name: Some("You".into()),
                email: "you@example.org".into(),
            }],
            cc: vec![Address {
                name: None,
                email: "cc@example.org".into(),
            }],
            bcc: vec![Address {
                name: None,
                email: "secret@example.net".into(),
            }],
            subject: "Grüße".into(),
            text: Some("plain".into()),
            html: Some("<p>html</p>".into()),
            attachments: vec![],
            in_reply_to: Some("<orig@example.org>".into()),
            references: vec!["<root@example.org>".into(), "<orig@example.org>".into()],
        }
    }

    fn text(b: &BuiltMessage) -> String {
        String::from_utf8_lossy(&b.raw).into_owned()
    }

    #[test]
    fn alternative_with_threading_headers_and_hidden_bcc() {
        let b = build_message(&base(), "<abc@example.com>").unwrap();
        let t = text(&b);
        assert!(t.contains("Message-ID: <abc@example.com>"));
        assert!(t.contains("In-Reply-To: <orig@example.org>"));
        assert!(
            t.contains("References: <root@example.org> <orig@example.org>"),
            "{t}"
        );
        assert!(t.contains("multipart/alternative"));
        assert!(t.contains("text/plain") && t.contains("text/html"));
        assert!(
            !t.contains("secret@example.net"),
            "bcc must not be in headers"
        );
        let rcpts: Vec<String> = b.envelope.to().iter().map(ToString::to_string).collect();
        assert_eq!(
            rcpts,
            ["you@example.org", "cc@example.org", "secret@example.net"]
        );
        assert!(
            t.is_ascii(),
            "non-ASCII display name/subject must be MIME-encoded"
        );
    }

    #[test]
    fn plain_only_is_not_multipart() {
        let mut r = base();
        r.html = None;
        let t = text(&build_message(&r, "<a@b.c>").unwrap());
        assert!(!t.contains("multipart"));
        assert!(t.contains("text/plain"));
    }

    #[test]
    fn attachments_produce_mixed() {
        let mut r = base();
        r.attachments.push(Attachment::new(
            "r.pdf",
            "application/pdf",
            b"%PDF-1".to_vec(),
        ));
        let t = text(&build_message(&r, "<a@b.c>").unwrap());
        assert!(t.contains("multipart/mixed") && t.contains("multipart/alternative"));
        assert!(t.contains("application/pdf") && t.contains("r.pdf"));
    }

    #[test]
    fn idn_domain_is_punycoded_in_envelope() {
        let mut r = base();
        r.to = vec![Address {
            name: None,
            email: "x@bücher.example".into(),
        }];
        let b = build_message(&r, "<a@b.c>").unwrap();
        assert_eq!(b.envelope.to()[0].domain(), "xn--bcher-kva.example");
    }

    #[test]
    fn sender_identity() {
        let me = Address {
            name: Some("Anything".into()),
            email: "Me@Example.com".into(),
        };
        assert!(validate_sender(&me, "me@example.com", &[]).is_ok());
        let other = Address {
            name: None,
            email: "ceo@example.com".into(),
        };
        assert_eq!(
            validate_sender(&other, "me@example.com", &[])
                .unwrap_err()
                .code(),
            ErrorCode::AccessDenied
        );
        assert!(validate_sender(&other, "me@example.com", &["ceo@example.com".into()]).is_ok());
    }

    #[test]
    fn message_id_uses_account_domain_and_is_unique() {
        let a = generate_message_id("me@example.com").unwrap();
        assert!(a.starts_with('<') && a.ends_with("@example.com>"));
        assert_ne!(a, generate_message_id("me@example.com").unwrap());
    }

    #[test]
    fn invalid_address_rejected() {
        let mut r = base();
        r.to = vec![Address {
            name: None,
            email: "not an address".into(),
        }];
        assert_eq!(
            build_message(&r, "<a@b.c>").unwrap_err().code(),
            ErrorCode::InvalidInput
        );
    }
}
