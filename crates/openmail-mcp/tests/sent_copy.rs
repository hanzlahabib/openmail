//! SMTP acceptance is final; the Sent-folder copy is a separate, retryable step. A failed copy
//! must never cause a second submission, and the retry must store the exact bytes SMTP got.
#![allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "support/fake.rs"]
mod fake;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use fake::FakeBackend;
use openmail_core::config::{AccountConfig, Config};
use openmail_core::ids::AccountId;
use openmail_mcp::{BoxFuture, Outgoing, RateLimits, build_server_with};
use openmail_security::{Action, Principal};
use openmail_smtp::{
    ApprovalConsumer, ApprovalProof, SendOutcome, SendRequest, SendRequestDescriptor,
};
use rmcp::ServiceExt;
use rmcp::model::CallToolRequestParams;
use serde_json::{Value, json};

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
permissions = { drafts = true, send = true }
folders = { drafts = "Drafts" }
"#;

const WIRE: &[u8] = b"From: me@work.example\r\nSubject: wire\r\n\r\nexactly what SMTP received\r\n";

struct AllowAll;
impl ApprovalConsumer for AllowAll {
    fn consume(
        &self,
        _: &str,
        _: &SendRequestDescriptor,
        _: Option<&str>,
    ) -> openmail_core::Result<()> {
        Ok(())
    }
}

/// First send is accepted; any repeat of the same message is `AlreadyAccepted`, as the real
/// outbox answers. The Sent-copy queue is in memory.
#[derive(Debug, Default)]
struct Double {
    submissions: AtomicUsize,
    queue: Mutex<Vec<(String, Vec<u8>)>>,
}

impl Outgoing for Double {
    fn consumer(&self) -> &dyn ApprovalConsumer {
        static ALLOW: AllowAll = AllowAll;
        &ALLOW
    }
    fn request_approval(
        &self,
        _: &str,
        _: &SendRequestDescriptor,
    ) -> openmail_core::Result<String> {
        Ok("pending-1".into())
    }
    fn send<'a>(
        &'a self,
        _: &'a AccountConfig,
        _: SendRequest,
        _: ApprovalProof,
    ) -> BoxFuture<'a, openmail_core::Result<SendOutcome>> {
        Box::pin(async move {
            let n = self.submissions.fetch_add(1, Ordering::SeqCst);
            Ok(if n == 0 {
                SendOutcome::Sent {
                    message_id: "<m1@work.example>".into(),
                    raw: WIRE.to_vec(),
                }
            } else {
                SendOutcome::AlreadyAccepted {
                    message_id: "<m1@work.example>".into(),
                }
            })
        })
    }
    fn queue_sent_copy(&self, _: &AccountId, key: &str, raw: &[u8]) -> openmail_core::Result<()> {
        self.queue
            .lock()
            .unwrap()
            .push((key.to_owned(), raw.to_vec()));
        Ok(())
    }
    fn pending_sent_copy(
        &self,
        _: &AccountId,
        key: &str,
    ) -> openmail_core::Result<Option<Vec<u8>>> {
        Ok(self
            .queue
            .lock()
            .unwrap()
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, r)| r.clone()))
    }
    fn clear_sent_copy(&self, _: &AccountId, key: &str) -> openmail_core::Result<()> {
        self.queue.lock().unwrap().retain(|(k, _)| k != key);
        Ok(())
    }
    fn owed_sent_copy_keys(&self, _: &AccountId) -> openmail_core::Result<Vec<String>> {
        Ok(self
            .queue
            .lock()
            .unwrap()
            .iter()
            .map(|(k, _)| k.clone())
            .collect())
    }
}

fn send_args() -> Value {
    json!({
        "account": "work", "to": [{ "email": "pm@acme.example" }], "subject": "Order",
        "text": "hello", "user_confirmed": true
    })
}

#[tokio::test]
async fn failed_sent_copy_is_queued_and_finished_on_the_next_call_without_resending() {
    let backend = FakeBackend::default();
    backend.append_sent_failures.store(1, Ordering::SeqCst);
    let copies = Arc::clone(&backend.sent_copies);
    let out = Arc::new(Double::default());
    let p = Principal::new(
        "agent",
        [AccountId::new("work").unwrap()],
        [Action::Send, Action::Draft],
    );
    let (server_io, client_io) = tokio::io::duplex(1024 * 1024);
    let server = build_server_with(
        Arc::new(Config::from_toml(CONFIG).unwrap()),
        backend,
        p,
        RateLimits::default(),
    )
    .with_outgoing(Arc::clone(&out) as Arc<dyn Outgoing>);
    tokio::spawn(async move {
        if let Ok(running) = server.serve(server_io).await {
            let _ = running.waiting().await;
        }
    });
    let c = ().serve(client_io).await.unwrap();
    let call = |args: Value| {
        let Value::Object(m) = args else {
            unreachable!()
        };
        c.call_tool(CallToolRequestParams::new("mail_send_approved").with_arguments(m))
    };

    // 1. SMTP accepts, the IMAP append fails: the send is reported as sent, the copy as queued.
    let first = call(send_args()).await.unwrap();
    let v = first.structured_content.unwrap();
    assert_eq!(v["sent"], true);
    assert_eq!(v["sent_copy"], "retry_queued");
    assert_eq!(v["sent_copy_saved"], false);
    assert_eq!(
        out.queue.lock().unwrap().len(),
        1,
        "the exact bytes are held durably"
    );
    assert!(copies.lock().unwrap().is_empty());

    // 2. The same message again (agent retry): SMTP is NOT used to deliver it again, and the
    //    owed copy is stored using the bytes SMTP received.
    let second = call(send_args()).await.unwrap();
    let v = second.structured_content.unwrap();
    assert_eq!(v["already_sent"], true);
    assert_eq!(v["sent_copy"], "saved");
    assert_eq!(v["sent_copy_saved"], true);
    assert_eq!(
        copies.lock().unwrap().as_slice(),
        &[WIRE.to_vec()],
        "Sent copy is byte-identical to the submission"
    );
    assert!(
        out.queue.lock().unwrap().is_empty(),
        "queue cleared after success"
    );

    // 3. A third call has nothing owed.
    let third = call(send_args()).await.unwrap().structured_content.unwrap();
    assert_eq!(third["sent_copy"], "not_needed");
    assert_eq!(copies.lock().unwrap().len(), 1, "no duplicate Sent copies");
    // Call 2 finished the owed copy without touching SMTP or needing a second approval. Calls 1
    // and 3 reached the outbox; it delivered the first and answered AlreadyAccepted to the third.
    assert_eq!(out.submissions.load(Ordering::SeqCst), 2);
}

/// Reconciliation: a message SMTP accepted whose send is never repeated must still reach Sent
/// (previously it stayed in the queue until the TTL deleted it, leaving Sent history short).
#[tokio::test]
async fn abandoned_owed_sent_copy_is_stored_by_the_next_send_on_the_account() {
    let backend = FakeBackend::default();
    let copies = Arc::clone(&backend.sent_copies);
    let out = Arc::new(Double::default());
    out.queue.lock().unwrap().push((
        "abandoned-key".into(),
        b"Message-ID: <old@work.example>\r\n\r\nold".to_vec(),
    ));
    let p = Principal::new(
        "agent",
        [AccountId::new("work").unwrap()],
        [Action::Send, Action::Draft],
    );
    let (server_io, client_io) = tokio::io::duplex(1024 * 1024);
    let server = build_server_with(
        Arc::new(Config::from_toml(CONFIG).unwrap()),
        backend,
        p,
        RateLimits::default(),
    )
    .with_outgoing(Arc::clone(&out) as Arc<dyn Outgoing>);
    tokio::spawn(async move {
        if let Ok(running) = server.serve(server_io).await {
            let _ = running.waiting().await;
        }
    });
    let c = ().serve(client_io).await.unwrap();
    let Value::Object(m) = send_args() else {
        unreachable!()
    };
    let r = c
        .call_tool(CallToolRequestParams::new("mail_send_approved").with_arguments(m))
        .await
        .unwrap();
    assert_eq!(r.structured_content.unwrap()["sent_copy"], "saved");

    let stored = copies.lock().unwrap().clone();
    assert_eq!(
        stored.len(),
        2,
        "the abandoned copy and the new one are both in Sent"
    );
    assert!(
        stored[0].ends_with(b"old"),
        "owed copy is stored first, byte-identical"
    );
    assert_eq!(stored[1], WIRE.to_vec());
    assert!(out.queue.lock().unwrap().is_empty(), "nothing left owed");
}
