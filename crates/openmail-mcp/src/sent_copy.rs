//! The Sent-folder copy: stored with the exact bytes SMTP received, retried (never re-sent) when
//! the IMAP append failed.
use openmail_core::config::AccountConfig;
use openmail_observe::metrics::Counter;
use openmail_smtp::SendRequest;
use openmail_smtp::builder::build_message;

use crate::backend::FullBackend;
use crate::outgoing::Outgoing;
use crate::server::OpenMailServer;

impl<B: FullBackend> OpenMailServer<B> {
    /// Stores exactly the bytes SMTP received. On failure they are queued durably so a later
    /// call can finish the job; the message itself is never re-sent because of this.
    pub(crate) async fn store_sent_copy(
        &self,
        outgoing: &dyn Outgoing,
        cfg: &AccountConfig,
        key: &str,
        request: &SendRequest,
        message_id: &str,
        raw: Vec<u8>,
    ) -> SentCopy {
        // Test doubles return no bytes; a real client always does.
        let raw = if raw.is_empty() {
            match build_message(request, message_id) {
                Ok(b) => b.raw,
                Err(e) => {
                    tracing::warn!(account = %cfg.id, error = %e, "could not render the Sent copy");
                    return SentCopy::Failed;
                }
            }
        } else {
            raw
        };
        match self
            .run(cfg, self.backend.append_sent(&cfg.id, raw.clone()))
            .await
        {
            Ok(()) => SentCopy::Saved,
            Err(e) => {
                tracing::warn!(account = %cfg.id, code = ?e.code, "Sent-folder copy failed");
                self.observer
                    .incr_account(Counter::SentCopyFailures, cfg.id.as_str());
                match outgoing.queue_sent_copy(&cfg.id, key, &raw) {
                    Ok(()) => SentCopy::RetryQueued,
                    Err(qe) => {
                        tracing::error!(account = %cfg.id, error = %qe, "could not queue the Sent copy");
                        SentCopy::Failed
                    }
                }
            }
        }
    }

    /// Finishes every Sent copy still owed for this account except `skip_key`. A copy is only
    /// otherwise retried when the very same send is repeated, so an abandoned one would leave
    /// Sent history incomplete until the queue's TTL dropped it. Stops at the first failure
    /// (the folder is likely still unavailable). Returns how many copies were stored.
    pub(crate) async fn drain_owed_sent_copies(
        &self,
        outgoing: &dyn Outgoing,
        cfg: &AccountConfig,
        skip_key: &str,
    ) -> usize {
        let Ok(keys) = outgoing.owed_sent_copy_keys(&cfg.id) else {
            return 0;
        };
        let mut saved = 0;
        for key in keys.iter().filter(|k| k.as_str() != skip_key) {
            match self.retry_owed_sent_copy(outgoing, cfg, key).await {
                SentCopy::Saved => saved += 1,
                SentCopy::NotNeeded => {}
                SentCopy::RetryQueued | SentCopy::Failed => break,
            }
        }
        saved
    }

    /// An earlier call already got SMTP acceptance; finish a Sent copy that was left owed.
    pub(crate) async fn retry_owed_sent_copy(
        &self,
        outgoing: &dyn Outgoing,
        cfg: &AccountConfig,
        key: &str,
    ) -> SentCopy {
        let Ok(Some(raw)) = outgoing.pending_sent_copy(&cfg.id, key) else {
            return SentCopy::NotNeeded;
        };
        match self.run(cfg, self.backend.append_sent(&cfg.id, raw)).await {
            Ok(()) => {
                if let Err(e) = outgoing.clear_sent_copy(&cfg.id, key) {
                    tracing::warn!(account = %cfg.id, error = %e, "could not clear the Sent-copy queue");
                }
                SentCopy::Saved
            }
            Err(e) => {
                tracing::warn!(account = %cfg.id, code = ?e.code, "Sent-copy retry failed");
                SentCopy::RetryQueued
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SentCopy {
    Saved,
    RetryQueued,
    Failed,
    /// Nothing was owed: the message was accepted by an earlier call.
    NotNeeded,
}

impl SentCopy {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Saved => "saved",
            Self::RetryQueued => "retry_queued",
            Self::Failed => "failed",
            Self::NotNeeded => "not_needed",
        }
    }
}

/// First header with this (lower-case) name from a raw message's header block.
pub(crate) fn header_value(raw: &[u8], name: &str) -> Option<String> {
    let head = raw
        .split(|b| *b == b'\n')
        .take_while(|l| !l.is_empty() && *l != b"\r");
    for line in head {
        let text = String::from_utf8_lossy(line);
        if let Some((k, v)) = text.split_once(':')
            && k.trim().eq_ignore_ascii_case(name)
        {
            return Some(v.trim().to_owned());
        }
    }
    None
}
