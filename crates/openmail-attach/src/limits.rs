//! Administrator-tunable limits. Defaults are deliberately below common provider ceilings
//! (Gmail/Outlook accept 25 MiB *encoded*), not universal SMTP limits.
use std::time::Duration;

const MIB: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentLimits {
    /// One file. 10 MiB base64-expands to ~13.7 MiB, leaving room for several files per message.
    pub max_attachment_bytes: usize,
    pub max_attachments_per_message: usize,
    /// Sum of raw attachment bytes in one message.
    pub max_total_raw_bytes: usize,
    /// Estimated size of the fully encoded message (base64 + MIME overhead).
    pub max_encoded_message_bytes: usize,
    /// Largest decoded payload accepted through the base64 tool. The MCP HTTP body cap is 1 MiB
    /// (`openmail-remote`), so this is the fallback for small files only.
    pub max_inline_upload_bytes: usize,
    /// How long an attachment stays usable after its last use (sliding).
    pub retention: Duration,
    /// Lifetime of an upload authorization (capability URL).
    pub upload_ttl: Duration,
    /// Per-account storage ceiling for live attachments.
    pub account_quota_bytes: u64,
    pub account_max_attachments: usize,
    /// Upload sessions that may be open (unfinished) per account at once.
    pub account_max_open_uploads: usize,
    /// Streams being received at the same time, server-wide (each buffers up to one file).
    pub max_concurrent_uploads: usize,
}

impl Default for AttachmentLimits {
    fn default() -> Self {
        Self {
            max_attachment_bytes: 10 * MIB,
            max_attachments_per_message: 10,
            max_total_raw_bytes: 15 * MIB,
            max_encoded_message_bytes: 25 * MIB,
            max_inline_upload_bytes: 700 * 1024,
            retention: Duration::from_secs(24 * 3600),
            upload_ttl: Duration::from_secs(15 * 60),
            account_quota_bytes: 200 * MIB as u64,
            account_max_attachments: 200,
            account_max_open_uploads: 5,
            max_concurrent_uploads: 4,
        }
    }
}

/// Upper bound on the encoded size of `raw_total` attachment bytes plus `body_bytes` of text.
/// Base64 is 4/3 with a CRLF every 76 characters; headers and boundaries get a flat allowance.
pub fn estimate_encoded_size(raw_total: usize, body_bytes: usize) -> usize {
    const HEADER_ALLOWANCE: usize = 16 * 1024;
    let b64 = raw_total.div_ceil(3) * 4;
    b64 + b64 / 76 * 2 + body_bytes * 2 + HEADER_ALLOWANCE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoded_estimate_covers_base64_expansion() {
        let raw = 10 * MIB;
        let est = estimate_encoded_size(raw, 0);
        assert!(est > raw * 4 / 3, "must exceed the pure 4/3 expansion");
        assert!(est < raw * 3 / 2);
    }

    #[test]
    fn defaults_fit_inside_the_encoded_ceiling() {
        let l = AttachmentLimits::default();
        assert!(estimate_encoded_size(l.max_total_raw_bytes, 0) < l.max_encoded_message_bytes);
    }
}
