//! Output types of the attachment tools: compact, server-generated except the filename, which is
//! tagged untrusted because received attachments can carry sender-chosen names.
use openmail_attach::{AttachmentLimits, Record, rfc3339};
use schemars::JsonSchema;
use serde::Serialize;

use crate::untrusted::UntrustedText;

#[derive(Debug, Serialize, JsonSchema)]
pub struct ScanOut {
    /// `clean`, `blocked` or `pending` (no verdict yet; sending is blocked).
    pub status: String,
    /// True only when an antivirus engine actually inspected the bytes. `false` with status
    /// `clean` means the static policy passed and no antivirus is configured.
    pub av_scanned: bool,
    /// Why a file was blocked or what could not be checked.
    pub detail: Option<UntrustedText>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct AttachmentInfoOut {
    pub attachment_id: String,
    pub filename: UntrustedText,
    pub content_type: String,
    pub size_bytes: u64,
    pub sha256: String,
    /// `READY`, `ATTACHED` (used by a draft or send), `SCANNING`, `QUARANTINED`, `EXPIRED`.
    pub status: String,
    /// True when this id can be attached to a message right now.
    pub usable: bool,
    pub scan: ScanOut,
    pub source: String,
    pub expires_at: String,
}

impl From<&Record> for AttachmentInfoOut {
    fn from(r: &Record) -> Self {
        Self {
            attachment_id: r.id.clone(),
            filename: r.filename.clone().into(),
            content_type: r.content_type.clone(),
            size_bytes: r.size,
            sha256: r.sha256.clone(),
            status: r.state.as_str().to_owned(),
            usable: r.state.is_sendable(),
            scan: ScanOut {
                status: r.scan_status.clone(),
                av_scanned: r.av_scanned,
                detail: r.scan_detail.clone().map(Into::into),
            },
            source: r.source.clone(),
            expires_at: rfc3339(r.expires_unix),
        }
    }
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct LimitsOut {
    pub max_attachment_bytes: usize,
    pub max_attachments_per_message: usize,
    pub max_total_bytes_per_message: usize,
    pub max_encoded_message_bytes: usize,
    /// Largest file accepted by mail_upload_attachment (decoded).
    pub max_inline_upload_bytes: usize,
    pub retention_hours: u64,
    pub account_quota_bytes: u64,
    /// Whether mail_create_attachment_upload can hand out browser/curl upload links.
    pub http_upload_available: bool,
    /// Whether an antivirus engine is configured (otherwise only static policy checks run).
    pub antivirus_configured: bool,
}

impl LimitsOut {
    pub fn new(
        l: &AttachmentLimits,
        http_upload_available: bool,
        antivirus_configured: bool,
    ) -> Self {
        Self {
            max_attachment_bytes: l.max_attachment_bytes,
            max_attachments_per_message: l.max_attachments_per_message,
            max_total_bytes_per_message: l.max_total_raw_bytes,
            max_encoded_message_bytes: l.max_encoded_message_bytes,
            max_inline_upload_bytes: l.max_inline_upload_bytes,
            retention_hours: l.retention.as_secs() / 3600,
            account_quota_bytes: l.account_quota_bytes,
            http_upload_available,
            antivirus_configured,
        }
    }
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct UploadSessionOut {
    pub upload_id: String,
    /// One-time HTTPS link. Treat it like a password: it works once, for a few minutes, for this
    /// account only. Open it in a browser, or `curl --upload-file <file> '<url>'`.
    pub upload_url: String,
    pub method: String,
    pub expires_at: String,
    pub max_bytes: u64,
    /// What to do next, in one sentence.
    pub next_step: String,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct FinalizeOut {
    pub upload_id: String,
    /// `PENDING_UPLOAD`, `UPLOADING`, `COMPLETE`, `FAILED` or `EXPIRED`.
    pub status: String,
    /// Present once the file arrived.
    pub attachment: Option<AttachmentInfoOut>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct UploadedListOut {
    pub attachments: Vec<AttachmentInfoOut>,
    pub limits: LimitsOut,
    pub stored_count: u64,
    pub stored_bytes: u64,
}
