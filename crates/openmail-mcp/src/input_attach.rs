//! Input types of the attachment tools. Strict schemas with explicit bounds.
use openmail_attach::AttachmentRef;
use schemars::JsonSchema;
use serde::Deserialize;

/// Longest accepted `data_base64`. The HTTP transport caps a whole request at 1 MiB, so larger
/// files must use `mail_create_attachment_upload`; this bound keeps the schema honest.
pub const MAX_BASE64_CHARS: usize = 1_000_000;

#[derive(Debug, Clone, Copy, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Disposition {
    Attachment,
    Inline,
}

/// Reference to a file already stored with `mail_upload_attachment` (or the other ingest tools).
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AttachmentRefInput {
    /// Opaque id returned by an upload tool, for example `att_9f2c…`.
    #[schemars(length(min = 8, max = 64))]
    pub attachment_id: String,
    /// Optional filename the recipient sees. Defaults to the stored name. Shown to the approver.
    #[schemars(length(min = 1, max = 255))]
    pub filename: Option<String>,
    /// `attachment` (default) or `inline` (images referenced from the html body as `cid:<content_id>`).
    pub disposition: Option<Disposition>,
    /// Required for inline images: the id used as `cid:<content_id>` in the html body.
    #[schemars(length(min = 1, max = 100))]
    pub content_id: Option<String>,
}

impl From<AttachmentRefInput> for AttachmentRef {
    fn from(r: AttachmentRefInput) -> Self {
        Self {
            id: r.attachment_id,
            filename: r.filename,
            inline: r.disposition == Some(Disposition::Inline),
            content_id: r.content_id,
        }
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UploadAttachmentInput {
    /// Account the attachment will be sent from (as returned by mail_list_accounts).
    #[schemars(length(min = 1, max = 64))]
    pub account: String,
    #[schemars(length(min = 1, max = 255))]
    pub filename: String,
    /// Declared MIME type, for example `application/pdf`. The server detects the real type.
    #[schemars(length(min = 1, max = 100))]
    pub content_type: String,
    /// Standard base64 of the file (no `data:` prefix). About 700 KB of file at most; use
    /// mail_create_attachment_upload for anything larger.
    #[schemars(length(min = 1, max = 1_000_000))]
    pub data_base64: String,
    /// Lower- or upper-case hex SHA-256 of the file; the upload is rejected if it differs.
    #[schemars(length(equal = 64))]
    pub expected_sha256: Option<String>,
    /// Free-text note for the audit trail (for example "insertion order for Acme").
    #[schemars(length(max = 200))]
    pub purpose: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateAttachmentUploadInput {
    #[schemars(length(min = 1, max = 64))]
    pub account: String,
    /// Name to store the file under; otherwise the uploader's own filename is used.
    #[schemars(length(min = 1, max = 255))]
    pub filename: Option<String>,
    #[schemars(length(min = 1, max = 100))]
    pub content_type: Option<String>,
    #[schemars(length(equal = 64))]
    pub expected_sha256: Option<String>,
    #[schemars(length(max = 200))]
    pub purpose: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FinalizeAttachmentUploadInput {
    #[schemars(length(min = 1, max = 64))]
    pub account: String,
    /// `upload_id` from mail_create_attachment_upload.
    #[schemars(length(min = 8, max = 64))]
    pub upload_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListUploadedAttachmentsInput {
    #[schemars(length(min = 1, max = 64))]
    pub account: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AttachmentIdInput {
    #[schemars(length(min = 1, max = 64))]
    pub account: String,
    #[schemars(length(min = 8, max = 64))]
    pub attachment_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReuseReceivedAttachmentInput {
    /// Destination account: the one the attachment will be sent from.
    #[schemars(length(min = 1, max = 64))]
    pub account: String,
    /// message_ref of the received message holding the file.
    #[schemars(length(min = 1, max = 2048))]
    pub message_ref: String,
    /// Attachment index from mail_list_attachments.
    pub index: u32,
    /// Must be true when the message lives on a different account than `account`.
    pub allow_cross_account: Option<bool>,
}
