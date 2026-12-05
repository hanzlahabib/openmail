//! Input types of the organize/draft/send/attachment tools. Strict schemas (unknown fields are
//! errors) with explicit size bounds; deeper checks happen in the tool.
use openmail_core::model::Address;
use schemars::JsonSchema;
use serde::Deserialize;

use crate::error::ToolError;
use crate::input_attach::AttachmentRefInput;
use crate::sanitize::strip_invisible;

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FlagInput {
    /// Opaque message_ref from a list/search result.
    #[schemars(length(min = 1, max = 2048))]
    pub message_ref: String,
    /// true (default) sets the flag, false clears it.
    pub flagged: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MoveInput {
    /// Opaque message_ref from a list/search result.
    #[schemars(length(min = 1, max = 2048))]
    pub message_ref: String,
    /// Destination folder exactly as returned by mail_list_folders.
    #[schemars(length(min = 1, max = 512))]
    pub dest_folder: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AttachmentInput {
    /// Opaque message_ref from a list/search result.
    #[schemars(length(min = 1, max = 2048))]
    pub message_ref: String,
    /// Attachment index from mail_list_attachments.
    pub index: u32,
}

/// One recipient. `name` is display text only; `email` must be a plain `local@domain`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AddressInput {
    #[schemars(length(min = 3, max = 320))]
    pub email: String,
    #[schemars(length(max = 200))]
    pub name: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateDraftInput {
    /// Account id as returned by mail_list_accounts.
    #[schemars(length(min = 1, max = 64))]
    pub account: String,
    #[schemars(length(max = 100))]
    pub to: Vec<AddressInput>,
    #[schemars(length(max = 100))]
    pub cc: Option<Vec<AddressInput>>,
    #[schemars(length(max = 100))]
    pub bcc: Option<Vec<AddressInput>>,
    #[schemars(length(max = 998))]
    pub subject: String,
    /// Plain-text body.
    #[schemars(length(max = 1048576))]
    pub text: Option<String>,
    /// HTML body (optional; plain text is preferred).
    #[schemars(length(max = 1048576))]
    pub html: Option<String>,
    /// message_ref of the message being answered; threading headers are derived from it.
    #[schemars(length(min = 1, max = 2048))]
    pub in_reply_to: Option<String>,
    /// Files to attach, by `attachment_id` (see mail_upload_attachment). Omit for none.
    #[schemars(length(max = 25))]
    pub attachments: Option<Vec<AttachmentRefInput>>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateDraftInput {
    /// message_ref of the existing draft. The result carries the NEW reference.
    #[schemars(length(min = 1, max = 2048))]
    pub message_ref: String,
    #[schemars(length(max = 100))]
    pub to: Vec<AddressInput>,
    #[schemars(length(max = 100))]
    pub cc: Option<Vec<AddressInput>>,
    #[schemars(length(max = 100))]
    pub bcc: Option<Vec<AddressInput>>,
    #[schemars(length(max = 998))]
    pub subject: String,
    #[schemars(length(max = 1048576))]
    pub text: Option<String>,
    #[schemars(length(max = 1048576))]
    pub html: Option<String>,
    #[schemars(length(min = 1, max = 2048))]
    pub in_reply_to: Option<String>,
    /// Files to attach, by `attachment_id` (see mail_upload_attachment). OMIT to keep the draft's current attachments unchanged; pass a list to replace them with exactly those files; pass [] to remove all of them.
    #[schemars(length(max = 25))]
    pub attachments: Option<Vec<AttachmentRefInput>>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PrepareReplyInput {
    /// message_ref of the message to answer.
    #[schemars(length(min = 1, max = 2048))]
    pub message_ref: String,
    /// Your reply text. It is the ONLY content taken from you; nothing is copied from the mail.
    #[schemars(length(max = 1048576))]
    pub text: String,
    /// Reply to everyone on the message (default false: sender / Reply-To only).
    pub reply_all: Option<bool>,
    /// Files to attach, by `attachment_id` (see mail_upload_attachment). Omit for none.
    #[schemars(length(max = 25))]
    pub attachments: Option<Vec<AttachmentRefInput>>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SendApprovedInput {
    /// Mode 1: message_ref of a saved draft to send. Do not combine with the compose fields below.
    #[schemars(length(min = 1, max = 2048))]
    pub message_ref: Option<String>,
    /// Mode 2 (compose and send): sender account id as returned by mail_list_accounts.
    #[schemars(length(min = 1, max = 64))]
    pub account: Option<String>,
    /// Mode 2: recipients (1 to 100 together with cc).
    #[schemars(length(max = 100))]
    pub to: Option<Vec<AddressInput>>,
    #[schemars(length(max = 100))]
    pub cc: Option<Vec<AddressInput>>,
    /// Mode 2: subject line.
    #[schemars(length(min = 1, max = 998))]
    pub subject: Option<String>,
    /// Mode 2: plain-text body.
    #[schemars(length(max = 1048576))]
    pub text: Option<String>,
    /// Mode 2: HTML body (optional; plain text is preferred).
    #[schemars(length(max = 1048576))]
    pub html: Option<String>,
    /// Mode 2: files to attach, by `attachment_id` (see mail_upload_attachment). To change the
    /// attachments of a saved draft (mode 1), update the draft instead.
    #[schemars(length(max = 25))]
    pub attachments: Option<Vec<AttachmentRefInput>>,
    /// Mode 2 only: set to true ONLY after the human user has seen the recipients, subject and body
    /// and explicitly said to send. Without it nothing is sent and a preview is returned.
    pub user_confirmed: Option<bool>,
    /// Approval id granted by the account owner out of band (owner_only mode). Omit it to create a
    /// pending request the owner can approve.
    #[schemars(length(min = 1, max = 64))]
    pub approval_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ForwardApprovedInput {
    /// message_ref of the message to forward.
    #[schemars(length(min = 1, max = 2048))]
    pub message_ref: String,
    #[schemars(length(min = 1, max = 100))]
    pub to: Vec<AddressInput>,
    #[schemars(length(max = 100))]
    pub cc: Option<Vec<AddressInput>>,
    /// Your own note placed above the forwarded text.
    #[schemars(length(max = 1048576))]
    pub note: Option<String>,
    /// false: forward the text without the original's attachments. Default true (all of them).
    pub include_attachments: Option<bool>,
    /// Forward only these attachments (indices from mail_list_attachments). Implies include.
    #[schemars(length(max = 25))]
    pub attachment_indices: Option<Vec<u32>>,
    /// Approval id granted by the account owner out of band; omit to create a pending request.
    #[schemars(length(min = 1, max = 64))]
    pub approval_id: Option<String>,
}

impl AddressInput {
    /// Header-injection safe: the address must be a plain `local@domain` (no whitespace, control
    /// characters, quotes, angle brackets, commas) and the display name loses control/invisible chars.
    pub fn into_address(self) -> Result<Address, ToolError> {
        let email = self.email.trim().to_owned();
        let bad = |c: char| {
            c.is_whitespace()
                || c.is_control()
                || matches!(
                    c,
                    '<' | '>' | ',' | ';' | '"' | '(' | ')' | '\\' | '[' | ']'
                )
        };
        let ok = email
            .split_once('@')
            .is_some_and(|(l, d)| !l.is_empty() && !d.is_empty() && !d.contains('@'))
            && !email.chars().any(bad);
        if !ok {
            return Err(ToolError::invalid(
                "recipient must be a plain address like name@example.com",
            ));
        }
        let name = self
            .name
            .map(|n| {
                strip_invisible(&n)
                    .replace(['\r', '\n'], " ")
                    .trim()
                    .to_owned()
            })
            .filter(|n| !n.is_empty());
        Ok(Address { name, email })
    }
}

pub fn addresses(list: Option<Vec<AddressInput>>) -> Result<Vec<Address>, ToolError> {
    list.unwrap_or_default()
        .into_iter()
        .map(AddressInput::into_address)
        .collect()
}

/// Hard cap per call: one call is one tool result and one request timeout window.
pub const MAX_BULK_MARK: usize = 500;

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BulkMarkReadInput {
    /// Account id as returned by mail_list_accounts.
    #[schemars(length(min = 1, max = 64))]
    pub account: String,
    /// Folder to mark in; default INBOX.
    #[schemars(length(min = 1, max = 512))]
    pub folder: Option<String>,
    /// Explicit message_refs (at most 500). When given, no filters may be used.
    #[schemars(length(max = 500))]
    pub message_refs: Option<Vec<String>>,
    /// Only unread mail from senders containing this text.
    #[schemars(length(min = 1, max = 512))]
    pub from: Option<String>,
    /// Only mail whose recipient contains this text (useful for a catch-all/forwarded mailbox).
    #[schemars(length(min = 1, max = 512))]
    pub to: Option<String>,
    /// Only mail whose subject contains this text.
    #[schemars(length(min = 1, max = 512))]
    pub subject: Option<String>,
    /// Received on/after this RFC 3339 timestamp or YYYY-MM-DD date.
    #[schemars(length(min = 1, max = 64))]
    pub since: Option<String>,
    /// Received before this RFC 3339 timestamp or YYYY-MM-DD date.
    #[schemars(length(min = 1, max = 64))]
    pub before: Option<String>,
    /// Required with filters: confirms you mean every matching unread message in the folder
    /// (up to 500). Not needed with message_refs.
    pub all_matching: Option<bool>,
    /// Count what would be marked without changing anything.
    pub dry_run: Option<bool>,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MarkAllReadInput {
    /// Account id as returned by mail_list_accounts.
    #[schemars(length(min = 1, max = 64))]
    pub account: String,
    /// Folder to clear; default INBOX.
    #[schemars(length(min = 1, max = 512))]
    pub folder: Option<String>,
    /// Must be true: confirms you mean every unread message in the folder (500 per call).
    pub confirm: Option<bool>,
    /// Count only; change nothing.
    pub dry_run: Option<bool>,
}
