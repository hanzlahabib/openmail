//! Shared plumbing for attachment-aware tools: authorization, id resolution, conversion to the
//! draft/SMTP representations, and screening of parts that never enter the registry.
use std::sync::Arc;

use openmail_attach::{AttachmentRef, AttachmentService, Resolved, Verdict};
use openmail_core::config::AccountConfig;
use openmail_core::ids::{AccountId, MessageRef};
use openmail_core::model::{AttachmentMeta, DraftAttachment};
use openmail_core::{Error, ErrorCode};
use openmail_security::{Action, Principal};
use openmail_smtp::Attachment;

use crate::backend::FullBackend;
use crate::error::ToolError;
use crate::input_attach::AttachmentRefInput;
use crate::limits::MAX_ATTACHMENT_BYTES;
use crate::sanitize::{safe_content_type, sanitize_filename};
use crate::server::{OpenMailServer, parse_account};

/// Why an unconfigured feature answers `UNSUPPORTED` rather than pretending to work.
const NOT_CONFIGURED: &str = "outgoing attachments are not enabled on this server";

impl<B: FullBackend> OpenMailServer<B> {
    pub(crate) fn attach_service(&self) -> Result<&Arc<AttachmentService>, ToolError> {
        self.attachments
            .as_ref()
            .ok_or_else(|| Error::new(ErrorCode::Unsupported, NOT_CONFIGURED).into())
    }

    /// Attachments are staging for drafts and sends, so either permission is enough to manage
    /// them. Whoever may do neither gets the same answer as for an unknown account.
    pub(crate) fn authorized_attach(
        &self,
        principal: &Principal,
        raw_account: &str,
    ) -> Result<(AccountId, &AccountConfig), ToolError> {
        let id = parse_account(raw_account)?;
        let cfg = match self.authorized(principal, &id, Action::Draft) {
            Ok(cfg) => cfg,
            Err(denied) if denied.code == ErrorCode::AccessDenied => {
                self.authorized(principal, &id, Action::Send)?
            }
            Err(e) => return Err(e),
        };
        Ok((id, cfg))
    }

    /// Largest attachment this server reads out of a mailbox when composing: the configured
    /// per-file cap when attachments are enabled, else the legacy read-tool cap.
    pub(crate) fn attachment_read_cap(&self) -> usize {
        self.attachments.as_ref().map_or(MAX_ATTACHMENT_BYTES, |s| {
            s.limits().max_attachment_bytes.max(MAX_ATTACHMENT_BYTES)
        })
    }

    /// Turns client-supplied references into verified bytes for `account`.
    pub(crate) fn resolve_refs(
        &self,
        account: &AccountId,
        refs: Vec<AttachmentRefInput>,
    ) -> Result<Vec<Resolved>, ToolError> {
        if refs.is_empty() {
            return Ok(Vec::new());
        }
        let service = self.attach_service()?;
        let refs: Vec<AttachmentRef> = refs.into_iter().map(Into::into).collect();
        Ok(service.resolve(account.as_str(), &refs)?)
    }

    /// The given parts of an existing message as attachments, screened with the same policy and
    /// antivirus as uploads. The caller decides which parts (forwarding skips inline images that
    /// only exist for an HTML body it does not forward).
    pub(crate) async fn load_message_parts(
        &self,
        cfg: &AccountConfig,
        r: &MessageRef,
        metas: &[AttachmentMeta],
    ) -> Result<Vec<Attachment>, ToolError> {
        let cap = self.attachment_read_cap();
        // Refuse from the metadata before downloading or scanning anything: this runs before the
        // approval check, so it must not be a way to make the server do unbounded work.
        if let Some(service) = &self.attachments {
            let limits = service.limits();
            let declared: u64 = metas.iter().map(|m| u64::from(m.size)).sum();
            if metas.len() > limits.max_attachments_per_message
                || declared > limits.max_total_raw_bytes as u64
            {
                return Err(Error::new(
                    ErrorCode::AttachmentTooLarge,
                    format!(
                        "the message has {} attachments totalling about {declared} bytes; limits are {} files and {} bytes",
                        metas.len(), limits.max_attachments_per_message, limits.max_total_raw_bytes
                    ),
                )
                .into());
            }
        }
        let mut out = Vec::new();
        let mut total = 0usize;
        for meta in metas {
            let a = self
                .run(cfg, self.backend.get_attachment(r, meta.index, cap))
                .await?;
            if a.bytes.len() > cap {
                return Err(
                    Error::new(ErrorCode::AttachmentTooLarge, "attachment too large").into(),
                );
            }
            total += a.bytes.len();
            let name = sanitize_filename(a.meta.filename.as_deref().unwrap_or_default());
            let ctype = safe_content_type(&a.meta.content_type);
            let note = self.screen_part(&name, &ctype, &a.bytes).await?;
            // Inline only when the part names a Content-ID; an anonymous "inline" part is
            // preserved as an ordinary attachment rather than dropped.
            let content_id = meta.content_id.clone().filter(|_| meta.inline);
            out.push(Attachment {
                filename: name,
                content_type: ctype,
                data: a.bytes,
                content_id,
                scan_note: note,
            });
        }
        if let Some(service) = &self.attachments {
            let limit = service.limits().max_total_raw_bytes;
            if total > limit {
                return Err(Error::new(
                    ErrorCode::AttachmentTooLarge,
                    format!("the message's attachments total {total} bytes; the limit is {limit}"),
                )
                .into());
            }
        }
        Ok(out)
    }

    /// Policy + antivirus for bytes that bypass the registry. Without the attachment service
    /// there is nothing to screen with and the legacy behaviour (no scan) is unchanged.
    async fn screen_part(
        &self,
        filename: &str,
        content_type: &str,
        bytes: &[u8],
    ) -> Result<Option<String>, ToolError> {
        let Some(service) = &self.attachments else {
            return Ok(None);
        };
        let report = service.screen(filename, content_type, bytes).await?;
        match &report.verdict {
            Verdict::Clean => Ok(Some(report.note())),
            Verdict::Blocked(why) => Err(Error::new(
                ErrorCode::AttachmentQuarantined,
                format!("attachment '{filename}' is blocked: {why}"),
            )
            .into()),
            Verdict::Pending(_) => Err(Error::new(
                ErrorCode::AttachmentScanPending,
                format!("attachment '{filename}' could not be scanned right now"),
            )
            .into()),
        }
    }
}

pub(crate) fn scan_note(r: &Resolved) -> String {
    if r.av_scanned {
        "clean (policy + antivirus)".to_owned()
    } else {
        "passed static policy; NOT virus-scanned".to_owned()
    }
}

pub(crate) fn to_draft_attachments(list: Vec<Resolved>) -> Vec<DraftAttachment> {
    list.into_iter()
        .map(|r| DraftAttachment {
            filename: r.filename,
            content_type: r.content_type,
            data: r.data,
            content_id: r.content_id,
        })
        .collect()
}

pub(crate) fn to_send_attachments(list: Vec<Resolved>) -> Vec<Attachment> {
    list.into_iter()
        .map(|r| {
            let note = scan_note(&r);
            Attachment {
                filename: r.filename,
                content_type: r.content_type,
                data: r.data,
                content_id: r.content_id,
                scan_note: Some(note),
            }
        })
        .collect()
}

pub(crate) fn draft_from_parts(parts: Vec<Attachment>) -> Vec<DraftAttachment> {
    parts
        .into_iter()
        .map(|a| DraftAttachment {
            filename: a.filename,
            content_type: a.content_type,
            data: a.data,
            content_id: a.content_id,
        })
        .collect()
}
