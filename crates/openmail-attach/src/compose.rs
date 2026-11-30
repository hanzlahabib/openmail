//! Turning attachment ids into verified bytes for a message.
use openmail_core::{Error, ErrorCode, Result};

use crate::filename::sanitize_filename;
use crate::limits::estimate_encoded_size;
use crate::policy::assess;
use crate::registry::State;
use crate::service::{AttachmentRef, AttachmentService, MAX_CONTENT_ID_LEN, Resolved, not_found};

fn valid_content_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_CONTENT_ID_LEN
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-@".contains(&b))
}

impl AttachmentService {
    // ---- composing -------------------------------------------------------------------------

    /// Loads attachments for a message. Everything is validated before anything is touched, then
    /// expiry slides forward. Bytes are re-hashed against the registry, so a swapped file on disk
    /// is a hard error rather than a silently different message.
    pub fn resolve(&self, account: &str, refs: &[AttachmentRef]) -> Result<Vec<Resolved>> {
        if refs.len() > self.limits.max_attachments_per_message {
            return Err(Error::new(
                ErrorCode::LimitExceeded,
                format!(
                    "at most {} attachments per message",
                    self.limits.max_attachments_per_message
                ),
            ));
        }
        let now = self.now();
        let mut out: Vec<Resolved> = Vec::with_capacity(refs.len());
        let mut total = 0usize;
        for (i, r) in refs.iter().enumerate() {
            if refs[..i].iter().any(|p| p.id == r.id) {
                return Err(Error::new(
                    ErrorCode::InvalidInput,
                    "the same attachment_id is listed twice",
                ));
            }
            let rec = self.status(account, &r.id)?;
            match rec.state {
                State::Quarantined => {
                    return Err(Error::new(
                        ErrorCode::AttachmentQuarantined,
                        format!(
                            "attachment {} was blocked: {}",
                            rec.id,
                            rec.scan_detail.clone().unwrap_or_default()
                        ),
                    ));
                }
                State::Scanning => {
                    return Err(Error::new(
                        ErrorCode::AttachmentScanPending,
                        format!("attachment {} has no scan verdict yet", rec.id),
                    ));
                }
                State::Expired => {
                    return Err(Error::new(
                        ErrorCode::AttachmentExpired,
                        format!("attachment {} expired; upload it again", rec.id),
                    ));
                }
                State::Deleted => return Err(not_found()),
                State::Ready | State::Attached => {}
            }
            let data = self.load_verified(&rec)?;
            total += data.len();
            let content_id = if r.inline {
                if !rec
                    .detected_type
                    .as_deref()
                    .is_some_and(|t| t.starts_with("image/") && !t.contains("svg"))
                {
                    return Err(Error::new(
                        ErrorCode::InvalidInput,
                        "only raster images (png, jpeg, gif, webp) can be inline",
                    ));
                }
                let cid = r
                    .content_id
                    .clone()
                    .unwrap_or_else(|| format!("{}@openmail", rec.id));
                if !valid_content_id(&cid) {
                    return Err(Error::new(
                        ErrorCode::InvalidInput,
                        "content_id must be 1-100 chars of [A-Za-z0-9._@-]",
                    ));
                }
                if out.iter().any(|o| o.content_id.as_deref() == Some(&cid)) {
                    return Err(Error::new(
                        ErrorCode::InvalidInput,
                        "content_id values must be unique within a message",
                    ));
                }
                Some(cid)
            } else {
                None
            };
            let filename = r
                .filename
                .as_deref()
                .map_or_else(|| rec.filename.clone(), sanitize_filename);
            // A different name changes how the content is judged (a script stored as notes.txt must
            // not become run.bat): re-run the content policy under the name that will be sent.
            if filename != rec.filename {
                let again = assess(&filename, &rec.content_type, &data, &self.policy);
                if !again.blocked.is_empty() {
                    return Err(Error::new(
                        ErrorCode::AttachmentQuarantined,
                        format!(
                            "attachment {} cannot be sent as '{}': {}",
                            rec.id,
                            filename,
                            again.blocked.join("; ")
                        ),
                    ));
                }
            }
            out.push(Resolved {
                id: rec.id.clone(),
                filename,
                content_type: rec.content_type.clone(),
                data,
                sha256: rec.sha256.clone(),
                content_id,
                scan_status: rec.scan_status.clone(),
                av_scanned: rec.av_scanned,
            });
        }
        if total > self.limits.max_total_raw_bytes {
            return Err(Error::new(
                ErrorCode::AttachmentTooLarge,
                format!(
                    "attachments total {total} bytes; the per-message limit is {}",
                    self.limits.max_total_raw_bytes
                ),
            ));
        }
        let estimate = estimate_encoded_size(total, 0);
        if estimate > self.limits.max_encoded_message_bytes {
            return Err(Error::new(
                ErrorCode::MessageTooLarge,
                format!("encoded message would be about {estimate} bytes"),
            ));
        }
        let new_expiry = now + self.retention_secs();
        for r in &out {
            if !self.registry.mark_used(&r.id, new_expiry)? {
                return Err(Error::new(
                    ErrorCode::AttachmentExpired,
                    format!("attachment {} expired; upload it again", r.id),
                ));
            }
        }
        Ok(out)
    }
}
