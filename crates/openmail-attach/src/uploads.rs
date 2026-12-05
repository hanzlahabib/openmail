//! Upload sessions (one-time capability links) and maintenance (expiry, orphan sweep).
use std::sync::Arc;

use openmail_core::{Error, ErrorCode, Result};
use openmail_observe::metrics::{Counter, Labels};
use tokio::sync::OwnedSemaphorePermit;

use crate::filename::sanitize_filename;
use crate::registry::{Record, Upload, UploadState};
use crate::service::{
    AttachmentService, ID_RANDOM_BYTES, IngestRequest, ORPHAN_GRACE_SECS, Source,
    TOKEN_RANDOM_BYTES, TOMBSTONE_RETENTION_SECS, base64url, not_found, random_hex,
    safe_content_type, sha256_hex,
};

/// Capability returned to whoever created an upload session. The token is the only credential.
pub struct UploadTicket {
    pub upload: Upload,
    pub token: String,
}

// Manual Debug: the token is the credential and must not reach logs through `{:?}`.
impl std::fmt::Debug for UploadTicket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UploadTicket")
            .field("upload", &self.upload.id)
            .finish_non_exhaustive()
    }
}

/// A claimed upload slot. Dropping it without `finish_upload`/`abort_upload` leaves the lease to
/// expire, which re-opens the session.
#[derive(Debug)]
pub struct ClaimedUpload {
    pub upload: Upload,
    _permit: OwnedSemaphorePermit,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct GcReport {
    pub expired: usize,
    pub orphans: usize,
    pub purged: usize,
}

impl AttachmentService {
    // ---- upload sessions -------------------------------------------------------------------

    pub fn create_upload(
        &self,
        account: &str,
        created_by: &str,
        filename: Option<&str>,
        content_type: Option<&str>,
        expected_sha256: Option<&str>,
        purpose: Option<&str>,
    ) -> Result<UploadTicket> {
        let now = self.now();
        let mut raw = [0u8; TOKEN_RANDOM_BYTES];
        getrandom::fill(&mut raw)
            .map_err(|_| Error::new(ErrorCode::Internal, "OS random source unavailable"))?;
        let token = base64url(&raw);
        let ttl = i64::try_from(self.limits.upload_ttl.as_secs()).unwrap_or(900);
        let upload = Upload {
            id: format!("upl_{}", random_hex(ID_RANDOM_BYTES)?),
            account: account.to_owned(),
            created_by: created_by.to_owned(),
            filename: filename.map(sanitize_filename),
            content_type: content_type.map(safe_content_type),
            max_bytes: self.limits.max_attachment_bytes as u64,
            expected_sha256: expected_sha256.map(|s| s.trim().to_ascii_lowercase()),
            purpose: purpose.map(|p| p.chars().take(200).collect()),
            state: UploadState::Pending,
            attachment_id: None,
            detail: None,
            expires_unix: now + ttl,
        };
        self.registry.create_upload(
            &upload,
            &sha256_hex(token.as_bytes()),
            now,
            self.limits.account_max_open_uploads,
        )?;
        tracing::info!(target: "openmail::attachments", event = "upload_session_created", upload = %upload.id, account = %account);
        Ok(UploadTicket { upload, token })
    }

    /// Takes the single upload slot for `token`. Unknown, expired, used and malformed tokens are
    /// one indistinguishable error.
    pub fn claim_upload(&self, token: &str) -> Result<ClaimedUpload> {
        let upload = self
            .registry
            .claim_upload(&sha256_hex(token.as_bytes()), self.now())?;
        let Ok(permit) = Arc::clone(&self.receivers).try_acquire_owned() else {
            self.registry
                .release_upload(&upload.id, true, "server busy")?;
            return Err(Error::new(
                ErrorCode::RateLimited,
                "the server is receiving too many uploads; retry shortly",
            ));
        };
        Ok(ClaimedUpload {
            upload,
            _permit: permit,
        })
    }

    pub async fn finish_upload(
        &self,
        claim: ClaimedUpload,
        bytes: Vec<u8>,
        filename_hint: Option<&str>,
        content_type_hint: Option<&str>,
    ) -> Result<Record> {
        let up = &claim.upload;
        let req = IngestRequest {
            account: up.account.clone(),
            created_by: up.created_by.clone(),
            filename: up
                .filename
                .clone()
                .or_else(|| filename_hint.map(str::to_owned))
                .unwrap_or_default(),
            declared_type: up
                .content_type
                .clone()
                .or_else(|| content_type_hint.map(str::to_owned))
                .unwrap_or_default(),
            bytes,
            expected_sha256: up.expected_sha256.clone(),
            source: Source::Upload,
            source_ref: Some(up.id.clone()),
            purpose: up.purpose.clone(),
        };
        match self.ingest(req).await {
            Ok(rec) => {
                if !self.registry.complete_upload(&up.id, &rec.id)? {
                    // The lease lapsed and another request finished this link first: keep one
                    // attachment per link, discard this one.
                    if let Some(locator) = self.registry.mark_deleted(&rec.id)?
                        && !locator.is_empty()
                    {
                        self.store.delete(&locator)?;
                    }
                    return Err(Error::new(
                        ErrorCode::AttachmentNotFound,
                        "unknown or expired upload link",
                    ));
                }
                Ok(rec)
            }
            Err(e) => {
                self.registry.release_upload(&up.id, true, &e.to_string())?;
                Err(e)
            }
        }
    }

    pub fn abort_upload(&self, claim: &ClaimedUpload, detail: &str) -> Result<()> {
        self.registry.release_upload(&claim.upload.id, true, detail)
    }

    /// Upload session plus its attachment once complete; visible only on the creating account.
    pub fn upload_status(
        &self,
        account: &str,
        upload_id: &str,
    ) -> Result<(Upload, Option<Record>)> {
        let mut up = self
            .registry
            .get_upload(upload_id)?
            .filter(|u| u.account == account)
            .ok_or_else(not_found)?;
        if matches!(up.state, UploadState::Pending | UploadState::Uploading)
            && up.expires_unix <= self.now()
        {
            up.state = UploadState::Expired;
        }
        let rec = match &up.attachment_id {
            Some(id) => self.registry.get(id)?,
            None => None,
        };
        Ok((up, rec))
    }

    // ---- maintenance -----------------------------------------------------------------------

    /// Expires overdue attachments and upload sessions, deletes their blobs, removes orphaned
    /// blobs and old tombstones. Safe to run concurrently with normal traffic.
    pub fn gc(&self) -> Result<GcReport> {
        let now = self.now();
        let mut report = GcReport::default();
        for locator in self.registry.expire_due(now)? {
            self.store.delete(&locator)?;
            report.expired += 1;
            self.observer
                .incr(Counter::AttachmentsExpired, &Labels::none());
        }
        let live = self.registry.live_locators()?;
        for (locator, modified) in self.store.list()? {
            if !live.contains(&locator) && now - modified > ORPHAN_GRACE_SECS {
                self.store.delete(&locator)?;
                report.orphans += 1;
            }
        }
        report.purged = self
            .registry
            .purge_tombstones(now - TOMBSTONE_RETENTION_SECS)?;
        if report.expired + report.orphans + report.purged > 0 {
            tracing::info!(target: "openmail::attachments", event = "gc", expired = report.expired, orphans = report.orphans, purged = report.purged);
        }
        Ok(report)
    }

    pub async fn health(&self) -> Result<()> {
        self.store.health()?;
        self.scanner.health().await.map_err(|e| {
            Error::new(
                ErrorCode::ConnectionFailed,
                format!("antivirus scanner: {e}"),
            )
        })
    }
}
