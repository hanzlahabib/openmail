//! SQLite registry: the single source of truth for attachment lifecycle, quotas and upload
//! sessions. Every state change is one `UPDATE … WHERE state = <expected>` so concurrent callers
//! cannot both win a transition. `synchronous=FULL` + WAL, like the outbox.
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use openmail_core::{Error, ErrorCode, Result};
use rusqlite::{Connection, OptionalExtension, Row, params};

use crate::limits::AttachmentLimits;

/// Rows (including blocked ones) allowed per account as a multiple of the stored-file cap.
const MAX_ROWS_PER_STORED: usize = 5;
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS attachments (
  id TEXT PRIMARY KEY, account TEXT NOT NULL, created_by TEXT NOT NULL,
  original_filename TEXT NOT NULL, filename TEXT NOT NULL,
  declared_type TEXT NOT NULL, detected_type TEXT, content_type TEXT NOT NULL,
  size INTEGER NOT NULL, sha256 TEXT NOT NULL, locator TEXT NOT NULL,
  source TEXT NOT NULL, source_ref TEXT, purpose TEXT,
  state TEXT NOT NULL, scan_status TEXT NOT NULL, av_scanned INTEGER NOT NULL, scan_detail TEXT,
  created_unix INTEGER NOT NULL, expires_unix INTEGER NOT NULL, used_count INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS attachments_account_idx ON attachments (account, state);
CREATE INDEX IF NOT EXISTS attachments_expiry_idx ON attachments (state, expires_unix);
CREATE TABLE IF NOT EXISTS uploads (
  id TEXT PRIMARY KEY, token_sha256 TEXT NOT NULL UNIQUE, account TEXT NOT NULL, created_by TEXT NOT NULL,
  filename TEXT, content_type TEXT, max_bytes INTEGER NOT NULL, expected_sha256 TEXT, purpose TEXT,
  state TEXT NOT NULL, lease_unix INTEGER, attachment_id TEXT, detail TEXT,
  created_unix INTEGER NOT NULL, expires_unix INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS uploads_account_idx ON uploads (account, state);
PRAGMA user_version = 1;
";

/// Wall-clock lease on an in-flight upload: a crashed uploader frees the session after this.
/// Must exceed the HTTP route's request timeout (5 min) so a slow but live upload is never
/// claimable by a second request.
pub const UPLOAD_LEASE_SECS: i64 = 330;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Stored, waiting for (or retrying) a scan verdict. Not sendable.
    Scanning,
    Ready,
    /// Used in at least one draft/send. Still immutable and sendable until it expires.
    Attached,
    /// Blocked by policy or antivirus. The bytes are not retained.
    Quarantined,
    Expired,
    Deleted,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Scanning => "SCANNING",
            Self::Ready => "READY",
            Self::Attached => "ATTACHED",
            Self::Quarantined => "QUARANTINED",
            Self::Expired => "EXPIRED",
            Self::Deleted => "DELETED",
        }
    }
    fn parse(s: &str) -> Self {
        match s {
            "SCANNING" => Self::Scanning,
            "READY" => Self::Ready,
            "ATTACHED" => Self::Attached,
            "QUARANTINED" => Self::Quarantined,
            "EXPIRED" => Self::Expired,
            _ => Self::Deleted,
        }
    }
    pub fn is_sendable(self) -> bool {
        matches!(self, Self::Ready | Self::Attached)
    }
    /// States that still own bytes on disk.
    fn holds_blob(self) -> bool {
        matches!(self, Self::Scanning | Self::Ready | Self::Attached)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub id: String,
    pub account: String,
    pub created_by: String,
    pub original_filename: String,
    pub filename: String,
    pub declared_type: String,
    pub detected_type: Option<String>,
    pub content_type: String,
    pub size: u64,
    pub sha256: String,
    /// Empty when no bytes are retained (quarantined).
    pub locator: String,
    pub source: String,
    pub source_ref: Option<String>,
    pub purpose: Option<String>,
    pub state: State,
    /// `clean`, `blocked`, or `pending` (no verdict yet).
    pub scan_status: String,
    pub av_scanned: bool,
    pub scan_detail: Option<String>,
    pub created_unix: i64,
    pub expires_unix: i64,
    pub used_count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadState {
    Pending,
    Uploading,
    Complete,
    Failed,
    Expired,
}

impl UploadState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "PENDING_UPLOAD",
            Self::Uploading => "UPLOADING",
            Self::Complete => "COMPLETE",
            Self::Failed => "FAILED",
            Self::Expired => "EXPIRED",
        }
    }
    fn parse(s: &str) -> Self {
        match s {
            "PENDING_UPLOAD" => Self::Pending,
            "UPLOADING" => Self::Uploading,
            "COMPLETE" => Self::Complete,
            "FAILED" => Self::Failed,
            _ => Self::Expired,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upload {
    pub id: String,
    pub account: String,
    pub created_by: String,
    pub filename: Option<String>,
    pub content_type: Option<String>,
    pub max_bytes: u64,
    pub expected_sha256: Option<String>,
    pub purpose: Option<String>,
    pub state: UploadState,
    pub attachment_id: Option<String>,
    pub detail: Option<String>,
    pub expires_unix: i64,
}

#[derive(Debug, Clone)]
pub struct Registry {
    conn: Arc<Mutex<Connection>>,
}

fn db(e: impl std::fmt::Display) -> Error {
    Error::new(
        ErrorCode::Internal,
        format!("attachment registry error: {e}"),
    )
}

fn record_from(r: &Row<'_>) -> rusqlite::Result<Record> {
    Ok(Record {
        id: r.get("id")?,
        account: r.get("account")?,
        created_by: r.get("created_by")?,
        original_filename: r.get("original_filename")?,
        filename: r.get("filename")?,
        declared_type: r.get("declared_type")?,
        detected_type: r.get("detected_type")?,
        content_type: r.get("content_type")?,
        size: r.get::<_, i64>("size")?.unsigned_abs(),
        sha256: r.get("sha256")?,
        locator: r.get("locator")?,
        source: r.get("source")?,
        source_ref: r.get("source_ref")?,
        purpose: r.get("purpose")?,
        state: State::parse(&r.get::<_, String>("state")?),
        scan_status: r.get("scan_status")?,
        av_scanned: r.get::<_, i64>("av_scanned")? != 0,
        scan_detail: r.get("scan_detail")?,
        created_unix: r.get("created_unix")?,
        expires_unix: r.get("expires_unix")?,
        used_count: u32::try_from(r.get::<_, i64>("used_count")?).unwrap_or(u32::MAX),
    })
}

fn upload_from(r: &Row<'_>) -> rusqlite::Result<Upload> {
    Ok(Upload {
        id: r.get("id")?,
        account: r.get("account")?,
        created_by: r.get("created_by")?,
        filename: r.get("filename")?,
        content_type: r.get("content_type")?,
        max_bytes: r.get::<_, i64>("max_bytes")?.unsigned_abs(),
        expected_sha256: r.get("expected_sha256")?,
        purpose: r.get("purpose")?,
        state: UploadState::parse(&r.get::<_, String>("state")?),
        attachment_id: r.get("attachment_id")?,
        detail: r.get("detail")?,
        expires_unix: r.get("expires_unix")?,
    })
}

const LIVE: &str = "('SCANNING','READY','ATTACHED','QUARANTINED')";
const STORED: &str = "('SCANNING','READY','ATTACHED')";

impl Registry {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path).map_err(db)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(db)?;
        }
        conn.busy_timeout(BUSY_TIMEOUT).map_err(db)?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(db)?;
        conn.pragma_update(None, "synchronous", "FULL")
            .map_err(db)?;
        conn.execute_batch(SCHEMA).map_err(db)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        // A poisoned lock means another thread panicked mid-statement; SQLite itself is intact.
        self.conn.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Inserts a record, enforcing the per-account quota atomically with the insert.
    pub fn insert(&self, r: &Record, limits: &AttachmentLimits) -> Result<()> {
        let mut conn = self.lock();
        let tx = conn.transaction().map_err(db)?;
        if r.state.holds_blob() {
            let (count, bytes): (i64, i64) = tx
                .query_row(
                    &format!("SELECT COUNT(*), COALESCE(SUM(size),0) FROM attachments WHERE account=?1 AND state IN {STORED}"),
                    params![r.account],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .map_err(db)?;
            if usize::try_from(count).unwrap_or(usize::MAX) >= limits.account_max_attachments
                || bytes.unsigned_abs().saturating_add(r.size) > limits.account_quota_bytes
            {
                return Err(Error::new(
                    ErrorCode::LimitExceeded,
                    "attachment storage quota for this account is full; delete unused attachments or wait for expiry",
                ));
            }
        }
        // Blocked uploads keep a metadata row but no bytes; bound them so they cannot grow the table.
        let rows: i64 = tx
            .query_row(
                &format!("SELECT COUNT(*) FROM attachments WHERE account=?1 AND state IN {LIVE}"),
                params![r.account],
                |row| row.get(0),
            )
            .map_err(db)?;
        if usize::try_from(rows).unwrap_or(usize::MAX)
            >= limits
                .account_max_attachments
                .saturating_mul(MAX_ROWS_PER_STORED)
        {
            return Err(Error::new(
                ErrorCode::LimitExceeded,
                "too many stored or blocked attachments for this account; wait for expiry or delete some",
            ));
        }
        tx.execute(
            "INSERT INTO attachments (id,account,created_by,original_filename,filename,declared_type,detected_type,content_type,size,sha256,locator,source,source_ref,purpose,state,scan_status,av_scanned,scan_detail,created_unix,expires_unix,used_count)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21)",
            params![
                r.id, r.account, r.created_by, r.original_filename, r.filename, r.declared_type,
                r.detected_type, r.content_type, i64::try_from(r.size).unwrap_or(i64::MAX), r.sha256,
                r.locator, r.source, r.source_ref, r.purpose, r.state.as_str(), r.scan_status,
                i64::from(r.av_scanned), r.scan_detail, r.created_unix, r.expires_unix, i64::from(r.used_count)
            ],
        )
        .map_err(db)?;
        tx.commit().map_err(db)
    }

    pub fn get(&self, id: &str) -> Result<Option<Record>> {
        self.lock()
            .query_row(
                "SELECT * FROM attachments WHERE id=?1",
                params![id],
                record_from,
            )
            .optional()
            .map_err(db)
    }

    /// `Scanning` → `to`, once. Returns false when another caller already moved it.
    pub fn finish_scan(
        &self,
        id: &str,
        to: State,
        scan_status: &str,
        av_scanned: bool,
        detail: Option<&str>,
    ) -> Result<bool> {
        let n = self
            .lock()
            .execute(
                "UPDATE attachments SET state=?2, scan_status=?3, av_scanned=?4, scan_detail=?5 WHERE id=?1 AND state='SCANNING'",
                params![id, to.as_str(), scan_status, i64::from(av_scanned), detail],
            )
            .map_err(db)?;
        Ok(n == 1)
    }

    /// Records a use: `Ready|Attached` → `Attached`, sliding the expiry forward. Returns false
    /// when the attachment is not (or no longer) in a sendable state.
    pub fn mark_used(&self, id: &str, new_expires_unix: i64) -> Result<bool> {
        let n = self
            .lock()
            .execute(
                "UPDATE attachments SET state='ATTACHED', used_count=used_count+1, expires_unix=MAX(expires_unix, ?2) WHERE id=?1 AND state IN ('READY','ATTACHED')",
                params![id, new_expires_unix],
            )
            .map_err(db)?;
        Ok(n == 1)
    }

    /// Any live state → `Deleted`. Returns the locator whose bytes the caller must remove.
    pub fn mark_deleted(&self, id: &str) -> Result<Option<String>> {
        let mut conn = self.lock();
        let tx = conn.transaction().map_err(db)?;
        let loc: Option<String> = tx
            .query_row(
                &format!("SELECT locator FROM attachments WHERE id=?1 AND state IN {LIVE}"),
                params![id],
                |r| r.get(0),
            )
            .optional()
            .map_err(db)?;
        if loc.is_some() {
            tx.execute(
                "UPDATE attachments SET state='DELETED', locator='' WHERE id=?1",
                params![id],
            )
            .map_err(db)?;
        }
        tx.commit().map_err(db)?;
        Ok(loc)
    }

    pub fn list(&self, account: &str, now: i64) -> Result<Vec<Record>> {
        let conn = self.lock();
        let mut st = conn
            .prepare("SELECT * FROM attachments WHERE account=?1 AND state IN ('SCANNING','READY','ATTACHED') AND expires_unix>?2 ORDER BY created_unix DESC LIMIT 200")
            .map_err(db)?;
        let rows = st
            .query_map(params![account, now], record_from)
            .map_err(db)?;
        rows.collect::<rusqlite::Result<_>>().map_err(db)
    }

    /// Expires everything past its deadline and returns the blobs to delete.
    pub fn expire_due(&self, now: i64) -> Result<Vec<String>> {
        let mut conn = self.lock();
        let tx = conn.transaction().map_err(db)?;
        let locators: Vec<String> = {
            let mut st = tx
                .prepare(&format!("SELECT locator FROM attachments WHERE state IN {LIVE} AND expires_unix<=?1 AND locator<>''"))
                .map_err(db)?;
            st.query_map(params![now], |r| r.get(0))
                .map_err(db)?
                .collect::<rusqlite::Result<_>>()
                .map_err(db)?
        };
        tx.execute(&format!("UPDATE attachments SET state='EXPIRED', locator='' WHERE state IN {LIVE} AND expires_unix<=?1"), params![now]).map_err(db)?;
        tx.execute("UPDATE uploads SET state='EXPIRED' WHERE state IN ('PENDING_UPLOAD','UPLOADING') AND expires_unix<=?1", params![now]).map_err(db)?;
        tx.commit().map_err(db)?;
        Ok(locators)
    }

    /// Drops tombstones (expired/deleted rows, finished uploads) older than `before_unix`.
    pub fn purge_tombstones(&self, before_unix: i64) -> Result<usize> {
        let conn = self.lock();
        let a = conn
            .execute(
                "DELETE FROM attachments WHERE state IN ('EXPIRED','DELETED') AND expires_unix<?1",
                params![before_unix],
            )
            .map_err(db)?;
        let u = conn
            .execute("DELETE FROM uploads WHERE state IN ('COMPLETE','FAILED','EXPIRED') AND expires_unix<?1", params![before_unix])
            .map_err(db)?;
        Ok(a + u)
    }

    /// All blob locators still referenced; used to find orphaned files.
    pub fn live_locators(&self) -> Result<std::collections::HashSet<String>> {
        let conn = self.lock();
        let mut st = conn
            .prepare("SELECT locator FROM attachments WHERE locator<>''")
            .map_err(db)?;
        st.query_map([], |r| r.get(0))
            .map_err(db)?
            .collect::<rusqlite::Result<_>>()
            .map_err(db)
    }

    pub fn usage(&self, account: &str) -> Result<(u64, u64)> {
        let (c, b): (i64, i64) = self
            .lock()
            .query_row(
                &format!("SELECT COUNT(*), COALESCE(SUM(size),0) FROM attachments WHERE account=?1 AND state IN {STORED}"),
                params![account],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(db)?;
        Ok((c.unsigned_abs(), b.unsigned_abs()))
    }

    // ---- upload sessions -------------------------------------------------------------------

    pub fn create_upload(
        &self,
        u: &Upload,
        token_sha256: &str,
        now: i64,
        max_open: usize,
    ) -> Result<()> {
        let mut conn = self.lock();
        let tx = conn.transaction().map_err(db)?;
        let open: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM uploads WHERE account=?1 AND state IN ('PENDING_UPLOAD','UPLOADING') AND expires_unix>?2",
                params![u.account, now],
                |r| r.get(0),
            )
            .map_err(db)?;
        if usize::try_from(open).unwrap_or(usize::MAX) >= max_open {
            return Err(Error::new(
                ErrorCode::RateLimited,
                "too many unfinished uploads for this account; finish or wait for them to expire",
            ));
        }
        tx.execute(
            "INSERT INTO uploads (id,token_sha256,account,created_by,filename,content_type,max_bytes,expected_sha256,purpose,state,created_unix,expires_unix)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,'PENDING_UPLOAD',?10,?11)",
            params![u.id, token_sha256, u.account, u.created_by, u.filename, u.content_type,
                    i64::try_from(u.max_bytes).unwrap_or(i64::MAX), u.expected_sha256, u.purpose, now, u.expires_unix],
        )
        .map_err(db)?;
        tx.commit().map_err(db)
    }

    /// Atomically takes the upload slot. Succeeds for a pending session, or an `UPLOADING` one
    /// whose lease lapsed (crashed/stalled uploader); fails for used, expired or unknown tokens.
    pub fn claim_upload(&self, token_sha256: &str, now: i64) -> Result<Upload> {
        let mut conn = self.lock();
        let tx = conn.transaction().map_err(db)?;
        let found: Option<Upload> = tx
            .query_row(
                "SELECT * FROM uploads WHERE token_sha256=?1",
                params![token_sha256],
                upload_from,
            )
            .optional()
            .map_err(db)?;
        let Some(mut u) = found else {
            return Err(Error::new(
                ErrorCode::AttachmentNotFound,
                "unknown or expired upload link",
            ));
        };
        let lease: Option<i64> = tx
            .query_row(
                "SELECT lease_unix FROM uploads WHERE id=?1",
                params![u.id],
                |r| r.get(0),
            )
            .map_err(db)?;
        let claimable = match u.state {
            UploadState::Pending => true,
            UploadState::Uploading => lease.is_some_and(|l| l <= now),
            _ => false,
        };
        if u.expires_unix <= now || !claimable {
            return Err(Error::new(
                ErrorCode::AttachmentNotFound,
                "unknown or expired upload link",
            ));
        }
        // One live stream per account: a holder of several links cannot occupy the server-wide
        // receiver slots and starve other accounts.
        let busy: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM uploads WHERE account=?1 AND state='UPLOADING' AND lease_unix>?2 AND id<>?3",
                params![u.account, now, u.id],
                |r| r.get(0),
            )
            .map_err(db)?;
        if busy > 0 {
            return Err(Error::new(
                ErrorCode::RateLimited,
                "another upload for this account is in progress; retry shortly",
            ));
        }
        tx.execute(
            "UPDATE uploads SET state='UPLOADING', lease_unix=?2 WHERE id=?1",
            params![u.id, now + UPLOAD_LEASE_SECS],
        )
        .map_err(db)?;
        tx.commit().map_err(db)?;
        u.state = UploadState::Uploading;
        Ok(u)
    }

    /// False when the session was no longer `UPLOADING` (someone else completed it).
    pub fn complete_upload(&self, id: &str, attachment_id: &str) -> Result<bool> {
        let n = self
            .lock()
            .execute("UPDATE uploads SET state='COMPLETE', attachment_id=?2, lease_unix=NULL WHERE id=?1 AND state='UPLOADING'", params![id, attachment_id])
            .map_err(db)?;
        Ok(n == 1)
    }

    /// `retryable`: the same link may be used again (network cut). Otherwise the session is dead.
    pub fn release_upload(&self, id: &str, retryable: bool, detail: &str) -> Result<()> {
        let state = if retryable {
            "PENDING_UPLOAD"
        } else {
            "FAILED"
        };
        self.lock()
            .execute("UPDATE uploads SET state=?2, lease_unix=NULL, detail=?3 WHERE id=?1 AND state='UPLOADING'", params![id, state, detail])
            .map_err(db)?;
        Ok(())
    }

    pub fn get_upload(&self, id: &str) -> Result<Option<Upload>> {
        self.lock()
            .query_row(
                "SELECT * FROM uploads WHERE id=?1",
                params![id],
                upload_from,
            )
            .optional()
            .map_err(db)
    }
}
