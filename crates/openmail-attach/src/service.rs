//! The attachment facade the MCP tools, the HTTP upload route and the CLI all use. It owns the
//! pipeline: validate → static policy → optional AV → private storage → registry.
use std::path::Path;
use std::sync::Arc;

use openmail_core::{Error, ErrorCode, Result};
use openmail_observe::metrics::{Counter, Histogram, Labels};
use openmail_observe::observer::Observer;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::sync::Semaphore;

use crate::filename::sanitize_filename;
use crate::limits::AttachmentLimits;
use crate::policy::{ContentPolicy, assess};
use crate::registry::{Record, Registry, State};
use crate::scan::{AvOutcome, Scanner};
use crate::store::{BlobStore, LocalStore};

/// Tombstones (expired/deleted rows) are kept this long for audit and clear status answers.
pub(crate) const TOMBSTONE_RETENTION_SECS: i64 = 30 * 24 * 3600;
/// A blob without a registry row is only reclaimed once this old, so an in-flight ingest
/// (blob written, row not yet inserted) is never raced.
pub(crate) const ORPHAN_GRACE_SECS: i64 = 3600;
const MAX_CONTENT_TYPE_LEN: usize = 100;
pub(crate) const MAX_CONTENT_ID_LEN: usize = 100;
const FALLBACK_TYPE: &str = "application/octet-stream";
pub(crate) const ID_RANDOM_BYTES: usize = 16;
pub(crate) const TOKEN_RANDOM_BYTES: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Base64,
    Upload,
    /// Copied from a message the account received.
    Received,
    /// Added by the operator on the server host (`openmail attachments add`).
    Local,
}

impl Source {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Base64 => "base64",
            Self::Upload => "upload",
            Self::Received => "received",
            Self::Local => "local",
        }
    }
}

#[derive(Debug)]
pub struct IngestRequest {
    pub account: String,
    /// Principal/client that created it (audit only; access is by account).
    pub created_by: String,
    pub filename: String,
    pub declared_type: String,
    pub bytes: Vec<u8>,
    pub expected_sha256: Option<String>,
    pub source: Source,
    pub source_ref: Option<String>,
    pub purpose: Option<String>,
}

/// How a message wants to use a stored attachment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AttachmentRef {
    pub id: String,
    /// Display filename override (sanitised). Part of what the owner approves.
    pub filename: Option<String>,
    pub inline: bool,
    pub content_id: Option<String>,
}

/// An attachment loaded for composing a message: bytes re-verified against the registry hash.
#[derive(Clone, PartialEq, Eq)]
pub struct Resolved {
    pub id: String,
    pub filename: String,
    pub content_type: String,
    pub data: Vec<u8>,
    pub sha256: String,
    /// `Some(cid)` for inline parts (image/* only), without angle brackets.
    pub content_id: Option<String>,
    pub scan_status: String,
    pub av_scanned: bool,
}

impl std::fmt::Debug for Resolved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Resolved")
            .field("id", &self.id)
            .field("filename", &self.filename)
            .field("bytes", &self.data.len())
            .finish_non_exhaustive()
    }
}

pub(crate) type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

pub struct AttachmentService {
    pub(crate) registry: Registry,
    pub(crate) store: Arc<dyn BlobStore>,
    pub(crate) scanner: Scanner,
    pub(crate) policy: ContentPolicy,
    pub(crate) limits: AttachmentLimits,
    pub(crate) clock: Clock,
    pub(crate) receivers: Arc<Semaphore>,
    pub(crate) observer: Observer,
}

impl std::fmt::Debug for AttachmentService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttachmentService")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

fn system_clock() -> Clock {
    Arc::new(|| OffsetDateTime::now_utc().unix_timestamp())
}

pub fn rfc3339(unix: i64) -> String {
    OffsetDateTime::from_unix_timestamp(unix)
        .ok()
        .and_then(|t| t.format(&Rfc3339).ok())
        .unwrap_or_default()
}

pub(crate) fn random_hex(n: usize) -> Result<String> {
    let mut b = vec![0u8; n];
    getrandom::fill(&mut b)
        .map_err(|_| Error::new(ErrorCode::Internal, "OS random source unavailable"))?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

pub(crate) fn hex(d: &[u8]) -> String {
    d.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn sha256_hex(b: &[u8]) -> String {
    hex(&Sha256::digest(b))
}

/// Parameters stripped, lower-cased, charset-restricted; anything else becomes octet-stream.
pub fn safe_content_type(raw: &str) -> String {
    let base = raw
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let ok = base.len() <= MAX_CONTENT_TYPE_LEN
        && base.matches('/').count() == 1
        && !base.starts_with('/')
        && !base.ends_with('/')
        && base
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/.+-_".contains(&b));
    if ok { base } else { FALLBACK_TYPE.to_owned() }
}

impl AttachmentService {
    /// Opens (creating) `<dir>/registry.db` and `<dir>/blobs/`.
    pub fn open(
        dir: &Path,
        limits: AttachmentLimits,
        policy: ContentPolicy,
        scanner: Scanner,
    ) -> Result<Self> {
        std::fs::create_dir_all(dir).map_err(|e| {
            Error::new(
                ErrorCode::Internal,
                format!("creating {}: {e}", dir.display()),
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
        let registry = Registry::open(&dir.join("registry.db"))?;
        let store = LocalStore::open(&dir.join("blobs"))?;
        Ok(Self::with_parts(
            registry,
            Arc::new(store),
            limits,
            policy,
            scanner,
        ))
    }

    pub fn with_parts(
        registry: Registry,
        store: Arc<dyn BlobStore>,
        limits: AttachmentLimits,
        policy: ContentPolicy,
        scanner: Scanner,
    ) -> Self {
        let receivers = Arc::new(Semaphore::new(limits.max_concurrent_uploads.max(1)));
        Self {
            registry,
            store,
            scanner,
            policy,
            limits,
            clock: system_clock(),
            receivers,
            observer: Observer::noop(),
        }
    }

    /// Counts stored/rejected/quarantined files and times ingestion (labels: account id, error
    /// code; never filenames or addresses). Default: no-op.
    #[must_use]
    pub fn with_observer(mut self, observer: Observer) -> Self {
        self.observer = observer;
        self
    }

    /// Test seam: a controllable clock.
    #[must_use]
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    pub fn limits(&self) -> &AttachmentLimits {
        &self.limits
    }

    pub fn scanner(&self) -> &Scanner {
        &self.scanner
    }

    pub(crate) fn now(&self) -> i64 {
        (self.clock)()
    }

    pub(crate) fn retention_secs(&self) -> i64 {
        i64::try_from(self.limits.retention.as_secs()).unwrap_or(i64::MAX / 4)
    }

    // ---- ingestion -------------------------------------------------------------------------

    pub async fn ingest(&self, req: IngestRequest) -> Result<Record> {
        let account = req.account.clone();
        let started = std::time::Instant::now();
        let result = self.ingest_inner(req, started).await;
        let labels = Labels::none().account(&account);
        match &result {
            Ok(rec) if rec.state == State::Quarantined => {
                self.observer.incr(Counter::AttachmentsQuarantined, &labels)
            }
            Ok(_) => self.observer.incr(Counter::AttachmentsStored, &labels),
            Err(e) => self.observer.incr(
                Counter::AttachmentRejections,
                &labels.code(&format!("{:?}", e.code())),
            ),
        }
        self.observer
            .observe_since(Histogram::AttachmentIngest, &Labels::none(), started);
        result
    }

    async fn ingest_inner(
        &self,
        req: IngestRequest,
        started: std::time::Instant,
    ) -> Result<Record> {
        let size = req.bytes.len();
        if size == 0 {
            return Err(Error::new(ErrorCode::InvalidInput, "the file is empty"));
        }
        if size > self.limits.max_attachment_bytes {
            return Err(Error::new(
                ErrorCode::AttachmentTooLarge,
                format!(
                    "file is {size} bytes; the limit is {} bytes",
                    self.limits.max_attachment_bytes
                ),
            ));
        }
        let sha256 = sha256_hex(&req.bytes);
        if let Some(expected) = &req.expected_sha256
            && !expected.trim().eq_ignore_ascii_case(&sha256)
        {
            return Err(Error::new(
                ErrorCode::AttachmentChecksumMismatch,
                "the data does not match expected_sha256",
            ));
        }
        let filename = sanitize_filename(&req.filename);
        let assessment = assess(&filename, &req.declared_type, &req.bytes, &self.policy);
        let content_type = assessment
            .detected_mime
            .clone()
            .unwrap_or_else(|| safe_content_type(&req.declared_type));
        let now = self.now();
        let mut rec = Record {
            id: format!("att_{}", random_hex(ID_RANDOM_BYTES)?),
            account: req.account,
            created_by: req.created_by,
            original_filename: req.filename.chars().take(255).collect(),
            filename,
            declared_type: safe_content_type(&req.declared_type),
            detected_type: assessment.detected_mime,
            content_type,
            size: size as u64,
            sha256,
            locator: String::new(),
            source: req.source.as_str().to_owned(),
            source_ref: req.source_ref,
            purpose: req.purpose.map(|p| p.chars().take(200).collect()),
            state: State::Scanning,
            scan_status: "pending".to_owned(),
            av_scanned: false,
            scan_detail: None,
            created_unix: now,
            expires_unix: now + self.retention_secs(),
            used_count: 0,
        };

        let av = if assessment.blocked.is_empty() {
            self.scanner.scan(&req.bytes).await
        } else {
            AvOutcome::NotConfigured
        };
        let mut keep_bytes = true;
        if !assessment.blocked.is_empty() {
            quarantine(&mut rec, &assessment.blocked.join("; "));
            keep_bytes = false;
        } else {
            match av {
                AvOutcome::Infected(sig) => {
                    quarantine(&mut rec, &format!("antivirus: {sig}"));
                    keep_bytes = false;
                }
                AvOutcome::Clean => ready(&mut rec, true, None),
                AvOutcome::NotConfigured => ready(&mut rec, false, None),
                AvOutcome::Unavailable(why) if self.scanner.fail_closed() => {
                    self.observer.incr(
                        Counter::AttachmentScanFailures,
                        &Labels::none().account(&rec.account),
                    );
                    rec.scan_status = "pending".to_owned();
                    rec.scan_detail = Some(format!("scanner unavailable: {why}"));
                }
                AvOutcome::Unavailable(why) => ready(
                    &mut rec,
                    false,
                    Some(format!("scanner unavailable, static policy only: {why}")),
                ),
            }
        }
        if !assessment.notes.is_empty() {
            let notes = assessment.notes.join("; ");
            rec.scan_detail = Some(
                rec.scan_detail
                    .take()
                    .map_or(notes.clone(), |d| format!("{d}; {notes}")),
            );
        }

        if keep_bytes {
            rec.locator = self.store.put(&req.bytes)?;
        }
        if let Err(e) = self.registry.insert(&rec, &self.limits) {
            if !rec.locator.is_empty() {
                let _ = self.store.delete(&rec.locator);
            }
            return Err(e);
        }
        tracing::info!(
            target: "openmail::attachments",
            event = "ingested", attachment = %rec.id, account = %rec.account, source = %rec.source,
            state = rec.state.as_str(), bytes = rec.size, av_scanned = rec.av_scanned,
            elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        );
        Ok(rec)
    }

    /// Runs the same content policy and antivirus as `ingest` on bytes that will not be stored
    /// (parts of a draft or of a message being forwarded). Never reports "clean" for a scan
    /// that did not run: `av_scanned` says whether a signature scan actually happened.
    pub async fn screen(
        &self,
        filename: &str,
        declared_type: &str,
        bytes: &[u8],
    ) -> Result<ScreenReport> {
        let name = sanitize_filename(filename);
        let assessment = assess(&name, declared_type, bytes, &self.policy);
        if !assessment.blocked.is_empty() {
            return Ok(ScreenReport {
                verdict: Verdict::Blocked(assessment.blocked.join("; ")),
                av_scanned: false,
            });
        }
        Ok(match self.scanner.scan(bytes).await {
            AvOutcome::Clean => ScreenReport {
                verdict: Verdict::Clean,
                av_scanned: true,
            },
            AvOutcome::NotConfigured => ScreenReport {
                verdict: Verdict::Clean,
                av_scanned: false,
            },
            AvOutcome::Infected(sig) => ScreenReport {
                verdict: Verdict::Blocked(format!("antivirus: {sig}")),
                av_scanned: true,
            },
            AvOutcome::Unavailable(why) if self.scanner.fail_closed() => ScreenReport {
                verdict: Verdict::Pending(why),
                av_scanned: false,
            },
            AvOutcome::Unavailable(_) => ScreenReport {
                verdict: Verdict::Clean,
                av_scanned: false,
            },
        })
    }

    // ---- lookups ---------------------------------------------------------------------------

    /// Registry row visible to `account`. An id on another account is indistinguishable from a
    /// missing id (no enumeration oracle). Past-deadline rows read as `Expired` immediately.
    pub fn status(&self, account: &str, id: &str) -> Result<Record> {
        let mut rec = self
            .registry
            .get(id)?
            .filter(|r| r.account == account)
            .ok_or_else(not_found)?;
        if matches!(
            rec.state,
            State::Scanning | State::Ready | State::Attached | State::Quarantined
        ) && rec.expires_unix <= self.now()
        {
            rec.state = State::Expired;
        }
        if rec.state == State::Deleted {
            return Err(not_found());
        }
        Ok(rec)
    }

    pub fn list(&self, account: &str) -> Result<Vec<Record>> {
        self.registry.list(account, self.now())
    }

    pub fn usage(&self, account: &str) -> Result<(u64, u64)> {
        self.registry.usage(account)
    }

    /// Re-runs the scan for an attachment stuck in `Scanning` (scanner was down).
    pub async fn rescan(&self, account: &str, id: &str) -> Result<Record> {
        let rec = self.status(account, id)?;
        if rec.state != State::Scanning {
            return Ok(rec);
        }
        let bytes = self.load_verified(&rec)?;
        match self.scanner.scan(&bytes).await {
            AvOutcome::Clean => {
                self.registry
                    .finish_scan(id, State::Ready, "clean", true, None)?;
            }
            AvOutcome::Infected(sig) => {
                self.registry.finish_scan(
                    id,
                    State::Quarantined,
                    "blocked",
                    true,
                    Some(&format!("antivirus: {sig}")),
                )?;
                self.store.delete(&rec.locator)?;
            }
            AvOutcome::NotConfigured => {
                self.registry
                    .finish_scan(id, State::Ready, "passed_policy", false, None)?;
            }
            AvOutcome::Unavailable(why) if self.scanner.fail_closed() => {
                tracing::warn!(target: "openmail::attachments", event = "scan_unavailable", attachment = %id);
                return Err(Error::new(
                    ErrorCode::AttachmentScanPending,
                    format!("scanner unavailable: {why}"),
                ));
            }
            AvOutcome::Unavailable(why) => {
                self.registry.finish_scan(
                    id,
                    State::Ready,
                    "passed_policy",
                    false,
                    Some(&format!("scanner unavailable, static policy only: {why}")),
                )?;
            }
        }
        self.status(account, id)
    }

    pub fn delete(&self, account: &str, id: &str) -> Result<()> {
        self.status(account, id)?;
        if let Some(locator) = self.registry.mark_deleted(id)?
            && !locator.is_empty()
        {
            self.store.delete(&locator)?;
        }
        tracing::info!(target: "openmail::attachments", event = "deleted", attachment = %id, account = %account);
        Ok(())
    }

    pub(crate) fn load_verified(&self, rec: &Record) -> Result<Vec<u8>> {
        let bytes = self
            .store
            .get(&rec.locator, self.limits.max_attachment_bytes)?;
        if sha256_hex(&bytes) != rec.sha256 {
            tracing::error!(target: "openmail::attachments", event = "checksum_mismatch", attachment = %rec.id);
            return Err(Error::new(
                ErrorCode::AttachmentChecksumMismatch,
                "stored attachment no longer matches its checksum",
            ));
        }
        Ok(bytes)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Clean,
    /// Policy or antivirus refused the content.
    Blocked(String),
    /// A scanner is required but did not answer; sending must wait.
    Pending(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScreenReport {
    pub verdict: Verdict,
    pub av_scanned: bool,
}

impl ScreenReport {
    /// One short line for approval screens.
    pub fn note(&self) -> String {
        match (&self.verdict, self.av_scanned) {
            (Verdict::Clean, true) => "clean (policy + antivirus)".to_owned(),
            (Verdict::Clean, false) => "passed static policy; NOT virus-scanned".to_owned(),
            (Verdict::Blocked(why), _) => format!("blocked: {why}"),
            (Verdict::Pending(_), _) => "scan pending".to_owned(),
        }
    }
}

pub(crate) fn not_found() -> Error {
    Error::new(ErrorCode::AttachmentNotFound, "no such attachment")
}

fn quarantine(rec: &mut Record, why: &str) {
    rec.state = State::Quarantined;
    rec.scan_status = "blocked".to_owned();
    rec.av_scanned = false;
    rec.scan_detail = Some(why.chars().take(400).collect());
}

fn ready(rec: &mut Record, av: bool, detail: Option<String>) {
    rec.state = State::Ready;
    rec.scan_status = if av { "clean" } else { "passed_policy" }.to_owned();
    rec.av_scanned = av;
    rec.scan_detail = detail;
}

pub(crate) fn base64url(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}
