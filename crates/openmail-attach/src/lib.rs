//! Outgoing attachment infrastructure: private storage, a transactional registry, bounded
//! validation and optional antivirus. Messages never carry file contents in tool arguments after
//! the first upload; they reference an opaque `attachment_id` that resolves to immutable bytes.
pub mod filename;
pub mod limits;
pub mod policy;
pub mod registry;
pub mod scan;
pub mod service;
pub mod store;

pub use limits::{AttachmentLimits, estimate_encoded_size};
pub use policy::{ContentPolicy, Rule};
pub use registry::{Record, State, Upload, UploadState};
pub use scan::{ClamAvConfig, ClamTarget, Scanner};
pub use service::{
    AttachmentRef, AttachmentService, ClaimedUpload, GcReport, IngestRequest, Resolved, ScreenReport,
    Source, UploadTicket, Verdict, rfc3339, safe_content_type,
};
pub use store::{BlobStore, LocalStore};
