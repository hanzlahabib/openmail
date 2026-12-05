//! Outgoing attachment infrastructure: private storage, a transactional registry, bounded
//! validation and optional antivirus. Messages never carry file contents in tool arguments after
//! the first upload; they reference an opaque `attachment_id` that resolves to immutable bytes.
mod compose;
pub mod filename;
pub mod limits;
pub mod policy;
pub mod registry;
pub mod scan;
pub mod service;
pub mod store;
pub mod uploads;

pub use limits::{AttachmentLimits, estimate_encoded_size};
pub use policy::{ContentPolicy, Rule};
pub use registry::{Record, State, Upload, UploadState};
pub use scan::{ClamAvConfig, ClamTarget, Scanner};
pub use service::{
    AttachmentRef, AttachmentService, IngestRequest, Resolved, ScreenReport, Source, Verdict,
    rfc3339, safe_content_type,
};
pub use store::{BlobStore, LocalStore};
pub use uploads::{ClaimedUpload, GcReport, UploadTicket};
