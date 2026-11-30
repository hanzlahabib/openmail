use serde::{Deserialize, Serialize};

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Stable, machine-readable error identifiers. Part of the public tool contract:
/// add variants, never rename.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    ConfigInvalid,
    AccountNotFound,
    AccessDenied,
    ReadOnlyAccount,
    SendNotApproved,
    ApprovalInvalid,
    AuthFailed,
    ConnectionFailed,
    Timeout,
    FolderNotFound,
    StaleReference,
    MessageNotFound,
    LimitExceeded,
    RateLimited,
    InvalidInput,
    DeliveryUncertain,
    Unsupported,
    Internal,
    /// The account's credential is not available to the server (unset env var, missing or empty
    /// secret file or keyring entry). Distinct from `AuthFailed`, where the mail server rejected a
    /// credential that was supplied.
    CredentialMissing,
    /// No attachment with this id is visible to the caller. Also the answer for an id that exists
    /// on an account the caller may not use, so ids cannot be probed.
    AttachmentNotFound,
    AttachmentTooLarge,
    /// The attachment has not finished (or could not complete) scanning; sending is blocked.
    AttachmentScanPending,
    AttachmentQuarantined,
    AttachmentExpired,
    AttachmentChecksumMismatch,
    /// The rendered message exceeds the configured or server-advertised size limit.
    MessageTooLarge,
}

/// Errors never carry secrets or message bodies in their `Display` output.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{code:?}: {message}")]
    Coded { code: ErrorCode, message: String },
}

impl Error {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self::Coded {
            code,
            message: message.into(),
        }
    }

    pub fn code(&self) -> ErrorCode {
        match self {
            Self::Coded { code, .. } => *code,
        }
    }
}
