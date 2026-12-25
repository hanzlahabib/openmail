//! Turns sending on for `serve`: SMTP client, approval verifier, pending-approval queue and the
//! owner's approval mode. Skipped entirely when no account can send, so a read-only deployment
//! never builds any of it.
//!
//! The mode is chosen ONLY here, from the operator's environment (`OPENMAIL_SEND_APPROVAL`:
//! `owner_only` (default), `rules`, `delegated`; `OPENMAIL_SEND_DELEGATED_DAILY_LIMIT`). No MCP tool
//! can read-write it, so an agent cannot widen its own sending rights.

use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use openmail_core::config::Config;
use openmail_imap::ImapBackend;
use openmail_mcp::{OpenMailServer, SmtpOutgoing};
use openmail_security::send_policy::DEFAULT_DELEGATED_DAILY_LIMIT;
use openmail_security::{
    ApprovalMode, ApprovalVerifier, EnvKeyringSecretSource, PendingApprovals, PolicyConsumer,
    SendPolicyStore, SqliteApprovalStore, SystemClock,
};
use openmail_smtp::{SmtpClient, SmtpLimits, SmtpOptions, SqliteOutbox};

use crate::attach_wiring::AttachSettings;
use crate::brief_cmd::BriefsPaths;

pub const ENV_MODE: &str = "OPENMAIL_SEND_APPROVAL";
pub const ENV_DELEGATED_LIMIT: &str = "OPENMAIL_SEND_DELEGATED_DAILY_LIMIT";
/// Upper bound accepted for the delegated daily cap (recipients per account per day).
const MAX_DELEGATED_DAILY_LIMIT: u32 = 500;

/// SMTP limits that agree with the attachment settings, so a file the server accepted for sending
/// is not refused later. The encoded size is the binding ceiling (always larger than the raw
/// total) and follows the operator's value both ways. The raw caps are only ever raised: tighter
/// ones are already enforced by the attachment layer, which also covers forwarded files.
pub fn smtp_limits(settings: &AttachSettings) -> SmtpLimits {
    let defaults = SmtpLimits::default();
    if !settings.enabled {
        return defaults;
    }
    let l = &settings.limits;
    SmtpLimits {
        max_attachment_bytes: defaults.max_attachment_bytes.max(l.max_attachment_bytes),
        max_total_bytes: defaults.max_total_bytes.max(l.max_encoded_message_bytes),
        max_encoded_bytes: l.max_encoded_message_bytes,
        ..defaults
    }
}

fn can_send(config: &Config) -> bool {
    config
        .accounts
        .iter()
        .any(|a| !a.read_only && a.permissions.send && a.smtp.is_some())
}

pub fn attach(
    server: OpenMailServer<ImapBackend>,
    config: &Config,
    paths: &BriefsPaths,
    limits: SmtpLimits,
) -> Result<OpenMailServer<ImapBackend>> {
    if !can_send(config) {
        return Ok(server);
    }
    let Some(dir) = paths.state_dir.as_ref() else {
        tracing::warn!("sending disabled: no state directory (set OPENMAIL_STATE_DIR)");
        return Ok(server);
    };
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Standing rules and counters live here: nobody but the service user may write them.
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("securing {}", dir.display()))?;
    }
    let mode = ApprovalMode::parse(&std::env::var(ENV_MODE).unwrap_or_default())
        .map_err(|e| anyhow!("{ENV_MODE}: {e}"))?;
    let limit = match std::env::var(ENV_DELEGATED_LIMIT) {
        Ok(v) => v
            .trim()
            .parse::<u32>()
            .map_err(|_| anyhow!("{ENV_DELEGATED_LIMIT} must be a number"))?,
        Err(_) => DEFAULT_DELEGATED_DAILY_LIMIT,
    };
    // A typo such as 25000 would silently remove the one limit delegated mode has.
    if mode == ApprovalMode::Delegated && !(1..=MAX_DELEGATED_DAILY_LIMIT).contains(&limit) {
        bail!("{ENV_DELEGATED_LIMIT} must be between 1 and {MAX_DELEGATED_DAILY_LIMIT}");
    }
    tracing::info!(
        mode = mode.as_str(),
        daily_limit = limit,
        "send approval policy"
    );
    let approvals_db = dir.join("approvals.db");
    let store = Arc::new(SqliteApprovalStore::open(&approvals_db).map_err(|e| anyhow!("{e}"))?);
    let verifier = ApprovalVerifier::new(store, SystemClock::new());
    let policy =
        Arc::new(SendPolicyStore::open(&dir.join("send-policy.db")).map_err(|e| anyhow!("{e}"))?);
    let consumer = PolicyConsumer::new(mode, policy, verifier, SystemClock::new(), limit);
    let pending =
        PendingApprovals::open(&approvals_db, SystemClock::new()).map_err(|e| anyhow!("{e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(
            dir.join("send-policy.db"),
            std::fs::Permissions::from_mode(0o600),
        );
    }
    let outbox = SqliteOutbox::open(&dir.join("outbox.db")).map_err(|e| anyhow!("{e}"))?;
    let smtp = SmtpClient::new(
        outbox,
        EnvKeyringSecretSource::new(),
        SmtpOptions {
            limits,
            ..SmtpOptions::default()
        },
    );
    tracing::info!(mode = mode.as_str(), "sending enabled");
    Ok(server.with_outgoing(Arc::new(SmtpOutgoing::new(smtp, consumer, pending))))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::attach_wiring::{
        ENV_ENABLED, ENV_MAX_BYTES, ENV_MAX_ENCODED_BYTES, ENV_MAX_TOTAL_BYTES,
    };

    const MIB: usize = 1024 * 1024;

    fn limits(pairs: &[(&str, usize)], enabled: &str) -> SmtpLimits {
        let settings = AttachSettings::from_lookup(&|k| {
            if k == ENV_ENABLED {
                return Some(enabled.to_owned());
            }
            pairs
                .iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| v.to_string())
        })
        .unwrap();
        smtp_limits(&settings)
    }

    #[test]
    fn default_settings_keep_the_default_smtp_limits() {
        assert_eq!(limits(&[], "on"), SmtpLimits::default());
    }

    #[test]
    fn raised_attachment_limits_reach_smtp() {
        let l = limits(
            &[
                (ENV_MAX_BYTES, 30 * MIB),
                (ENV_MAX_TOTAL_BYTES, 35 * MIB),
                (ENV_MAX_ENCODED_BYTES, 50 * MIB),
            ],
            "on",
        );
        assert_eq!(l.max_attachment_bytes, 30 * MIB);
        assert!(l.max_total_bytes >= 35 * MIB);
        assert_eq!(l.max_encoded_bytes, 50 * MIB);
    }

    #[test]
    fn lowering_tightens_the_encoded_ceiling_only() {
        let l = limits(
            &[(ENV_MAX_BYTES, MIB), (ENV_MAX_ENCODED_BYTES, 8 * MIB)],
            "on",
        );
        let defaults = SmtpLimits::default();
        assert_eq!(l.max_encoded_bytes, 8 * MIB);
        assert_eq!(l.max_attachment_bytes, defaults.max_attachment_bytes);
        assert_eq!(l.max_total_bytes, defaults.max_total_bytes);
    }

    #[test]
    fn disabled_attachments_leave_smtp_untouched() {
        let l = limits(&[(ENV_MAX_ENCODED_BYTES, 8 * MIB)], "off");
        assert_eq!(l, SmtpLimits::default());
    }
}
