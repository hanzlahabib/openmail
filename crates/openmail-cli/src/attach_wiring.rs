//! Turns outgoing attachments on for `serve` and the `attachments` command: one place that reads
//! the operator's environment, builds the [`AttachmentService`] under `<state_dir>/attachments`
//! and hands it to the MCP server. Like sending, the policy is chosen ONLY here: no MCP tool can
//! widen limits, switch the content policy or point the scanner somewhere else.
//!
//! Environment (all optional; a malformed value is a startup error naming the variable):
//! `OPENMAIL_ATTACHMENTS=off` disables the feature; `OPENMAIL_ATTACH_MAX_BYTES`,
//! `_MAX_COUNT`, `_MAX_TOTAL_BYTES`, `_MAX_ENCODED_BYTES`, `_RETENTION_HOURS`,
//! `_UPLOAD_TTL_MINUTES`, `_ACCOUNT_QUOTA_BYTES` tune limits; `OPENMAIL_ATTACH_CLAMD`
//! (`tcp://host:port` or `unix:/path`) and `_CLAMD_FAIL_OPEN` configure ClamAV;
//! `OPENMAIL_ATTACH_ALLOW_{EXECUTABLES,SCRIPTS,OFFICE_MACROS,SUSPICIOUS_PDF,ENCRYPTED_ARCHIVES}`
//! and `OPENMAIL_ATTACH_BLOCK_UNKNOWN_TYPES` adjust the content policy;
//! `OPENMAIL_ATTACH_PUBLIC_URL` is the https origin used to build upload links.

use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use openmail_attach::{
    AttachmentLimits, AttachmentService, ClamAvConfig, ClamTarget, ContentPolicy, Rule, Scanner,
};
use openmail_core::config::Config;
use openmail_imap::ImapBackend;
use openmail_mcp::OpenMailServer;
use openmail_smtp::request::MAX_ATTACHMENTS_PER_MESSAGE;
use tokio::task::JoinHandle;
use url::{Host, Url};

use crate::brief_cmd::BriefsPaths;
use crate::doctor::Check;

pub const ENV_ENABLED: &str = "OPENMAIL_ATTACHMENTS";
pub const ENV_MAX_BYTES: &str = "OPENMAIL_ATTACH_MAX_BYTES";
pub const ENV_MAX_COUNT: &str = "OPENMAIL_ATTACH_MAX_COUNT";
pub const ENV_MAX_TOTAL_BYTES: &str = "OPENMAIL_ATTACH_MAX_TOTAL_BYTES";
pub const ENV_MAX_ENCODED_BYTES: &str = "OPENMAIL_ATTACH_MAX_ENCODED_BYTES";
pub const ENV_RETENTION_HOURS: &str = "OPENMAIL_ATTACH_RETENTION_HOURS";
pub const ENV_UPLOAD_TTL_MINUTES: &str = "OPENMAIL_ATTACH_UPLOAD_TTL_MINUTES";
pub const ENV_ACCOUNT_QUOTA_BYTES: &str = "OPENMAIL_ATTACH_ACCOUNT_QUOTA_BYTES";
pub const ENV_CLAMD: &str = "OPENMAIL_ATTACH_CLAMD";
pub const ENV_CLAMD_FAIL_OPEN: &str = "OPENMAIL_ATTACH_CLAMD_FAIL_OPEN";
pub const ENV_ALLOW_EXECUTABLES: &str = "OPENMAIL_ATTACH_ALLOW_EXECUTABLES";
pub const ENV_ALLOW_SCRIPTS: &str = "OPENMAIL_ATTACH_ALLOW_SCRIPTS";
pub const ENV_ALLOW_OFFICE_MACROS: &str = "OPENMAIL_ATTACH_ALLOW_OFFICE_MACROS";
pub const ENV_ALLOW_SUSPICIOUS_PDF: &str = "OPENMAIL_ATTACH_ALLOW_SUSPICIOUS_PDF";
pub const ENV_ALLOW_ENCRYPTED_ARCHIVES: &str = "OPENMAIL_ATTACH_ALLOW_ENCRYPTED_ARCHIVES";
pub const ENV_BLOCK_UNKNOWN_TYPES: &str = "OPENMAIL_ATTACH_BLOCK_UNKNOWN_TYPES";
pub const ENV_PUBLIC_URL: &str = "OPENMAIL_ATTACH_PUBLIC_URL";

/// Directory under the state dir that holds `registry.db` and `blobs/`.
const ATTACH_SUBDIR: &str = "attachments";
/// Each in-flight upload buffers a whole file in memory, up to `max_concurrent_uploads` at once;
/// a mistyped `OPENMAIL_ATTACH_MAX_BYTES=10000000000` would otherwise be an easy memory DoS.
const MAX_ALLOWED_ATTACHMENT_BYTES: usize = 100 * 1024 * 1024;
/// A clamd INSTREAM scan of a file at the size cap finishes well within this on a healthy daemon;
/// beyond it the scan is reported unavailable (fail-closed by default) instead of hanging uploads.
const CLAMD_TIMEOUT: Duration = Duration::from_secs(30);
/// Expired rows and orphaned blobs only accumulate slowly; this keeps disk use bounded without
/// making every request pay for cleanup.
const GC_INTERVAL: Duration = Duration::from_secs(10 * 60);
const SECS_PER_HOUR: u64 = 3600;
const SECS_PER_MINUTE: u64 = 60;
/// Keeps a pasted value that is not a number out of error messages at a sane length.
const MAX_ECHOED_VALUE_LEN: usize = 60;

/// Effective attachment configuration, resolved once from the environment.
#[derive(Debug, Clone)]
pub struct AttachSettings {
    /// `false` only when `OPENMAIL_ATTACHMENTS=off`.
    pub enabled: bool,
    pub limits: AttachmentLimits,
    pub policy: ContentPolicy,
    pub scanner: Scanner,
    /// Validated origin (`https://host[:port]`, no path) for upload links.
    pub public_url: Option<String>,
}

/// What `serve` keeps from a successful wiring.
#[derive(Debug)]
pub struct Wired {
    pub service: Arc<AttachmentService>,
    /// Origin to advertise for upload links, when configured.
    pub public_url: Option<String>,
}

type Lookup<'a> = &'a dyn Fn(&str) -> Option<String>;

impl AttachSettings {
    pub fn from_env() -> Result<Self> {
        Self::from_lookup(&|k| std::env::var(k).ok())
    }

    /// Reads settings through `get`, so tests need not mutate the process environment. An empty
    /// value counts as unset (compose files often define blanks).
    pub fn from_lookup(get: Lookup<'_>) -> Result<Self> {
        let get = |k: &str| {
            get(k)
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };
        let enabled = match get(ENV_ENABLED).as_deref() {
            None | Some("on") => true,
            Some("off") => false,
            Some(_) => bail!("{ENV_ENABLED} must be `on` or `off`"),
        };
        let mut limits = AttachmentLimits::default();
        if let Some(v) = number::<usize>(&get, ENV_MAX_BYTES)? {
            if v > MAX_ALLOWED_ATTACHMENT_BYTES {
                bail!(
                    "{ENV_MAX_BYTES} must be at most {MAX_ALLOWED_ATTACHMENT_BYTES} (uploads are buffered in memory)"
                );
            }
            limits.max_attachment_bytes = v;
        }
        if let Some(v) = number(&get, ENV_MAX_COUNT)? {
            if v > MAX_ATTACHMENTS_PER_MESSAGE {
                bail!("{ENV_MAX_COUNT} must be at most {MAX_ATTACHMENTS_PER_MESSAGE}");
            }
            limits.max_attachments_per_message = v;
        }
        if let Some(v) = number(&get, ENV_MAX_TOTAL_BYTES)? {
            limits.max_total_raw_bytes = v;
        }
        if let Some(v) = number(&get, ENV_MAX_ENCODED_BYTES)? {
            limits.max_encoded_message_bytes = v;
        }
        if let Some(h) = number::<u64>(&get, ENV_RETENTION_HOURS)? {
            limits.retention = Duration::from_secs(h.saturating_mul(SECS_PER_HOUR));
        }
        if let Some(m) = number::<u64>(&get, ENV_UPLOAD_TTL_MINUTES)? {
            limits.upload_ttl = Duration::from_secs(m.saturating_mul(SECS_PER_MINUTE));
        }
        if let Some(v) = number(&get, ENV_ACCOUNT_QUOTA_BYTES)? {
            limits.account_quota_bytes = v;
        }
        if limits.max_attachment_bytes > limits.max_total_raw_bytes {
            bail!(
                "{ENV_MAX_BYTES} must not exceed {ENV_MAX_TOTAL_BYTES}: a single maximum-size file could never be sent"
            );
        }
        Ok(Self {
            enabled,
            limits,
            policy: policy(&get)?,
            scanner: scanner(&get)?,
            public_url: get(ENV_PUBLIC_URL)
                .map(|u| parse_public_url(&u))
                .transpose()?,
        })
    }

    /// One line for the startup log: effective limits and AV state. No secrets.
    pub fn summary(&self) -> String {
        let l = &self.limits;
        let av = match &self.scanner {
            Scanner::BuiltinOnly => "not configured (static policy only)".to_owned(),
            Scanner::ClamAv(c) => format!(
                "clamav, {}",
                if c.fail_closed {
                    "fail-closed"
                } else {
                    "fail-open"
                }
            ),
        };
        format!(
            "max_file_bytes={} max_files={} max_total_bytes={} max_encoded_bytes={} retention_h={} upload_ttl_min={} account_quota_bytes={} av={av} upload_links={}",
            l.max_attachment_bytes,
            l.max_attachments_per_message,
            l.max_total_raw_bytes,
            l.max_encoded_message_bytes,
            l.retention.as_secs() / SECS_PER_HOUR,
            l.upload_ttl.as_secs() / SECS_PER_MINUTE,
            l.account_quota_bytes,
            if self.public_url.is_some() {
                "enabled"
            } else {
                "disabled"
            },
        )
    }
}

fn echoed(v: &str) -> String {
    v.chars().take(MAX_ECHOED_VALUE_LEN).collect()
}

/// Strictly positive whole number; zero would silently disable the limit it configures.
fn number<T>(get: &dyn Fn(&str) -> Option<String>, name: &str) -> Result<Option<T>>
where
    T: FromStr + Default + PartialEq,
{
    let Some(raw) = get(name) else {
        return Ok(None);
    };
    match raw.parse::<T>() {
        Ok(v) if v != T::default() => Ok(Some(v)),
        _ => Err(anyhow!(
            "{name} must be a positive whole number, got `{}`",
            echoed(&raw)
        )),
    }
}

fn flag(get: &dyn Fn(&str) -> Option<String>, name: &str) -> Result<bool> {
    match get(name).map(|v| v.to_ascii_lowercase()).as_deref() {
        None | Some("0" | "false") => Ok(false),
        Some("1" | "true") => Ok(true),
        Some(other) => Err(anyhow!("{name} must be 1 or 0, got `{}`", echoed(other))),
    }
}

fn policy(get: &dyn Fn(&str) -> Option<String>) -> Result<ContentPolicy> {
    let defaults = ContentPolicy::default();
    Ok(ContentPolicy {
        executables: if flag(get, ENV_ALLOW_EXECUTABLES)? {
            Rule::Allow
        } else {
            defaults.executables
        },
        scripts: if flag(get, ENV_ALLOW_SCRIPTS)? {
            Rule::Allow
        } else {
            defaults.scripts
        },
        office_macros: if flag(get, ENV_ALLOW_OFFICE_MACROS)? {
            Rule::Allow
        } else {
            defaults.office_macros
        },
        suspicious_pdf: if flag(get, ENV_ALLOW_SUSPICIOUS_PDF)? {
            Rule::Allow
        } else {
            defaults.suspicious_pdf
        },
        password_protected_archives: if flag(get, ENV_ALLOW_ENCRYPTED_ARCHIVES)? {
            Rule::Allow
        } else {
            defaults.password_protected_archives
        },
        unknown_types: if flag(get, ENV_BLOCK_UNKNOWN_TYPES)? {
            Rule::Block
        } else {
            defaults.unknown_types
        },
    })
}

fn scanner(get: &dyn Fn(&str) -> Option<String>) -> Result<Scanner> {
    let fail_open = flag(get, ENV_CLAMD_FAIL_OPEN)?;
    let Some(raw) = get(ENV_CLAMD) else {
        if fail_open {
            bail!("{ENV_CLAMD_FAIL_OPEN} is set but {ENV_CLAMD} is not");
        }
        return Ok(Scanner::BuiltinOnly);
    };
    Ok(Scanner::ClamAv(ClamAvConfig {
        target: parse_clamd(&raw)?,
        timeout: CLAMD_TIMEOUT,
        fail_closed: !fail_open,
    }))
}

fn parse_clamd(raw: &str) -> Result<ClamTarget> {
    let bad = || {
        anyhow!(
            "{ENV_CLAMD} must be `tcp://host:port` or `unix:/absolute/path`, got `{}`",
            echoed(raw)
        )
    };
    if let Some(addr) = raw.strip_prefix("tcp://") {
        let (host, port) = addr.rsplit_once(':').ok_or_else(bad)?;
        if host.is_empty() || port.parse::<u16>().is_err() {
            return Err(bad());
        }
        return Ok(ClamTarget::Tcp(addr.to_owned()));
    }
    if let Some(path) = raw.strip_prefix("unix:") {
        #[cfg(unix)]
        if Path::new(path).is_absolute() {
            return Ok(ClamTarget::Unix(PathBuf::from(path)));
        }
        #[cfg(not(unix))]
        let _ = path;
    }
    Err(bad())
}

/// https origin only (http only for loopback, so local development works). Anything with a path,
/// query, fragment or credentials is rejected: the route path is appended by the MCP layer.
fn parse_public_url(raw: &str) -> Result<String> {
    let bad = |why: &str| anyhow!("{ENV_PUBLIC_URL} {why}, got `{}`", echoed(raw));
    let url = Url::parse(raw)
        .map_err(|_| bad("must be an absolute URL such as https://mail.example.com"))?;
    let loopback = match url.host() {
        Some(Host::Ipv4(a)) => a.is_loopback(),
        Some(Host::Ipv6(a)) => a.is_loopback(),
        Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        None => return Err(bad("needs a host")),
    };
    match url.scheme() {
        "https" => {}
        "http" if loopback => {}
        _ => return Err(bad("must be https (http is only allowed for localhost)")),
    }
    if !matches!(url.path(), "" | "/")
        || url.query().is_some()
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(bad(
            "must be an origin only (no path, query, fragment or credentials)",
        ));
    }
    Ok(url.origin().ascii_serialization())
}

pub fn attachments_dir(state_dir: &Path) -> PathBuf {
    state_dir.join(ATTACH_SUBDIR)
}

pub fn open_service(state_dir: &Path, settings: &AttachSettings) -> Result<Arc<AttachmentService>> {
    let dir = attachments_dir(state_dir);
    let service = AttachmentService::open(
        &dir,
        settings.limits.clone(),
        settings.policy.clone(),
        settings.scanner.clone(),
    )
    .map_err(|e| anyhow!("{e}"))
    .with_context(|| format!("opening attachment storage {}", dir.display()))?;
    Ok(Arc::new(service))
}

fn allows_composing(config: &Config) -> bool {
    config
        .accounts
        .iter()
        .any(|a| !a.read_only && (a.permissions.drafts || a.permissions.send))
}

/// Enables attachments on `server` when configured and useful. `advertise_upload_links` is false
/// in stdio mode, where no HTTP route exists, so the upload tool answers UNSUPPORTED there.
pub fn attach(
    server: OpenMailServer<ImapBackend>,
    config: &Config,
    paths: &BriefsPaths,
    settings: &AttachSettings,
    advertise_upload_links: bool,
) -> Result<(OpenMailServer<ImapBackend>, Option<Wired>)> {
    if !settings.enabled {
        tracing::info!("attachments disabled ({ENV_ENABLED}=off)");
        return Ok((server, None));
    }
    if !allows_composing(config) {
        return Ok((server, None));
    }
    let Some(state_dir) = paths.state_dir.as_ref() else {
        tracing::warn!("attachments disabled: no state directory (set OPENMAIL_STATE_DIR)");
        return Ok((server, None));
    };
    let service = open_service(state_dir, settings)?;
    tracing::info!("attachments enabled: {}", settings.summary());
    let upload_base = settings
        .public_url
        .clone()
        .filter(|_| advertise_upload_links);
    let server = server.with_attachments(Arc::clone(&service), upload_base.clone());
    Ok((
        server,
        Some(Wired {
            service,
            public_url: upload_base,
        }),
    ))
}

/// Periodic cleanup of expired attachments, upload sessions and orphaned blobs. The caller aborts
/// the returned handle on shutdown.
pub fn spawn_gc(service: Arc<AttachmentService>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(GC_INTERVAL);
        loop {
            tick.tick().await;
            let svc = Arc::clone(&service);
            // SQLite and file deletes are blocking calls.
            match tokio::task::spawn_blocking(move || svc.gc()).await {
                Ok(Ok(report)) => tracing::debug!(?report, "attachment gc finished"),
                Ok(Err(e)) => tracing::warn!(error = %e, "attachment gc failed"),
                Err(e) => tracing::warn!(error = %e, "attachment gc task failed"),
            }
        }
    })
}

/// `doctor` line: storage writable, scanner reachable or explicitly absent.
pub async fn doctor_check(state_dir: Option<&Path>) -> Check {
    const NAME: &str = "attachments";
    let settings = match AttachSettings::from_env() {
        Ok(s) => s,
        Err(e) => {
            return Check::fail(
                NAME,
                format!("{e}"),
                "fix the environment variable named above",
            );
        }
    };
    if !settings.enabled {
        return Check::ok(NAME, format!("disabled ({ENV_ENABLED}=off)"));
    }
    let Some(dir) = state_dir else {
        return Check::warn(
            NAME,
            "no state directory, attachments unavailable",
            "set OPENMAIL_STATE_DIR",
        );
    };
    let service = match open_service(dir, &settings) {
        Ok(s) => s,
        Err(e) => {
            return Check::fail(
                NAME,
                format!("{e:#}"),
                "check permissions on the state directory",
            );
        }
    };
    if let Err(e) = service.health().await {
        if let Err(av) = service.scanner().health().await {
            let hint = format!("check that clamd is running and {ENV_CLAMD} points at it");
            return if service.scanner().fail_closed() {
                Check::fail(
                    NAME,
                    format!("antivirus unreachable, new attachments will stay unsendable: {av}"),
                    hint,
                )
            } else {
                Check::warn(
                    NAME,
                    format!("antivirus unreachable, falling back to static policy only: {av}"),
                    hint,
                )
            };
        }
        return Check::fail(
            NAME,
            format!("storage not usable: {e}"),
            "check permissions and free space of the state directory",
        );
    }
    let av = if service.scanner().is_configured() {
        "antivirus reachable"
    } else {
        "antivirus not configured (static policy only)"
    };
    Check::ok(
        NAME,
        format!(
            "storage writable at {}; {av}",
            attachments_dir(dir).display()
        ),
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn settings(pairs: &[(&str, &str)]) -> Result<AttachSettings> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        AttachSettings::from_lookup(&|k| map.get(k).cloned())
    }

    fn err(pairs: &[(&str, &str)]) -> String {
        format!("{:#}", settings(pairs).unwrap_err())
    }

    #[test]
    fn defaults_apply_when_nothing_is_set() {
        let s = settings(&[]).unwrap();
        assert!(s.enabled && s.public_url.is_none());
        assert_eq!(s.limits, AttachmentLimits::default());
        assert_eq!(s.policy, ContentPolicy::default());
        assert!(!s.scanner.is_configured());
    }

    #[test]
    fn limits_and_policy_switches_map_onto_the_service_types() {
        let s = settings(&[
            (ENV_MAX_BYTES, "2048"),
            (ENV_MAX_TOTAL_BYTES, "4096"),
            (ENV_RETENTION_HOURS, "2"),
            (ENV_UPLOAD_TTL_MINUTES, "5"),
            (ENV_ALLOW_SCRIPTS, "1"),
            (ENV_BLOCK_UNKNOWN_TYPES, "true"),
            (ENV_CLAMD, "tcp://127.0.0.1:3310"),
            (ENV_CLAMD_FAIL_OPEN, "1"),
        ])
        .unwrap();
        assert_eq!(s.limits.max_attachment_bytes, 2048);
        assert_eq!(s.limits.retention, Duration::from_secs(7200));
        assert_eq!(s.limits.upload_ttl, Duration::from_secs(300));
        assert_eq!(s.policy.scripts, Rule::Allow);
        assert_eq!(s.policy.executables, Rule::Block);
        assert_eq!(s.policy.unknown_types, Rule::Block);
        assert!(s.scanner.is_configured() && !s.scanner.fail_closed());
    }

    #[test]
    fn bad_values_name_the_variable() {
        for (pairs, var) in [
            (vec![(ENV_MAX_BYTES, "ten")], ENV_MAX_BYTES),
            (vec![(ENV_MAX_COUNT, "0")], ENV_MAX_COUNT),
            (vec![(ENV_MAX_COUNT, "26")], ENV_MAX_COUNT),
            (vec![(ENV_RETENTION_HOURS, "-1")], ENV_RETENTION_HOURS),
            (vec![(ENV_ALLOW_EXECUTABLES, "yes")], ENV_ALLOW_EXECUTABLES),
            (vec![(ENV_CLAMD, "localhost:3310")], ENV_CLAMD),
            (vec![(ENV_CLAMD, "tcp://host")], ENV_CLAMD),
            (vec![(ENV_ENABLED, "maybe")], ENV_ENABLED),
            (vec![(ENV_MAX_BYTES, "999999999999")], ENV_MAX_BYTES),
            (
                vec![(ENV_MAX_BYTES, "20000000"), (ENV_MAX_TOTAL_BYTES, "1000")],
                ENV_MAX_BYTES,
            ),
            (vec![(ENV_CLAMD_FAIL_OPEN, "1")], ENV_CLAMD_FAIL_OPEN),
        ] {
            let msg = err(&pairs);
            assert!(msg.contains(var), "{var}: {msg}");
        }
    }

    #[test]
    fn public_url_must_be_a_secure_origin() {
        assert_eq!(
            settings(&[(ENV_PUBLIC_URL, "https://mail.example.com/")])
                .unwrap()
                .public_url
                .as_deref(),
            Some("https://mail.example.com")
        );
        assert_eq!(
            settings(&[(ENV_PUBLIC_URL, "http://127.0.0.1:8080")])
                .unwrap()
                .public_url
                .as_deref(),
            Some("http://127.0.0.1:8080")
        );
        for bad in [
            "http://mail.example.com",
            "https://mail.example.com/mcp",
            "https://u:p@mail.example.com",
            "https://mail.example.com/?a=1",
            "ftp://x",
            "mail.example.com",
        ] {
            assert!(
                err(&[(ENV_PUBLIC_URL, bad)]).contains(ENV_PUBLIC_URL),
                "{bad}"
            );
        }
    }

    #[test]
    fn summary_mentions_av_state_and_no_secrets() {
        let s = settings(&[(ENV_CLAMD, "tcp://clam.internal:3310")])
            .unwrap()
            .summary();
        assert!(s.contains("clamav, fail-closed") && !s.contains("clam.internal"));
    }

    #[tokio::test]
    async fn doctor_reports_writable_storage_and_absent_scanner() {
        let dir = tempfile::tempdir().unwrap();
        let check = doctor_check(Some(dir.path())).await;
        assert_eq!(check.status, crate::doctor::Status::Ok, "{}", check.message);
        assert!(
            check
                .message
                .contains("not configured (static policy only)")
        );
        assert_eq!(doctor_check(None).await.status, crate::doctor::Status::Warn);
    }
}
