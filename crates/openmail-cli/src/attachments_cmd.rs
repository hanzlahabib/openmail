//! `attachments add|list|status|delete|gc|health`: the operator's own tool on the server host.
//!
//! `add` reads a LOCAL file, which is only safe because this command runs as the operator and is
//! not reachable from any MCP tool; agents upload through base64 or a capability link instead.
//! Every file goes through the same service pipeline as other sources (size limits, content
//! policy, optional antivirus, private storage), so the CLI cannot be used to bypass policy.

use std::io::Read;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use clap::Subcommand;
use openmail_attach::{AttachmentService, IngestRequest, Record, Source, rfc3339};
use openmail_core::config::Config;
use serde_json::{Value, json};

use crate::attach_wiring::{AttachSettings, ENV_ENABLED, open_service};
use crate::brief_cmd::{load_config, state_dir};
use crate::cli::AttachmentsArgs;

/// Audit label stored with every attachment this command creates.
const CREATED_BY: &str = "cli";

#[derive(Debug, Subcommand)]
pub enum AttachmentsAction {
    /// Store a local file as an attachment for an account and print its id.
    Add {
        /// Account the attachment belongs to (an id from the config).
        #[arg(long)]
        account: String,
        /// File on this host. Directories are refused.
        file: std::path::PathBuf,
        /// Name recipients will see (default: the file's own name).
        #[arg(long)]
        filename: Option<String>,
        /// Free-text note kept with the record (for your own audit trail).
        #[arg(long)]
        purpose: Option<String>,
    },
    /// List an account's live attachments.
    List {
        #[arg(long)]
        account: String,
    },
    /// Show one attachment's state, scan verdict and expiry.
    Status {
        #[arg(long)]
        account: String,
        /// Attachment id (`att_...`).
        id: String,
    },
    /// Delete an attachment and its stored bytes.
    Delete {
        #[arg(long)]
        account: String,
        id: String,
    },
    /// Expire overdue attachments and upload links and remove orphaned blobs now.
    Gc,
    /// Check that storage is writable and the antivirus (if configured) answers.
    Health,
}

pub fn run(args: AttachmentsArgs) -> Result<()> {
    let settings = AttachSettings::from_env()?;
    if !settings.enabled {
        bail!("attachments are disabled ({ENV_ENABLED}=off)");
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("starting async runtime")?;
    let service = open_service(
        state_dir().as_deref().ok_or_else(|| {
            anyhow!(
                "cannot locate a state directory; set OPENMAIL_STATE_DIR (or HOME / XDG_STATE_HOME)"
            )
        })?,
        &settings,
    )?;
    let json = args.json;
    match args.action {
        AttachmentsAction::Add {
            account,
            file,
            filename,
            purpose,
        } => {
            let config = load_config(&args.config)?;
            check_account(&config, &account)?;
            runtime.block_on(add(&service, &account, &file, filename, purpose, json))
        }
        AttachmentsAction::List { account } => {
            check_account(&load_config(&args.config)?, &account)?;
            list(&service, &account, json)
        }
        AttachmentsAction::Status { account, id } => {
            check_account(&load_config(&args.config)?, &account)?;
            let rec = service.status(&account, &id).map_err(|e| anyhow!("{e}"))?;
            emit(&record_json(&rec), &record_lines(&rec), json);
            Ok(())
        }
        AttachmentsAction::Delete { account, id } => {
            check_account(&load_config(&args.config)?, &account)?;
            service.delete(&account, &id).map_err(|e| anyhow!("{e}"))?;
            emit(&json!({ "deleted": id }), &format!("deleted {id}\n"), json);
            Ok(())
        }
        AttachmentsAction::Gc => {
            let r = service.gc().map_err(|e| anyhow!("{e}"))?;
            let value = json!({ "expired": r.expired, "orphans": r.orphans, "purged": r.purged });
            let text = format!(
                "expired {}, orphaned blobs removed {}, tombstones purged {}\n",
                r.expired, r.orphans, r.purged
            );
            emit(&value, &text, json);
            Ok(())
        }
        AttachmentsAction::Health => runtime.block_on(health(&service, &settings, json)),
    }
}

/// A typo in `--account` would otherwise create an attachment no account can ever use.
fn check_account(config: &Config, account: &str) -> Result<()> {
    if config.accounts.iter().any(|a| a.id.as_str() == account) {
        return Ok(());
    }
    let known: Vec<&str> = config.accounts.iter().map(|a| a.id.as_str()).collect();
    bail!(
        "unknown account `{account}`; configured accounts: {}",
        if known.is_empty() {
            "(none)".to_owned()
        } else {
            known.join(", ")
        }
    )
}

async fn add(
    service: &Arc<AttachmentService>,
    account: &str,
    path: &Path,
    filename: Option<String>,
    purpose: Option<String>,
    json: bool,
) -> Result<()> {
    let max = service.limits().max_attachment_bytes;
    let bytes = read_bounded(path, max)?;
    let filename = filename
        .or_else(|| path.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_default();
    let rec = service
        .ingest(IngestRequest {
            account: account.to_owned(),
            created_by: CREATED_BY.to_owned(),
            filename,
            declared_type: String::new(),
            bytes,
            expected_sha256: None,
            source: Source::Local,
            source_ref: None,
            purpose,
        })
        .await
        .map_err(|e| anyhow!("{e}"))?;
    emit(&record_json(&rec), &record_lines(&rec), json);
    if !rec.state.is_sendable() {
        let why = rec.scan_detail.as_deref().unwrap_or("no reason recorded");
        bail!(
            "attachment {} is {} and cannot be sent: {why}",
            rec.id,
            rec.state.as_str()
        );
    }
    Ok(())
}

/// Reads at most `max` bytes. Checks the size of the opened file before reading it, and caps the
/// read itself so a file that grows (or a special file) cannot exhaust memory.
fn read_bounded(path: &Path, max: usize) -> Result<Vec<u8>> {
    let mut file =
        std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let meta = file
        .metadata()
        .with_context(|| format!("reading {}", path.display()))?;
    if !meta.is_file() {
        bail!("{} is not a regular file", path.display());
    }
    if meta.len() > max as u64 {
        bail!(
            "{} is {} bytes; the limit is {max} bytes",
            path.display(),
            meta.len()
        );
    }
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    (&mut file)
        .take(max as u64 + 1)
        .read_to_end(&mut buf)
        .with_context(|| format!("reading {}", path.display()))?;
    if buf.len() > max {
        bail!(
            "{} grew past the limit of {max} bytes while reading",
            path.display()
        );
    }
    Ok(buf)
}

fn list(service: &AttachmentService, account: &str, json: bool) -> Result<()> {
    let recs = service.list(account).map_err(|e| anyhow!("{e}"))?;
    let value = Value::Array(recs.iter().map(record_json).collect());
    let mut text = String::new();
    for r in &recs {
        text.push_str(&format!(
            "{}  {:<11}  {:>9} B  {}  expires {}\n",
            r.id,
            r.state.as_str(),
            r.size,
            r.filename,
            rfc3339(r.expires_unix)
        ));
    }
    if recs.is_empty() {
        text.push_str("no attachments\n");
    }
    emit(&value, &text, json);
    Ok(())
}

async fn health(service: &AttachmentService, settings: &AttachSettings, json: bool) -> Result<()> {
    service.health().await.map_err(|e| anyhow!("{e}"))?;
    let av = if settings.scanner.is_configured() {
        "reachable"
    } else {
        "not configured (static policy only)"
    };
    emit(
        &json!({ "storage": "ok", "antivirus": av }),
        &format!("storage: ok\nantivirus: {av}\n"),
        json,
    );
    Ok(())
}

fn record_json(r: &Record) -> Value {
    let mut v = json!({
        "attachment_id": r.id,
        "filename": r.filename,
        "content_type": r.content_type,
        "size_bytes": r.size,
        "sha256": r.sha256,
        "status": r.state.as_str(),
        "scan_status": r.scan_status,
        "av_scanned": r.av_scanned,
        "expires_at": rfc3339(r.expires_unix),
    });
    if let (Some(detail), Some(obj)) = (&r.scan_detail, v.as_object_mut()) {
        obj.insert("scan_detail".to_owned(), json!(detail));
    }
    v
}

fn record_lines(r: &Record) -> String {
    let mut s = format!(
        "attachment_id: {}\nfilename: {}\ncontent_type: {}\nsize_bytes: {}\nsha256: {}\nstate: {}\nscan: {} (antivirus {})\n",
        r.id,
        r.filename,
        r.content_type,
        r.size,
        r.sha256,
        r.state.as_str(),
        r.scan_status,
        if r.av_scanned {
            "scanned"
        } else {
            "not scanned"
        },
    );
    if let Some(d) = &r.scan_detail {
        s.push_str(&format!("scan_detail: {d}\n"));
    }
    s.push_str(&format!("expires_at: {}\n", rfc3339(r.expires_unix)));
    s
}

/// The command's output channel; library logging goes through tracing to stderr.
#[allow(clippy::print_stdout)]
fn emit(value: &Value, text: &str, json: bool) {
    if json {
        println!("{value}");
    } else {
        print!("{text}");
    }
}
