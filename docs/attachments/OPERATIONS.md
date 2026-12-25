# Operating attachments

## Enabling

Attachments turn on when the server has a state directory (`OPENMAIL_STATE_DIR`) and at least one
account allows drafts or send. `OPENMAIL_ATTACHMENTS=off` disables them (the seven tools then
answer `UNSUPPORTED`). Nothing changes for deployments that never send attachments.

Files created under `<state_dir>/attachments/`: `registry.db` (+ WAL), `blobs/<xx>/<32 hex>`.
Directories `0700`, files `0600`; run the service as its own unprivileged user (never root).

## Configuration (environment; all optional)

`scan.status` values: `clean` (an antivirus engine inspected it), `passed_policy` (static policy only), `blocked`, `pending`.

A bad value is a startup error that names the variable. Empty means unset.

| Variable | Default | Meaning |
|---|---|---|
| `OPENMAIL_ATTACH_MAX_BYTES` | 10485760 | largest single file |
| `OPENMAIL_ATTACH_MAX_COUNT` | 10 | files per message (hard ceiling 25) |
| `OPENMAIL_ATTACH_MAX_TOTAL_BYTES` | 15728640 | raw bytes per message |
| `OPENMAIL_ATTACH_MAX_ENCODED_BYTES` | 26214400 | estimated encoded message |
| `OPENMAIL_ATTACH_RETENTION_HOURS` | 24 | life after last use |
| `OPENMAIL_ATTACH_UPLOAD_TTL_MINUTES` | 15 | upload link life |
| `OPENMAIL_ATTACH_ACCOUNT_QUOTA_BYTES` | 209715200 | per-account storage |
| `OPENMAIL_ATTACH_PUBLIC_URL` | unset | public https origin → enables upload links and the route |
| `OPENMAIL_ATTACH_CLAMD` | unset | `tcp://host:3310` or `unix:/run/clamav/clamd.ctl` → antivirus |
| `OPENMAIL_ATTACH_CLAMD_FAIL_OPEN` | 0 | 1 = if clamd fails, continue with static policy only (recorded as not scanned) |
| `OPENMAIL_ATTACH_ALLOW_EXECUTABLES` / `_SCRIPTS` / `_OFFICE_MACROS` / `_SUSPICIOUS_PDF` / `_ENCRYPTED_ARCHIVES` | 0 | 1 allows that class |
| `OPENMAIL_ATTACH_BLOCK_UNKNOWN_TYPES` | 0 | 1 blocks files whose type cannot be identified (plain text/CSV are still fine) |

These limits also reach the SMTP client and the draft builder: `OPENMAIL_ATTACH_MAX_ENCODED_BYTES` is
the ceiling checked on the exact rendered bytes, before an owner approval is requested or consumed. If
you raise `_MAX_BYTES` or `_MAX_TOTAL_BYTES`, raise it too (base64 adds about 37 %), and check your
provider's real limit. Messages over 32 MiB encoded cannot be read back from IMAP, so a saved draft
that large cannot be edited or sent through OpenMail.

### Scanning: the production default

* Static policy always runs: executables, scripts, password-protected zip, Office macros (`.docm`,
  `vbaProject.bin`, legacy OLE `_VBA_PROJECT`), PDFs with `/JavaScript` `/JS` `/Launch`, zip bombs
  (declared ratio/size), path-traversal names, extension-versus-content spoofing, empty files. Archives
  are inspected only through the zip central directory — nothing is decompressed or executed.
* With `OPENMAIL_ATTACH_CLAMD` set the default is **fail-closed**: if clamd cannot answer, the file
  stays `SCANNING` and cannot be sent until `mail_get_attachment_status` (or `attachments status`)
  gets a clean verdict. `…_FAIL_OPEN=1` trades that for availability and records `av_scanned=false`.
* With **no** clamd the system never says "virus-scanned": approval screens print `passed static
  policy; NOT virus-scanned`. If attachments can originate from outside senders (reuse of received
  files, forwards), run ClamAV. A minimal `clamd` (`TCPSocket 3310`, `TCPAddr 127.0.0.1`,
  `StreamMaxLength 25M`) is enough; ClamAV is not bundled.

## Health, metrics, logs

* `openmail-mcp doctor` adds an `attachments` line (storage writable, scanner reachable or "not
  configured"). `openmail-mcp attachments health` does the same on its own.
* Counters (Prometheus names): `attachments_stored`, `attachment_rejections{code}`,
  `attachments_quarantined`, `attachment_scan_failures`, `attachments_expired`,
  `sent_copy_failures`, `smtp_uncertain`, plus `attachment_ingest_seconds`. Labels are account ids and
  error codes only — never filenames or addresses.
* Structured events on target `openmail::attachments`: `ingested`, `deleted`, `gc`,
  `checksum_mismatch`, `scan_unavailable`, `upload_session_created`. Contents, base64 and tokens
  are never logged.
* A background task runs `gc` every 10 minutes: expires overdue files, deletes their bytes, removes
  orphaned blobs older than 1 h, purges tombstones after 30 days. `openmail-mcp attachments gc` does
  it on demand.

## Deploy

```bash
git pull && cargo build --release           # new migrations are additive and run on first start
systemctl restart openmail                  # service user, not root
openmail-mcp --config /etc/openmail/config.toml doctor
openmail-mcp attachments list --account <id>
```
Add `OPENMAIL_ATTACH_PUBLIC_URL` and the proxy rules from UPLOAD_API.md only if you want upload links.

### Migrations (all additive)

| Store | Change |
|---|---|
| `attachments/registry.db` | new file, created on first start |
| `approvals.db` → `pending_approvals` | `ALTER TABLE … ADD COLUMN manifest TEXT` on open (old rows: NULL → hashes only) |
| `outbox.db` | `CREATE TABLE IF NOT EXISTS sent_copy_queue` on open |
| `ErrorCode` | seven variants appended (append-only contract) |
| MCP schemas | only optional fields added; seven tools added |

### Rollback

1. `OPENMAIL_ATTACHMENTS=off` (instant, keeps data) or deploy the previous binary.
2. The previous binary opens `approvals.db` and `outbox.db` unchanged (an extra nullable column and an
   extra table are ignored). Drafts that already contain files stay valid MIME.
3. Optional cleanup: stop the service, delete `<state_dir>/attachments/`. Pending approvals that
   mention attachments simply lapse.
Messages already **sent** are unaffected by any of this.

### Backup

Back up `approvals.db`, `outbox.db`, `send-policy.db` as before. `attachments/` is a cache of staged
files with a 24 h life: it is safe to exclude. If included, back up `registry.db` and `blobs/` together.

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `ACCESS_DENIED` on every attachment tool | the client is on stdio (read-only) or its token lacks `draft`/`send`; use HTTP with the right scopes |
| `UNSUPPORTED: not enabled` | no state dir, `OPENMAIL_ATTACHMENTS=off`, or no account with drafts/send |
| `mail_create_attachment_upload` → `UNSUPPORTED` | `OPENMAIL_ATTACH_PUBLIC_URL` unset |
| `ATTACHMENT_SCAN_PENDING` | clamd down while fail-closed: fix clamd, then `mail_get_attachment_status` |
| `ATTACHMENT_QUARANTINED` | policy/antivirus refused it; the message says why; permit the class with the matching `ALLOW_` variable only if you accept the risk |
| `ATTACHMENT_EXPIRED` | past retention; upload again (use slides expiry, so active drafts keep their files) |
| `MESSAGE_TOO_LARGE` | encoded size over the cap or SMTP `552`; send fewer/smaller files |
| `DELIVERY_UNCERTAIN` | do **not** retry; check Sent, then `resolve_uncertain` (see `RECOVERY.md` in openmail-smtp) |
| `sent_copy: "retry_queued"` | SMTP accepted; the IMAP append failed. Repeat the same send call; it will finish the copy without re-sending |
| upload page says "link not valid" | expired, used, or typed wrong; ask for a new link |
