# Outgoing attachments

OpenMail can attach files to drafts, replies and sent mail through MCP, without ever putting file
contents in the model's context more than once and without weakening the owner's approval.

* Design and audit: [AUDIT.md](AUDIT.md) · Operations: [OPERATIONS.md](OPERATIONS.md) ·
  Client workflows: [CLIENTS.md](CLIENTS.md) · Security: [SECURITY.md](SECURITY.md) ·
  Upload API: [UPLOAD_API.md](UPLOAD_API.md) · Evidence: [EVIDENCE.md](EVIDENCE.md) ·
  Deliverability (separate): [DELIVERABILITY_NOTES.md](DELIVERABILITY_NOTES.md)

## How it works

```
 file ──► ingest ───────────► validate ─► scan ─► private storage ─► registry ─► attachment_id
          base64 tool          size,       static    random keys,      SQLite,      att_<32 hex>
          HTTPS PUT / page     sha256,     policy +  0600 files        state
          operator CLI         name, type  clamd?                      machine
          reuse received

 attachment_id ─► mail_create_draft / mail_update_draft / mail_prepare_reply / mail_send_approved
                      │  resolve: account check → state check → load bytes → re-hash vs registry
                      ▼
                  SendRequest ─► approval (binds name, type, SHA-256 of every file) ─► SMTP ─► Sent copy
```

An attachment is an **immutable, account-scoped object**. A message refers to it by an opaque id.
Drafts embed the bytes (standard MIME), so registry expiry can never break an existing draft, and
the draft opens in any mail client (SnappyMail, Thunderbird, …).

### Lifecycle

| State | Meaning | Sendable |
|---|---|---|
| *(upload session)* `PENDING_UPLOAD` → `UPLOADING` → `COMPLETE` / `FAILED` / `EXPIRED` | a one-time upload link exists | – |
| `SCANNING` | stored, no scan verdict yet (scanner down while fail-closed) | **no** (`ATTACHMENT_SCAN_PENDING`) |
| `READY` | passed policy (and antivirus if configured) | yes |
| `ATTACHED` | used by a draft or send; expiry slides forward on each use | yes |
| `QUARANTINED` | blocked by policy or antivirus; **bytes are not retained** | never |
| `EXPIRED` / `DELETED` | gone; row kept 30 days as a tombstone | no |

Every transition is a single `UPDATE … WHERE state = <expected>`, so concurrent callers cannot both
win. `UPLOADED`/`VALIDATING` from the design brief are not persisted: they happen inside one request.

## Tools

New (all require *drafts* or *send* permission on the account, and are scoped to that account):

| Tool | Purpose |
|---|---|
| `mail_upload_attachment` | Store a small file from base64 (≈700 KB max). Returns `attachment_id`, size, sha256, scan result. |
| `mail_create_attachment_upload` | One-time HTTPS link for larger files / clients that cannot send bytes. |
| `mail_finalize_attachment_upload` | Poll that link: waiting / failed / expired / the finished attachment. |
| `mail_list_uploaded_attachments` | What is stored for the account, plus limits and usage (the capability-discovery call). |
| `mail_get_attachment_status` | One attachment; retries the scan when the scanner was down. |
| `mail_delete_uploaded_attachment` | Remove OpenMail's staged copy (never received mail; drafts and sent mail are unaffected). |
| `mail_reuse_received_attachment` | Copy a file from a received message into storage without base64 round trips. |

Updated (every existing call shape still works unchanged):

| Tool | Change |
|---|---|
| `mail_create_draft`, `mail_prepare_reply` | optional `attachments: [{attachment_id, filename?, disposition?, content_id?}]` |
| `mail_update_draft` | `attachments` **omitted = keep what the draft has**; list = replace with exactly those; `[]` = remove all |
| `mail_send_approved` | compose mode accepts `attachments`; the preview lists every file; sending a saved draft sends its files |
| `mail_forward_approved` | `include_attachments` (default true) and `attachment_indices` |

Errors are machine-readable with a `recovery` hint: `ATTACHMENT_NOT_FOUND`, `ATTACHMENT_EXPIRED`,
`ATTACHMENT_TOO_LARGE`, `ATTACHMENT_SCAN_PENDING`, `ATTACHMENT_QUARANTINED`,
`ATTACHMENT_CHECKSUM_MISMATCH`, `MESSAGE_TOO_LARGE`, `SEND_NOT_APPROVED`, `DELIVERY_UNCERTAIN`.
`ATTACHMENT_ACCESS_DENIED` does not exist on purpose: an id on someone else's account answers
`ATTACHMENT_NOT_FOUND`, so ids cannot be probed.

### Update semantics (never silently drop a file)

| `attachments` in `mail_update_draft` | Result |
|---|---|
| omitted | the draft's current files are read back and kept (this also fixes drafts created elsewhere: before this change, updating such a draft through OpenMail silently dropped its files) |
| `[{…}, {…}]` | exactly these files |
| `[]` | no files |

A kept inline image whose `cid:` is no longer referenced by the new HTML is an error rather than a
silent drop; pass `attachments` explicitly to remove it. A saved draft that contains *inline images*
cannot be sent from the draft (its HTML is sanitized on read, which removes `cid:` references);
OpenMail refuses with an explanation instead of sending a changed message.

## Approval

Attachments add **no** new way to send. `mail_send_approved` / `mail_forward_approved` still need
the owner's approval under the configured mode (owner-only, standing rules, delegated with its
daily cap, forwards always human-only).

* The approval is bound to `SHA-256(message)` which includes, per attachment, the **filename,
  content type, SHA-256 of the bytes, inline flag and Content-ID**. Changing any of them, adding or
  removing a file, or swapping the bytes makes the old approval fail (tested end to end).
* A failed attempt does not consume the approval; the exact message can still be sent once.
* The owner sees what they approve: `openmail-mcp approvals show <id>` lists each file's name, type,
  size, SHA-256 and the scan summary (`clean (policy + antivirus)` / `passed static policy; NOT
  virus-scanned` / `blocked …`), plus the total size. Requests recorded before this feature show
  hashes only.
* Compose mode returns a preview (`attachments[]`, `attachment_bytes`, `estimated_message_bytes`)
  and sends nothing until the human confirmed (`user_confirmed=true`).
* Bytes are loaded at send time from immutable storage and re-hashed against the registry, so
  swapping a file on disk is a hard `ATTACHMENT_CHECKSUM_MISMATCH`, not a different message.

## Limits (defaults; all configurable, see OPERATIONS.md)

| Limit | Default |
|---|---|
| One attachment | 10 MiB |
| Attachments per message | 10 (hard ceiling 25) |
| Raw attachment total per message | 15 MiB |
| Encoded message (base64 + MIME) | 25 MiB, checked on the exact bytes before SMTP |
| `mail_upload_attachment` payload | ≈700 KB decoded (the MCP HTTP body cap is 1 MiB) |
| Retention after last use | 24 h |
| Upload link lifetime | 15 min, single use |
| Per-account storage | 200 MiB / 200 files; 5 open upload links |

These are proposals, not SMTP-provider facts. Base64 inflates by about 37 %, so 15 MiB of files is
≈ 20 MiB on the wire. lettre does not expose the server's advertised `SIZE`, so the ceiling is
configuration; an SMTP `552` is mapped to `MESSAGE_TOO_LARGE`.

## MIME

Built with lettre (no hand-concatenated MIME). The structure follows the content:

```
multipart/mixed                    only with ordinary attachments
  multipart/alternative            only with both text and html
    text/plain
    multipart/related              only with inline images
      text/html
      image/*   Content-ID, Content-Disposition: inline
  application/pdf …                Content-Disposition: attachment; filename*=UTF-8''…
```

Every attachment is **base64**. lettre would send ASCII text such as CSV as `7bit`, and servers may
re-wrap or trim such parts; real-server testing showed a CSV coming back one CRLF short. Base64
keeps every file byte-exact. Non-ASCII filenames use RFC 2231. Inline parts must be referenced from
the HTML (`cid:<content_id>`), be raster images (no SVG), and have unique ids.

The Sent copy is the exact byte string handed to SMTP (same Date, Message-ID and boundaries), minus
whatever headers the relay adds. If SMTP accepted but the IMAP append failed, the bytes are queued
durably and stored on the next idempotent call; the message is never submitted twice because of this.

## Examples

All examples assume `account: "hello-example-com"` and show only the arguments.

**Invoice PDF (small file, base64)**
```jsonc
// 1. once
mail_upload_attachment { "account": "hello-example-com", "filename": "Invoice-2026-114.pdf",
  "content_type": "application/pdf", "data_base64": "JVBERi0x…", "expected_sha256": "9f2c…" }
// → { "attachment_id": "att_9f2c…", "size_bytes": 48211, "status": "READY", "scan": {"status":"passed_policy","av_scanned":false} }
// 2. show the preview to the user, then
mail_send_approved { "account": "hello-example-com", "to": [{"email":"ap@client.example"}],
  "subject": "Invoice 2026-114", "text": "Invoice attached.",
  "attachments": [{"attachment_id": "att_9f2c…"}], "user_confirmed": true, "approval_id": "<from the owner>" }
```

**CV and cover letter**
```jsonc
mail_create_draft { "account": "…", "to": [{"email":"jobs@acme.example"}], "subject": "Application: Backend Engineer",
  "text": "Please find my CV and cover letter attached.",
  "attachments": [{"attachment_id":"att_cv…","filename":"CV – Jane Doe.pdf"},
                  {"attachment_id":"att_cl…","filename":"Cover letter – Jane Doe.pdf"}] }
```

**Spreadsheet report, larger than base64 allows**
```jsonc
mail_create_attachment_upload { "account": "…", "filename": "Q3-report.xlsx", "expected_sha256": "…" }
// → { "upload_id": "upl_…", "upload_url": "https://mail.example.com/upload/<token>", "expires_at": "…" }
// user opens the link (or: curl --upload-file Q3-report.xlsx '<url>')
mail_finalize_attachment_upload { "account": "…", "upload_id": "upl_…" }   // → attachment_id
```

**Reply containing a signed document received from someone else**
```jsonc
mail_reuse_received_attachment { "account": "…", "message_ref": "<ref>", "index": 0 }   // → att_…
mail_prepare_reply { "message_ref": "<ref>", "text": "Countersigned copy attached.", "attachments": [{"attachment_id":"att_…"}] }
```

**HTML email with an inline image**
```jsonc
mail_create_draft { "account": "…", "to": [{"email":"pm@acme.example"}], "subject": "Proposal",
  "text": "Proposal below.", "html": "<p>Hello,</p><img src=\"cid:logo\"><p>Proposal attached.</p>",
  "attachments": [{"attachment_id":"att_logo…","disposition":"inline","content_id":"logo"},
                  {"attachment_id":"att_pdf…"}] }
```

## Known limitations

* **No dashboard.** OpenMail has none; the owner interface is the CLI (`openmail-mcp approvals`,
  `openmail-mcp attachments`) and the minimal browser upload page.
* **Only local blob storage.** `BlobStore` is a trait; S3/R2 are not implemented (shipping an untested
  remote backend would be a false claim). Encryption at rest is the operator's disk encryption.
* **Remote-URL ingestion is not implemented** (optional in the brief; every safe design needs DNS
  pinning and redirect re-validation). ChatGPT sandbox paths are never fetched.
* **Antivirus is optional.** Without ClamAV only the static policy runs; `scan.status` is then `passed_policy` (never `clean`) and every manifest says `NOT virus-scanned`. The policy does not open nested archives, encrypted 7z/RAR, or PDF object streams; scripts are recognised by extension (a growing list) or `#!`; `.html/.htm/.svg` are allowed, so HTML smuggling is not blocked; PDF checks are string heuristics.
* **`allow_cross_account` is not a safeguard against prompt injection** — the agent sets it itself. It exists to make cross-account copies explicit and auditable. The real controls are the read/draft permissions and the owner's approval.
* With `OPENMAIL_ATTACHMENTS=off`, parts of drafts and forwards are **not** screened (there is no service to screen with); forwards still need human approval.
* Upload links are bearer URLs: a reverse proxy that logs request paths records them. Strip the `/upload/` path from proxy logs.
* **Real ChatGPT / Claude Code connector runs were not performed** in this work; see CLIENTS.md for
  exactly what was and was not exercised.
* The SMTP client trusts only the built-in web roots (plus test-injected roots); SMTP servers behind a
  private CA cannot be used through the CLI wiring. Pre-existing, unrelated to attachments.
