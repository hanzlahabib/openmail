# Outgoing attachments — Phase 0 audit

Branch `feat/outgoing-attachments`. Written before any implementation; the "Findings" are
verified against the code at commit `c736d22`.

## 1. Current architecture (relevant slice)

```
MCP client ──stdio──────────────┐
           ──Streamable HTTP────┤  openmail-remote (axum: Origin check, bearer/OAuth auth,
                                │  1 MiB body cap, per-IP rate limit, /healthz, public_routes)
                                ▼
                         openmail-mcp  (rmcp tools; Authorizer per account+Action)
                          │ tools_draft  → MailDrafts (IMAP APPEND \Draft)
                          │ tools_send   → Outgoing trait → SmtpClient + approval policy
                          │ tools_read   → mail_list_attachments / mail_get_attachment
                          ▼
   openmail-imap (async-imap, pool)      openmail-smtp (lettre, SQLite outbox)
                                         openmail-security (approvals, pending queue,
                                                            send policy, rate limits)
```

* Language/stack: Rust 2024 workspace, 13 crates. rmcp 3.x server, axum 0.8, lettre 0.11,
  async-imap, rusqlite (bundled). State is SQLite files under `OPENMAIL_STATE_DIR`
  (`approvals.db`, `send-policy.db`, `outbox.db`, briefs/oauth). No server, queue or object store.
* Tenancy: single owner per deployment; isolation is **per account** through
  `Principal{client_id, accounts, scopes}` and `Authorizer` (`Action::{Read,Draft,Send,Organize}`).
* Approval: `ApprovalProof::obtain` derives a `SendRequestDescriptor` from the real `SendRequest`
  and runs a consumer that verifies + atomically consumes a single-use owner approval.
  `SendRequest::content_hash` binds from/to/cc/bcc/subject/bodies/threading and, per attachment,
  **filename, content type and SHA-256 of the bytes**. Modes: owner-only, standing rules,
  delegated (daily cap). Forwards are always human-only. Agent never mints an approval.
* Idempotency: `SqliteOutbox` (`synchronous=FULL`) with `begin → mark_data_started → finish`;
  anything after DATA without a verdict is `Uncertain` and is never auto-retried.
* Sent copy: best effort `APPEND` of a re-render of the same `SendRequest` after SMTP accepted.
* Daily limits: delegated mode counter in `send-policy.db`.
* Observability: `openmail-observe` counters/tracing with account-id labels only.

## 2. Existing capabilities (verified)

| Capability | Where | State |
|---|---|---|
| MIME multipart/mixed with attachments, UTF-8 filenames (RFC 2231 via lettre), base64 CTE | `smtp/builder.rs` | **works**, unit-tested |
| Per-attachment/total size caps (20 MiB / 25 MiB defaults) | `smtp/request.rs` | works |
| Attachment bytes + name + type bound into approval hash | `request.rs::content_hash` | works |
| Header-injection checks on filename/content-type | `request.rs::validate` | works |
| `mail_send_approved` mode 1 (send saved draft) re-collects the draft's **non-inline** attachments from IMAP | `tools_send.rs::collect_attachments` | works; **inline parts are silently dropped** |
| `mail_forward_approved` forwards all non-inline attachments | `tools_send.rs` | works; no selection; no opt-out |
| Incoming attachment list/get (≤ 5 MiB, base64 in tool result) | `tools_read.rs`, `imap/outgoing.rs` | works |
| Draft create/update/delete, reply prep | `tools_draft.rs`, `imap/outgoing.rs` | text/html only |
| Sent-copy append | `tools_send.rs::save_sent_copy` | works, reports `sent_copy_saved` |

## 3. Missing capabilities (the actual gap)

The backend is **not** the limitation; the MCP schema and the layers around it are.

1. `mail_send_approved` compose mode hard-codes `attachments: Vec::new()` — no way to attach.
2. `DraftInput` has no attachments; `imap::build_draft` hard-codes `attachments: Vec::new()`,
   and `mail_update_draft` rebuilds the message from scratch → **a draft that already has
   attachments (e.g. made in SnappyMail) silently loses them when updated through OpenMail**
   (pre-existing data-loss bug; fixed in this work).
3. No file ingestion path at all (no upload endpoint, no registry, no storage, no quotas).
4. Approval previews show only hex SHA-256 of attachments — `pending_approvals.attachments` stores
   digests only (comment in `pending.rs:106`: "filenames are not part of the descriptor"). The
   human cannot see *what* they approve. `cli approvals` prints digests.
5. No inline (`Content-ID`) support in the builder; HTML+inline images impossible.
6. Compose-mode preview (`user_confirmed` gate) has no attachment manifest.
7. No malware / type / policy scanning; no MIME sniffing; no archive inspection.
8. SMTP `SIZE` extension is not consulted; the message is only checked against the static
   25 MiB pre-encoding cap (base64 expands ~37 %, so a 25 MiB payload becomes ≈ 34 MiB on the wire).
9. Forward cannot select attachments.
10. No dashboard exists in this repository (see §7).

## 4. Reusable components

`lettre` MultiPart/Attachment builder, `ContentHash`, `ApprovalProof`, `SqliteOutbox`
(pattern for `Arc<Mutex<Connection>>` stores), `PendingApprovals` SQLite table (additive
migration target), axum `public_routes` + `RequestBodyLimitLayer` + per-IP limiter,
`Authorizer`/`Action`, `sanitize_filename`/`safe_content_type` in `openmail-mcp/sanitize.rs`,
`rusqlite`, `sha2`, `getrandom`, `infer` (already in the offline registry cache; MIME sniff),
GreenMail harness in `openmail-imap/tests/greenmail` and `openmail-smtp/tests/support`.

## 5. Security risks found / to control

* R1 Attachment-swap TOCTOU between approval and send → bytes are always loaded from
  content-addressed immutable storage at send time, re-hashed, and the *existing* content-hash
  approval binding rejects any difference.
* R2 IDOR on attachment ids → 128-bit random ids; every lookup also requires the caller to be
  authorized on the attachment's account; unauthorized == not-found (no enumeration oracle).
* R3 SSRF → remote-URL ingestion is **not implemented** (optional in the brief; off by default
  means no code path to attack).
* R4 Path traversal → storage keys are server-generated hex; no caller-supplied path is ever
  joined; the registry stores no caller path; filenames are display metadata only.
* R5 Silent attachment loss (draft update, inline parts on send) → explicit tri-state semantics
  and no silent omission.
* R6 Prompt-injection exfiltration through reuse of received attachments → reuse requires Read on
  the source and Draft/Send on the destination account; cross-account reuse needs an explicit flag;
  forwards stay human-approved.
* R7 Upload endpoint abuse → capability token (single claim, 15 min, bound to account and
  max-bytes), streaming with hard byte cap, route-level rate limit, no listing, `no-store`.
* R8 Resource exhaustion → per-account quotas, count caps, abandoned-upload GC.
* R9 Logging → attachment bytes/base64 never logged; `Attachment: Debug` already redacts bytes.

## 6. Proposed architecture (implemented)

```
 base64 tool ─┐                   ┌─ openmail-mcp attachments add <file> (operator, on the server host)
 PUT /upload/<token> (HTTPS) ─────┤
 browser page GET /upload/<token> ┘
        │ all three → AttachmentService::ingest
        ▼
  validate (size, sha256, sanitize name, sniff MIME, policy) → scan (builtin [+ clamd]) →
  BlobStore (local, 0600, random keys) + Registry (SQLite, transactional state machine, quotas)
        │ attachment_id (opaque, 128 bit)
        ▼
 mail_create_draft / mail_update_draft / mail_prepare_reply / mail_send_approved(attachments=[…])
        │ resolve → bytes loaded + sha-256 re-verified → SendRequest.attachments
        ▼
 existing approval (content_hash binds name/type/sha256) → SmtpClient (outbox, one attempt) → Sent copy
```

Decisions:

* **New crate `openmail-attach`** (registry, storage, validation, scan, upload sessions). Keeps
  `openmail-smtp` free of storage concerns and below 600 lines per file.
* **Drafts embed the bytes** in the IMAP message. So registry expiry can never break a draft;
  the "referenced by active draft" problem disappears by construction. The registry is a staging
  area, with sliding expiry on use.
* **Approval binding** stays `content_hash` (already covers names/types/bytes). What we add is
  *visibility*: the descriptor carries `AttachmentSummary{filename, content_type, size, sha256,
  inline}` which is persisted (additive column) and printed by `openmail-mcp approvals`, plus a
  scan summary in the pending request.
* **Upload transport**: streaming `PUT` with a capability token. Not multipart (see rejected).
* **Same-host agents** (Claude Code on the server machine) use the HTTP transport on loopback; the operator CLI is the no-network fallback, via
  `openmail-mcp attachments add` (runs as the operator on the same host) or base64. (stdio is read-only by design, so write-capable clients use the HTTP transport.)
* **Scan policy default**: static policy always on; ClamAV (clamd INSTREAM) optional;
  when ClamAV is configured the default is fail-closed. Without ClamAV the manifest says
  `av_scanned: false` — a file is never labelled "clean" by a scan that did not run.

## 7. Dashboard

OpenMail has no management dashboard (CLI + MCP only; `approvals` is a CLI). Phase 9 is therefore
limited to: a minimal self-contained browser upload page (drag-and-drop, progress, size/name,
failure retry) and an attachment manifest in `openmail-mcp approvals show`. Building a SPA dashboard
would be a new product surface and is out of scope.

## 8. Migration requirements

* New state files `attachments/registry.db` and `attachments/blobs/` under the state dir (0700/0600).
* `pending_approvals`: additive `ALTER TABLE ADD COLUMN manifest TEXT` (NULL for old rows).
* `ErrorCode` is append-only: new variants appended (`ATTACHMENT_*`, `MESSAGE_TOO_LARGE`).
* MCP schemas: only optional fields added; every existing call shape is unchanged.
* Feature is off unless `OPENMAIL_ATTACHMENTS` is enabled / state dir exists (flag in docs).

## 9. Alternatives rejected

| Alternative | Why rejected |
|---|---|
| Accept server filesystem paths in tools | Violates "no arbitrary filesystem access"; the client path is not the server's path. |
| Fetch ChatGPT sandbox URLs server-side | Sandbox paths are not public URLs; SSRF-class risk. |
| Remote-URL ingestion | Optional in the brief; every safe version needs DNS pinning + redirect re-validation; deliberately not shipped. |
| Multipart upload (`multer`) | Not in the offline dependency set; streaming `PUT` of the raw file is simpler, has no parser attack surface, and is what `curl --upload-file` and `fetch(file)` do. |
| S3/R2 backend | Trait boundary provided (`BlobStore`), only local is implemented; shipping an untested remote backend would be a false claim. |
| Content-addressed cross-user dedup | Reveals file possession; storage keys are random per upload. |
| Encrypting blobs in-app | Key management without an HSM adds little over disk encryption; documented as an operator requirement. |
| Storing attachments only in the registry and referencing from drafts | Would couple draft lifetime to registry GC; embedding in the draft is standard and SnappyMail-visible. |
| Automatic SMTP retry on ambiguous result | Forbidden; existing `Uncertain` handling is preserved. |

## 10. Mail-delivery health (§23 of the brief)

Out of scope for code. DKIM/SPF/DMARC need the live domain's DNS and the mail server's signing
configuration, which this session has no authorization to read or change. See
`docs/attachments/DELIVERABILITY_NOTES.md` for the checklist; no findings are claimed.
