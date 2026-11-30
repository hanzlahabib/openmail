# Attachments: threat model and controls

Assets: the owner's mail identity (what gets sent in their name), the contents of mailboxes, files
staged for sending, and server resources. Adversaries: (1) **prompt-injected AI client** — fully
controls tool arguments and holds any upload link it requested; (2) **senders of received mail** —
control filenames, types and file contents the agent may reuse or forward; (3) **another account's
agent** on the same server; (4) a network client that finds an upload URL.
Out of scope: a compromised server host or operator account.

| # | Threat | Control | Where verified |
|---|---|---|---|
| 1 | AI sends a file without the owner's consent | Send still needs an owner approval bound to `SHA-256(message)`, which includes each file's **name, type, bytes' SHA-256, inline flag and Content-ID**. Forwards stay human-only. | `pending_approvals.rs` (swapped/renamed/added/removed), `attachment_tools.rs` (swap behind a different id), `e2e_attachments.rs` (Scenario C against real SMTP) |
| 2 | File swapped between approval and send (TOCTOU) | Bytes are loaded at send time from immutable storage and **re-hashed against the registry**; the request carries those bytes, the approval is checked against *their* hash; the same bytes are what SMTP receives. A modified blob is `ATTACHMENT_CHECKSUM_MISMATCH`. | `service.rs::load_verified`, `swapped_file_on_disk_is_detected_not_sent` |
| 3 | The owner approves something they cannot see | Approval records a manifest (name, type, size, SHA-256, scan summary); `approvals show` prints it; compose preview lists it. | `pending_approvals.rs`, `compose_send_shows_the_manifest…` |
| 4 | IDOR / enumeration of attachment ids | 128-bit random ids; every lookup also requires the caller's authorization on the attachment's account; other-account, nonexistent and malformed ids give the **same** `ATTACHMENT_NOT_FOUND`. | `other_accounts_cannot_see_use_or_delete…`, `guessed_or_malformed_ids…` |
| 5 | Path traversal / arbitrary file read | No tool takes a path or URL. Storage keys are server-generated hex and validated to `xx/<32 hex>` before any filesystem call. Filenames are display text only. | `store.rs` tests |
| 6 | Header / MIME injection | Built with lettre; CR/LF/NUL in filename, content type, Content-ID rejected; Content-ID restricted to `[A-Za-z0-9._@-]`; non-ASCII names use RFC 2231; quotes/semicolons in names stay data. | `mime_attachments.rs` |
| 7 | Dangerous file types | Static policy (below) + optional ClamAV; blocked content is **not retained**; quarantined/scan-pending cannot be sent. Content is re-judged when a different filename is chosen at attach time. | `policy.rs` tests, `service.rs` tests |
| 8 | "Clean" claimed without a scan | `scan.status` is `clean` only after clamd answered, otherwise `passed_policy`; `av_scanned` is true only after clamd answered; manifests say `NOT virus-scanned` otherwise; with clamd configured the default is fail-closed. | `clamav_*`, `fail_open_records…` |
| 9 | Upload-link abuse | Capability token (256-bit, only SHA-256 stored), one account, 15 min, claim-before-read, hard byte cap by header and while streaming, replay → 404, one live stream per account, 4 global receivers, per-IP rate limit, `no-store`/`no-referrer`/CSP headers. | `upload_e2e.rs`, `service.rs` tests |
| 10 | Resource exhaustion | Per-file/per-message/per-account/queue caps, attachment count cap, open-session cap, expiry + GC, orphan sweep, size checks from metadata before downloading draft/forward parts. | `service.rs`, `attach_support.rs` |
| 11 | Reuse/forward as exfiltration | Reuse needs *read* on the source account and *draft/send* on the destination; cross-account needs an explicit flag; every reused or forwarded part passes the same policy and antivirus; forwards need a human approval. | `reuse_received_attachment_respects…`, `forwarding_can_keep_drop…` |
| 12 | Secrets in logs | No bytes, base64, tokens or filenames at info level; metrics labels are account ids and codes only; `Attachment`/`Resolved` `Debug` print sizes, not contents; MCP error text for upstream failures stays the fixed strings. | `metrics_count_outcomes_without_leaking_filenames` |
| 13 | Duplicate delivery | Unchanged outbox idempotency; the Sent-copy retry queue never re-submits; an owed copy is finished without a second approval. | `sent_copy.rs`, `e2e_attachments.rs` replay |

## Content policy: what it does and does not catch

Always on (block by default, each class switchable): executables by extension or magic bytes
(`MZ`, ELF, Mach-O…), scripts by extension or `#!`, password-protected zip, zip bombs by declared
size/ratio/entry count, path-traversal names inside zips, executables inside zips, Office macros
(`.docm`-family, `vbaProject.bin`, legacy OLE `_VBA_PROJECT`), PDFs containing `/JavaScript`, `/JS`
or `/Launch`, extension-versus-content spoofing, empty files.

**Not** caught, and not claimed: malware without a signature match (needs ClamAV), encrypted 7z/RAR
or archives nested inside archives, PDF actions hidden in compressed object streams, malicious
documents that carry no macro, scripts without a recognised extension or shebang (the filename
re-check on rename closes only the rename route), polyglots that are valid in two formats. Treat the
static policy as a seatbelt that stops the obvious, not as an antivirus. The approval screen says
which of the two ran.

## Residual risks

* **No live-client verification.** No real ChatGPT or Claude Code session was run; protocol
  behaviour is covered by an rmcp client and the real binary.
* **Upload links are bearer URLs.** They appear in the agent's context and, if the operator's proxy
  logs URLs, in proxy logs. Mitigations: single use, 15 minutes, one account, size-capped.
* **Memory:** uploads buffer in RAM up to the per-file cap (≤ 4 × 10 MiB by default).
* **At-rest encryption** is the operator's disk encryption; blobs are plain files (0600) in a 0700 tree.
* **SSRF** is avoided by omission (no URL ingestion). ChatGPT file-parameter URLs are not fetched.
* **Quarantined rows** keep metadata (name, reason, size, hash) for 24 h + 30 days and are not
  counted in the storage quota (they hold no bytes).
* SMTP trust store, `SIZE` discovery and the legacy `delete` scope behaviour are unchanged
  pre-existing characteristics (see README limitations).

## Independent review

A separate reviewer (fresh context, read-only, allowed to run probes) attacked the invariants above.
Findings that were fixed on the branch, each with a regression test: filename-override policy bypass; "clean" shown without an antivirus (now `passed_policy`); inline parts accepted on a declared-only image type; blocked-upload rows unbounded and crowding the listing; PDF junk-prefix / name-escape and zip end-record decoy gaps; more dangerous extensions; upload token in `Debug` output; quota errors on PUT reported as 404;
upload lease shorter than the route timeout (double completion) and receiver-slot starvation by one
account; Sent-copy retry demanding a second approval and unbounded queue retention; unbounded work
in forward/send-draft before approval. See `EVIDENCE.md` for the list and remaining items.
