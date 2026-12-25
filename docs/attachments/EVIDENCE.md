# Test evidence

All numbers are from `cargo test --workspace --locked --no-fail-fast` on branch
`feat/outgoing-attachments` at the commit that carries this file: **652 passed, 0 failed**;
`cargo clippy --workspace --all-targets -- -D warnings` and `cargo fmt --check` report nothing. Docker was available, so
the GreenMail-backed suites ran (they are skipped loudly without docker; `OPENMAIL_REQUIRE_DOCKER=1`
makes them fail instead).

Environment: Linux (WSL2), Rust 1.100, GreenMail 2.1.3 in docker as the real IMAP + SMTP server
(behind an in-process TLS proxy with a per-run test CA), SQLite files in temp dirs, real files.
Not used: Mailpit (GreenMail already provides SMTP delivery into a second mailbox), SnappyMail,
a real ClamAV, a live ChatGPT or Claude client.

## Acceptance scenarios (§21 of the brief)

| Scenario | Result | Evidence |
|---|---|---|
| **A** generated insertion order PDF → upload → approval → SMTP → received, checksum equal; Sent folder holds it | **Passed, real SMTP/IMAP** | `openmail-cli/tests/e2e_attachments.rs`: recipient's Inbox attachment SHA-256 == original; Sent copy has the same attachment; replay of the single-use approval delivers nothing |
| **B** Invoice.pdf + Agreement.docx + Report.xlsx | **Passed** | same test: owner's pending request lists 3 files; all 3 SHA-256 match at the recipient |
| **C** approval tampering (same name, different bytes) | **Passed** | same test (nothing delivered, code `SEND_NOT_APPROVED`); also `pending_approvals.rs` (swapped, renamed, added, removed file each fail; the approval is not burned by the failed attempts) and `attachment_tools.rs` |
| **D** SnappyMail compatibility | **Partly.** Not run in SnappyMail. | Drafts are standard MIME read back from the real server and parsed by an independent parser (`mail-parser`): `attachments_greenmail.rs`, `e2e_attachments.rs` (draft with file → body edit keeps it → send → recipient has it). A draft created by *another* client with an RFC 2231 name is read back and preserved. |
| **E** ChatGPT interoperability | **Not tested.** | No ChatGPT client was available. The documented routes (base64 tool, upload link, operator CLI) are exercised without ChatGPT; nothing depends on a sandbox path. See CLIENTS.md. |
| **F** Claude Code: local PDF → upload → attach → send | **Partly, with the real binary** | `e2e_claude_code.rs`: file registered with `openmail-mcp attachments add`; a second file sent to the real TLS upload route (wrong-checksum PUT → 409 and retry; replay → 404); both attached to a draft over the HTTP MCP transport; draft read back from IMAP with matching SHA-256. The *send* leg for this client shape is the same code as A. No live Claude Code session. |
| **G** attachment-free workflow regression | **Passed** | `e2e_attachments.rs` plain send; every pre-existing suite unchanged (e2e_stdio, send_flows, write_tools, …) |

## Bugs the real-server tests found (and fixed)

1. CSV/text attachments were sent as `7bit`; a real IMAP server returned them one CRLF shorter, so
   the checksum differed. All attachments are now base64 (`mime_attachments.rs`, `attachments_greenmail.rs`).
2. Updating a draft through OpenMail dropped the attachments the draft already had (pre-existing).
3. Sending a saved draft silently omitted inline images (pre-existing); now refused with an explanation.
4. stdio is read-only by design: write-capable attachment use needs HTTP. (Documentation corrected.)

## Independent security review → fixes (each with a regression test)

* Policy bypass via filename override at attach time (`notes.txt` content sent as `run.bat`) → content
  is re-judged under the new name.
* Upload lease (120 s) shorter than the route timeout (300 s) allowed one link to complete twice →
  lease 330 s; second completion is discarded (`a_link_yields_one_attachment…`).
* One account could occupy all receiver slots → one live stream per account.
* Sent-copy retry required a second owner approval; queue had no expiry → owed copy finished before
  approval is demanded; 14-day expiry (`sent_copy.rs`).
* Forward/send-draft downloaded and scanned before any limit check → refused from metadata first.

Second batch (also fixed, with tests): `clean` status shown with no antivirus → `passed_policy`; inline
parts now require *detected* raster-image type; quarantined rows capped and excluded from the listing;
PDF header anywhere in the first KiB and `#`-escaped keys; zip end-record must reach EOF; more
dangerous extensions; `UploadTicket` no longer prints its token; quota error on PUT → 507.

Reviewer items accepted as documented limitations rather than code changes: `allow_cross_account`
is not an injection safeguard (the agent sets it); screening of draft/forward parts is skipped when
attachments are switched off; upload URLs are visible to reverse-proxy access logs; HTML/SVG files
are still allowed as ordinary attachments; heuristic PDF/archive inspection. The reviewer found no
path to send without owner approval and no cross-account access.

## Test inventory (new or extended)

| Area | Tests |
|---|---|
| `openmail-attach` | 23 unit (filename, content policy incl. zip internals, clamd protocol against a fake daemon, blob store) + 25 integration (`service.rs`: lifecycle, IDOR, quotas, expiry sliding, tamper, scanner down/fail-closed/fail-open, upload sessions: single use, retry, lease, races, per-account cap, GC orphans, metrics) |
| `openmail-smtp` | `mime_attachments.rs` 9 (hierarchy, inline, Unicode names, injection, hash binding, base64-always); `send_flows.rs` +2 (exact bytes delivered = Sent bytes, oversize rejected before the outbox) |
| `openmail-security` | `pending_approvals.rs` +3 (manifest, tamper matrix, schema migration) |
| `openmail-imap` | `attachments_greenmail.rs` 4 (real IMAP round trips, configured draft size limits) |
| `openmail-mcp` | `attachment_tools.rs` 17 (including: an unsendable message neither requests nor spends an approval), `sent_copy.rs` 1, plus updated `authz.rs`/`protocol.rs` (every new tool must have an authorization case) |
| `openmail-remote` | `upload_e2e.rs` 9 (real socket) |
| `openmail-cli` | `attachments_cli.rs` 7, `e2e_attachments.rs` 1, `e2e_claude_code.rs` 1, config parsing 6, SMTP limit mapping 4 |

## Reliability matrix (§20)

| Failure | Covered by |
|---|---|
| SMTP connection / auth failure, timeout before DATA | existing `send_flows.rs` (unchanged semantics) |
| Ambiguous outcome after DATA | existing `Uncertain` tests; `DELIVERY_UNCERTAIN` still never retried |
| IMAP Sent-copy failure | `sent_copy.rs`: queued, finished later without re-sending |
| Process death between SMTP accept and persistence | existing outbox recovery (`recover_orphans`); not newly tested |
| Interrupted upload / dropped connection | `upload_e2e.rs` (retryable), `failed_or_interrupted_upload_can_be_retried…` |
| Crashed uploader | `crashed_uploader_lease_lapses` |
| Scanner failure | `clamav_clean_infected_and_fail_closed_rescan`, `fail_open_records…` |
| Storage service failure | blob-store read/limit errors surface as errors; no dedicated fault-injection test |
| Concurrent duplicate sends | outbox claim (existing); concurrent ingest vs quota: `concurrent_ingests_respect_the_account_quota` |
| Attachment expiry while a draft exists | drafts embed bytes (nothing to expire); sliding expiry keeps pending-approval sends working |

## Not covered / not claimed

* No browser run of the upload page's JavaScript (headers and absence of external URLs are asserted).
* No real ClamAV; the clamd protocol is tested against a fake daemon.
* S3/R2 storage, remote-URL ingestion, multipart upload, dashboard: not implemented.
* No load test.
