# Getting a file into OpenMail, per client

Principles that hold for every client:

* A client-side path is meaningless to the server. A ChatGPT sandbox path (`/mnt/data/…`) is not a
  URL; a Claude Code path (`/home/me/report.pdf`) is not a path on the machine running OpenMail.
  **No OpenMail tool accepts a path or fetches a URL.** Files arrive as bytes (base64), through a
  one-time HTTPS link, or from the operator's own CLI on the server host.
* Whatever the route, the result is the same: an `attachment_id` the message tools accept.
* An advertised client capability is not proof of a working transfer. The status column says what
  was actually exercised.

**Write access needs the HTTP transport.** The stdio transport gives the launching process a
read-only principal by design (`stdio_principal`), so over stdio every attachment tool answers
`ACCESS_DENIED` (they need *drafts* or *send*). A client that attaches files connects over HTTP with
a token whose scopes include `draft`/`send` (`OPENMAIL_HTTP_STATIC_ACTIONS=read,draft,send`, JWT
scopes, or built-in OAuth scopes) — see `docs/deployment/REMOTE.md`.

| Client | Small file (≤ ~700 KB) | Any size | Status |
|---|---|---|---|
| **Claude Code / Claude Desktop → HTTP server** | `mail_upload_attachment` (base64) | `mail_create_attachment_upload`, then `curl --upload-file FILE '<url>'` (the agent can run curl) or the operator CLI `openmail-mcp attachments add --account A FILE` on the server host | **Exercised with the real binary**: CLI registration + TLS upload route (wrong-checksum retry, replay refused) + draft read back from a real IMAP server (`e2e_claude_code`). A live Claude Code session was **not** run |
| **ChatGPT custom connector (hosted MCP → HTTP server)** | `mail_upload_attachment` — the model must emit the base64 itself; pass `expected_sha256` so a corrupted copy is rejected rather than attached | `mail_create_attachment_upload`; the **user** opens the link in a browser and picks the file they downloaded from ChatGPT | designed so no sandbox path is ever used; **not tested with a live ChatGPT** — do not read this as verified |
| **Local MCP client over stdio** | not possible (read-only principal) | operator can still pre-register files with the CLI; the *client* cannot use them | by design |
| **Browser (the upload link)** | – | open the link, drag a file or choose one; progress bar and retry shown | HTML page and PUT route exercised over a real socket; not driven in a visual browser |

## What each route needs

* **Base64 tool**: nothing to configure. Bounded by `max_inline_upload_bytes` (default ≈700 KB) and
  by the MCP HTTP body cap (1 MiB). The model pays tokens for the bytes once; every later call
  passes only the id.
* **Upload link**: the server must know its public origin (`OPENMAIL_ATTACH_PUBLIC_URL`, HTTPS
  unless loopback) and run in HTTP mode behind TLS. Without a configured public URL
  `mail_create_attachment_upload` answers `UNSUPPORTED` and names the alternatives.
* **Operator CLI** (`openmail-mcp attachments add|list|status|delete|gc|health`): run on the host that holds the state directory (`OPENMAIL_STATE_DIR`), as the same service user. It refuses directories and over-limit files before reading them and exits non-zero for anything not sendable.

## Why not "native" ChatGPT file parameters?

ChatGPT's Apps SDK can hand a tool a short-lived download URL for a file the user attached. Using it
means the OpenMail server fetches a URL chosen by a third party — server-side request forgery
territory that needs DNS pinning, redirect re-validation, private-range and metadata-endpoint
blocking. The design brief makes URL ingestion optional and disabled by default; it is not
implemented, and nothing here depends on it. If you add it later, it belongs behind its own
feature flag and its own security review. (This describes the Apps SDK from memory; it was not
checked against a live ChatGPT build.)

## A typical agent session

1. `mail_list_uploaded_attachments` (optional): learn limits and whether `http_upload_available`.
2. Upload once: `mail_upload_attachment` **or** `mail_create_attachment_upload` +
   `mail_finalize_attachment_upload`. Keep the `attachment_id`.
3. `mail_create_draft` / `mail_prepare_reply` / `mail_send_approved` with `attachments`.
4. Show the user the preview (recipients, subject, files). Only after they agree, call send with
   `user_confirmed=true`. The owner's approval is separate and cannot be created by the agent.
5. Result: `sent`, `message_id`, `sent_copy`, `attachment_count`.

Failure handling: read `error.code` and `error.recovery`. Never retry `DELIVERY_UNCERTAIN`;
`SEND_NOT_APPROVED` carries a `request_id` for the owner.
