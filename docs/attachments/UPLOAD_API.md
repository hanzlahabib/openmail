# Upload API

A one-time, capability-URL upload route in `openmail-remote`. It exists for files too large for
`mail_upload_attachment` and for clients that cannot send bytes themselves. There is **no
permanent upload endpoint and no listing**: every URL is minted by `mail_create_attachment_upload`
for one account and dies after one successful upload or after 15 minutes.

Enabled only in HTTP mode when `OPENMAIL_ATTACH_PUBLIC_URL` is set (the externally visible HTTPS
origin, no path; `http://` is accepted only for loopback).

## Create a session (MCP)

`mail_create_attachment_upload { account, filename?, content_type?, expected_sha256?, purpose? }` →

```json
{ "upload_id": "upl_…", "upload_url": "https://mail.example.com/upload/<token>",
  "method": "PUT (raw file body) or open the link in a browser",
  "expires_at": "2026-12-01T10:15:00Z", "max_bytes": 10485760, "next_step": "…" }
```

The token in the URL is the only credential. Only its SHA-256 is stored. `upload_id` is a separate
public handle used with `mail_finalize_attachment_upload`; it cannot be turned into a URL.

## `PUT /upload/{token}`

Body = the raw file (this is what `curl --upload-file` and `fetch(url, {method:'PUT', body:file})` send).

| Input | |
|---|---|
| `?filename=` or `X-Filename` | display name hint; the name chosen in `mail_create_attachment_upload` wins |
| `Content-Type` | declared type hint; the server detects the real type |

Order of work: claim the session → reject `Content-Length` above the cap with 413 → read the body
frame by frame under a hard cap → validate/scan/store → complete the session. Nothing is read
before the claim, so an unknown token costs the server nothing.

`201`:
```json
{ "attachment_id": "att_…", "filename": "Q3-report.xlsx", "content_type": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
  "size_bytes": 48211, "sha256": "…", "status": "READY", "av_scanned": false, "expires_at": "…" }
```
`status` may be `QUARANTINED` (policy or antivirus refused it; `scan_detail` says why; bytes are not kept)
or `SCANNING` (scanner down while fail-closed).

Errors are `{"error":{"code","message"}}`:

| HTTP | code | when | session afterwards |
|---|---|---|---|
| 404 | `ATTACHMENT_NOT_FOUND` | unknown, expired, already used, or malformed token (indistinguishable) | – |
| 413 | `ATTACHMENT_TOO_LARGE` | over the cap, by header or while streaming | still usable |
| 409 | `ATTACHMENT_CHECKSUM_MISMATCH` | `expected_sha256` given and different | still usable (retry) |
| 429 | `RATE_LIMITED` | too many concurrent receivers / per-IP limit | still usable |
| 400 | `INVALID_INPUT` | empty body, … | still usable |
| 408 | – | route timeout (5 min) | still usable (lease released) |

A client that disconnects mid-body releases the claim immediately, so the same link can be retried
until it expires. Only a completed upload consumes it (replay → 404).

## `GET /upload/{token}`

A self-contained page: drag-and-drop or file picker, name/size, progress bar, success view with the
attachment id and status, error view with *Retry*, dark/light, mobile friendly. It makes no
external requests, does not embed the token (it reads `location.pathname`), does not touch the
session (a GET never consumes or validates anything).

Headers on every response of the route: `Cache-Control: no-store`, `Referrer-Policy: no-referrer`,
`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`; the page adds a nonce-based CSP
(`default-src 'none'; script-src 'nonce-…'; style-src 'nonce-…'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`).

## Not implemented

* **Multipart/form-data.** Raw streaming `PUT` was chosen: no parser, no boundary handling, and it
  is what `curl --upload-file` and `fetch` do. Add multipart only if a client requires it.
* **Resumable/chunked uploads.** Files are capped at 10 MiB; retry the whole file.
* The body is buffered in memory up to the per-file cap while it streams in (validation needs the
  bytes); concurrency is bounded (`max_concurrent_uploads`, default 4), so peak memory is about
  `4 × 10 MiB`.

## Proxy notes

Put TLS and any extra limits in front as for `/mcp` (see `docs/deployment/REMOTE.md`). Raise the
proxy's body limit and read timeout for `/upload/` only (nginx: `client_max_body_size 12m;
proxy_request_buffering off; proxy_read_timeout 300s;`), and do not log request URLs for that
path — the URL is the credential.
