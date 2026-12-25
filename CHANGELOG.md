# Changelog

All notable changes are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project aims to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

No release has been published yet; everything below is unreleased work in progress.

## [Unreleased]

### Added
- Outgoing attachments (see `docs/attachments/`): new `openmail-attach` crate (SQLite registry, private blob store, content policy, optional ClamAV via clamd, one-time upload sessions, quotas, expiry/GC); MCP tools `mail_upload_attachment`, `mail_create_attachment_upload`, `mail_finalize_attachment_upload`, `mail_list_uploaded_attachments`, `mail_get_attachment_status`, `mail_delete_uploaded_attachment`, `mail_reuse_received_attachment`; `attachments` on `mail_create_draft`, `mail_update_draft`, `mail_prepare_reply`, `mail_send_approved`; forward attachment selection; capability-URL upload route and browser page; `openmail-mcp attachments` operator commands; inline images; attachment manifest (name, type, size, SHA-256, scan) in owner approvals; exact-bytes Sent copy with durable retry.
- Cargo workspace (Rust 1.100, edition 2024) with crates: `openmail-core`, `openmail-imap`, `openmail-smtp`, `openmail-security`, `openmail-mcp`, `openmail-briefs`, `openmail-cli`, `openmail-oauth`, `openmail-remote`, `openmail-observe`. Several crates are partial; see `docs/ARCHITECTURE.md` for per-crate status.
- Core domain models, TOML config validation (accounts default to read-only), append-only error codes and `MessageRef`.
- `openmail-mcp` CLI command surface (clap): init, doctor, accounts, serve, brief.
- Provider setup pages and compatibility matrix; protocol compatibility research.
- Checksum-verified installers, upgrade with rollback, and uninstall scripts (shell and PowerShell).
- CI workflows: fmt, clippy, cross-OS tests, MSRV, cargo-deny, cargo-audit, docs; Dependabot.
- Contributor documentation, issue and pull request templates, Code of Conduct.

### Fixed
- Updating a draft through OpenMail no longer silently drops attachments it already held.
- Configured attachment limits (`OPENMAIL_ATTACH_MAX_*`) now also apply to the SMTP client and drafts, which kept built-in defaults; `OPENMAIL_ATTACH_MAX_COUNT` above the hard ceiling of 25 is a startup error.
- A message that is too large or otherwise unsendable is refused before the owner's single-use approval is requested or consumed.
- Attachments are always base64-encoded; ASCII text parts (CSV) could previously lose a trailing newline in transit.

### Security
- Attachment content is bound into the approval hash (name, type, SHA-256, inline flag); a swapped, renamed, added or removed file invalidates the approval. Files are re-hashed at send time.
- Accounts are read-only by default; sends are designed to require explicit approval. Not yet independently audited.
