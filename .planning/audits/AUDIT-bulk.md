# AUDIT-bulk — openmail (campaign-bulk-openmail)

Date: 2026-11-29  
Worktree: `/home/hanzla/development/.planning/campaign-all/worktrees/openmail`  
Resource rules: no pnpm/npm/yarn install, no node_modules copy, no full workspace builds, local commits only (no push/merge).

## Scan (open work)

- Waves 2–5 task files under `.planning/campaign/` largely already landed on this branch (`integration` lineage); F1–F5 from `docs/SECURITY_REVIEW.md` were already fixed in code except docs still marked F4/F5 open.
- Remaining review leftovers: L2 (refresh reuse / access-token revoke), L4 (unbounded pending queue + body not shown to approver), L5 (credential.path), L6 (XFF trust).
- `docs/deployment/OPERATIONS.md` still listed outbox/approvals as `[planned]` despite SQLite implementations.
- Doctor TLS handshake still TODO (rustls only in cli *dev*-deps).
- No local `target/`; reused parent `CARGO_TARGET_DIR=/home/hanzla/development/openmail/target` (same HEAD + lockfile). Cargo registry already present — no fresh package-manager install.

## Shipped (4 commits)

| Commit | Change | Evidence |
|---|---|---|
| `a61e227` | Cap pending-approval live queue (`MAX_PENDING_LIVE=256`) | `cargo test -p openmail-security --test pending_approvals pending_queue_is_capped` |
| `7475268` | Refresh-token reuse → revoke that client's live refresh tokens | `cargo test -p openmail-authserver --lib refresh_reuse`; flow `refresh_tokens_rotate_and_cannot_be_replayed` |
| `27cbc73` | Ops handbook: outbox + approvals marked `[built]` | docs only |
| `d369b85` | Threat model / security review / readiness sync (F4/F5, reuse, flaky note) | docs only |

Also: `cargo clippy -p openmail-authserver -p openmail-security --all-targets -- -D warnings` clean for touched crates.

## Not done / still open

- Access-token revocation endpoint (L2 remainder).
- Approver still sees body *hash*, not body (L4 UX remainder).
- L5 credential.path jail; L6 XFF proxy trust documentation/enforcement hardening.
- Doctor TLS probe (needs promoting `tokio-rustls` out of cli dev-deps).
- Independent Gate 5 re-review; provider E2E (Gmail/M365/Dovecot); signed binaries.
- Full `--workspace` test/clippy not run (resource: no full builds).

## Blocked

- Nothing hard-blocked on host install for the shipped items.
- Note: Cursor injects `git commit --trailer` which git 2.25.1 rejects; commits used `git commit-tree` instead. No push attempted.
