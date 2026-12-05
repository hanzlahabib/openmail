# ChatGPT integration: local verification record

Date: 2026-11-19. Build: `openmail-mcp 0.1.0` (branch `integration`, debug build).
**A real ChatGPT connection was NOT tested** (needs a public HTTPS endpoint and the owner's
account). Nothing is published to any directory. ChatGPT-native scheduling is not relied on.
This file records only what was run locally with generic MCP clients.

This historical run predates built-in OAuth. See the [connection guide](README.md) for current setup.

## Public OAuth smoke test (2026-11-20)

Observed over public HTTPS without credentials. The deployment origin is represented by
`$OPENMAIL_PUBLIC_URL`. Responses below show selected fields.

| Request | HTTP | Observed response |
|---|---:|---|
| GET `/.well-known/oauth-protected-resource` | 200 | Resource `$OPENMAIL_PUBLIC_URL/mcp`, issuer list `[$OPENMAIL_PUBLIC_URL]`, scope `mail:read`, bearer method `header`. |
| GET `/.well-known/oauth-authorization-server` | 200 | Issuer `$OPENMAIL_PUBLIC_URL`, endpoints `/authorize`, `/token`, `/register`, and `/jwks.json` at that origin. PKCE `S256`, authorization response issuer supported, grants `authorization_code` and `refresh_token`, response type `code`, token endpoint auth `none`, scope `mail:read`. |
| GET `/jwks.json` | 200 | One EC signing key, `P-256`, `ES256`, use `sig`. |
| POST `/mcp` without a token | 401 | `WWW-Authenticate: Bearer resource_metadata="$OPENMAIL_PUBLIC_URL/.well-known/oauth-protected-resource"`. |
| POST `/register` | 201 | Echoed `https://chatgpt.com/connector_platform_oauth_redirect` and `token_endpoint_auth_method: none`. Created one public test client. Client identifier omitted. |

After the owner completed reconnection, ChatGPT showed a primary OAuth account. Refreshing
the plugin tools and opening its details showed the expected 16 tool names under Read.
That reflects the deployed build. The local source now marks `brief_generate` as state-changing
because it persists brief data. Refresh again after deploying the updated build.
Authenticated IMAP reads and the original conversation's linked-account error are **UNVERIFIED**.

## OpenAI requirements checked (2026-11-20)

| Area | Current requirement and verification |
|---|---|
| Connection | Public HTTPS Streamable HTTP or an eligible Secure MCP Tunnel for private testing. Manage custom servers in ChatGPT Plugins. Workspace entitlement and permissions are **UNVERIFIED** for the owner. [Connect and test](https://developers.openai.com/plugins/deploy/connect-chatgpt) |
| OAuth | Protected-resource metadata and challenge, authorization-server discovery, authorization code with PKCE S256, and validation of issuer, audience, expiry and scopes. Preserve `resource` through the OAuth flow and bind the token audience. DCR is supported alongside CIMD and preconfigured clients. Discovery and DCR verified above. [Authentication](https://developers.openai.com/plugins/build/auth) |
| Callback | Use the exact URI in the connection management page. RFC 9207 issuer identification uses the stable callback checked above. Otherwise ChatGPT uses `https://chatgpt.com/connector/oauth/{callback_id}`. Actual browser redirect and returned `iss` are **UNVERIFIED**. [Authentication](https://developers.openai.com/plugins/build/auth#redirect-url) |
| Tool annotations | For public review, declare accurate `readOnlyHint`, `destructiveHint`, and `openWorldHint`. Check actual tool behavior and scanned annotations, including any persistence or external provider calls from brief generation. Live annotations are **UNVERIFIED**. [MCP review](https://developers.openai.com/plugins/deploy/app-review) |
| Data and scheduling | Owner plan-specific data terms and scheduled use of a custom MCP server are **UNVERIFIED**. |

## Historical local verification (2026-11-19)

## Rig
- GreenMail via `scripts/test-infra.sh up` (alice/bob, seeded). GreenMail's IMAPS uses its own cert
  and the client has no insecure-TLS option, so a ~20-line Python TLS proxy (private test CA,
  `localhost`, port 13994 -> 13143) fronts IMAP; the binary trusts it via `SSL_CERT_FILE=ca.pem`.
- Test CA + leaf cert for `localhost`/`127.0.0.1` (generated with Python `cryptography`, 2-day
  validity), 32-byte random token file mode 600. All scratch files lived outside the repo.
- Config: two accounts `alice`, `bob`, `credential = { kind = "env" }`, default `read_only` (no write permissions).
- Server (static-bearer mode):
  ```sh
  OPENMAIL_HTTP_TLS_CERT=srv.pem OPENMAIL_HTTP_TLS_KEY=srv.key \
  OPENMAIL_HTTP_AUTH_TOKEN_FILE=token OPENMAIL_HTTP_PUBLIC_URL=https://localhost:8765 \
  OPENMAIL_HTTP_STATIC_ACTIONS=read SSL_CERT_FILE=ca.pem OPENMAIL_T42_ALICE=... OPENMAIL_T42_BOB=... \
  openmail-mcp serve --transport http --bind 127.0.0.1:8765 --config config.toml
  ```
- Clients: (1) a Python `httpx` script speaking raw Streamable HTTP (initialize, initialized,
  tools/list, tools/call); (2) **MCP Inspector CLI** `npx @modelcontextprotocol/inspector@0.17.2 --cli
  https://localhost:8765/mcp --transport http --header "Authorization: Bearer $TOKEN" --method tools/list`
  (user-local via npx, `NODE_EXTRA_CA_CERTS=ca.pem`). No rmcp client was run against the real binary
  here; rmcp is the client in `crates/openmail-remote/tests/https_e2e.rs` (below).

## Results (actual output, trimmed)
| # | Check | Result |
|---|---|---|
| 1 | `serve --transport http` without TLS/auth env | exit 1: `error: refusing --transport http without TLS: set OPENMAIL_HTTP_TLS_CERT and OPENMAIL_HTTP_TLS_KEY` |
| 2 | Binds loopback only; plain HTTP not served | `ss -ltn`: `127.0.0.1:8765`; `curl http://localhost:8765/healthz` -> connection failure (000) |
| 3 | `GET /healthz`, `/readyz` over TLS | 200 `ok`, 200; unknown path 404 |
| 4 | No token | `401`, `www-authenticate: Bearer resource_metadata="https://localhost:8765/.well-known/oauth-protected-resource"` |
| 5 | Wrong token | `401`, `www-authenticate: Bearer error="invalid_token", resource_metadata="..."` |
| 6 | `GET /.well-known/oauth-protected-resource` (no token) | 200 `{"resource":"https://localhost:8765/mcp","authorization_servers":["https://localhost:8765/"],"scopes_supported":[],"bearer_methods_supported":["header"]}` |
| 7 | `Origin: https://evil.example` with valid token / without token | `403 origin not allowed` in both cases |
| 8 | `Host: evil.example` with valid token (DNS rebinding) | `403 Forbidden: Host header is not allowed` |
| 9 | `initialize` with token | 200, `mcp-session-id` header, SSE body, `protocolVersion 2025-03-26`, `serverInfo openmail-mcp 0.1.0` (Inspector negotiated 2025-11-25) |
| 10 | `tools/list` (Python client and Inspector CLI, same result) | 11 tools, all read: `mail_get_attachment, mail_get_folder_status, mail_get_headers, mail_get_message, mail_get_thread, mail_list_accounts, mail_list_attachments, mail_list_folders, mail_list_messages, mail_search_messages, mail_test_connection`. No draft/send/delete/organize tool (accounts have no write permissions). Every tool has `readOnlyHint: true`. |
| 11 | Read tools against real IMAP (GreenMail) | `mail_list_accounts` returns alice+bob with `read_only:true`, all permissions false; `mail_list_messages {account:alice,folder:INBOX,limit:2}` returns real seeded messages with `_notice` untrusted-content banner; `mail_list_folders alice` returns INBOX |
| 12 | Unknown account | `isError`, `ACCESS_DENIED: access to account 'nope' denied` |
| 13 | Unknown/foreign session id | `404 Session not found` |
| 14 | Inspector without a token | `Failed to connect to MCP server: Streamable HTTP error: Error POSTing to endpoint` (401) |

Static-bearer mode grants **every configured account**, so "token for a restricted principal sees
only its accounts" cannot be shown there. It needs JWT mode, whose JWKS fetch refuses loopback,
non-https and single-label hosts (SSRF guard, `validate_jwks_url`), so JWT mode cannot be run
against a local JWKS through the real binary. That property is covered in-process instead:
`cargo test -p openmail-remote --test https_e2e` -> 9 passed, including
`principal_limited_to_one_account_cannot_reach_the_other`, `a_session_cannot_be_used_by_another_principal`,
`disallowed_origin_is_rejected_even_with_a_valid_token`, `unauthenticated_and_bad_tokens_get_401_with_challenge`,
`protected_resource_metadata_and_probes_need_no_token`, `plaintext_http_is_not_served_and_untrusted_ca_is_refused`
(real rmcp client, real TLS, ES256 JWTs against a fixed JWKS; backend is an in-memory double).
Expired / wrong-audience JWT rejection is unit-tested in `openmail-remote/src/auth.rs`, not run via the binary.

## Findings from this run
1. The protected-resource metadata in static mode names **itself** as `authorization_servers`;
   there is no authorization server behind it and `/.well-known/oauth-authorization-server`
   returns 404. An OAuth client following the metadata would dead-end. In JWT mode the issuer
   comes from config.
2. The `401` challenge carries `resource_metadata` but no `scope` parameter.
3. Nothing was verified for: OAuth authorization-code flow, dynamic client registration / CIMD,
   token refresh/revocation, a real IdP, a public hostname/proxy, `/mcp` behind Caddy/nginx.
