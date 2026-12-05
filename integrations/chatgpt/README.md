# Connecting OpenMail MCP to ChatGPT

Public OAuth discovery and client registration have been verified. Owner sign-in, live tool
discovery in ChatGPT, and directory submission are pending. See [VERIFICATION.md](VERIFICATION.md)
for observed results and [submission/CHECKLIST.md](submission/CHECKLIST.md) for owner steps.

## Example deployment

Every host-specific value comes from environment variables (`OPENMAIL_HTTP_PUBLIC_URL` on the server; this guide writes it as
`$OPENMAIL_PUBLIC_URL`). Nothing about a particular host is stored in this repository.

A typical setup (details in `docs/deployment/REMOTE.md`): an unprivileged `openmail` system user, a hardened systemd
unit, in-process TLS on `127.0.0.1:8765`, and a reverse proxy with a Let's Encrypt certificate publishing
`$OPENMAIL_PUBLIC_URL/mcp`. Check from outside: valid TLS, `/healthz` 200, `/mcp` 401 without a token.
Keep the connected mailbox read-only, and prefer a dedicated mailbox over your main one.

**ChatGPT needs OAuth, and OpenMail now ships its own authorization server** (free, self-hosted, no third-party IdP):
see "Built-in OAuth authorization server" in `docs/deployment/REMOTE.md`. Enable it by replacing the token file with
`OPENMAIL_OAUTH_OWNER_PASSWORD_HASH_FILE` in `/etc/openmail/env` and restarting the service. Then add
`$OPENMAIL_PUBLIC_URL/mcp` as a custom MCP server in ChatGPT (developer mode), choose OAuth with dynamic client
registration, approve on the OpenMail consent page, and run [TEST_CHECKLIST.md](TEST_CHECKLIST.md).
Server-side OAuth tests cover a real HTTPS listener. Live ChatGPT sign-in is pending.

## Add OpenMail to ChatGPT

1. Configure built-in OAuth using the [remote deployment guide](../../docs/deployment/REMOTE.md).
   Expose the MCP endpoint over HTTPS and configure a read-only test mailbox.
2. In [ChatGPT Plugins](https://chatgpt.com/plugins), select **+**, then **Add custom MCP server**.
   Enter **OpenMail**, a description, and the full HTTPS endpoint ending in `/mcp`.
3. Choose **OAuth** and use dynamic client registration. Select **Create as a plugin**.
   When prompted (which can happen on the first tool call), complete consent on the OpenMail sign-in page and approve `mail:read`.
4. Review the discovered tools, install the plugin, and select **@OpenMail** in a new chat.
   Run the [connection checklist](TEST_CHECKLIST.md).

Workspace policies apply. See the [OpenAI connection guide](https://developers.openai.com/plugins/deploy/connect-chatgpt).

## Recommended tool subset and permissions

Default posture: **read-only plus briefs, send OFF.**

| Capability | Recommendation |
|---|---|
| List/search/read messages and folders | ON (read-only account) |
| Briefs (read-only summaries) | ON |
| Organize (move/flag), drafts | OFF unless you explicitly need them |
| **Send** | **OFF.** Not enabled by `read_only = true`; also requires `permissions.send = true` plus SMTP config. Even if enabled later, rely on OpenMail's server-side approval policy, not on ChatGPT's confirmation prompts. |
| Delete | OFF |

Enforcement lives in `openmail-security` and the account config, not in tool descriptions or in
ChatGPT's UI. Prefer a dedicated low-privilege mailbox or an app-password/OAuth scope that cannot
send, so a policy bug cannot become an outgoing message. Compare the discovered tools with the [expected deployment inventory](submission/LISTING.md#expected-tools-with-mailread).

## Prompt injection

Mail bodies are attacker-controlled text and the model reads them. OpenMail wraps mailbox text as
untrusted, but a ChatGPT session can still be steered by a hostile email. Keeping send/delete OFF is
the main mitigation. Do not combine this connection with other tools that can exfiltrate data
(web browsing, other write-capable connectors) in the same conversation.

## Privacy and data disclosure

- Message content returned by tool calls (headers, snippets, bodies, attachment text) is sent to
  OpenAI as conversation context and is then handled under your OpenAI plan's data terms
  (retention, training and admin-visibility settings differ by plan; read them, they were not
  verified here).
- Workspace admins may see connector configuration and, depending on plan, logs. Third-party
  recipients' mail is included in what you disclose; check your employer policy and local law
  before connecting a work mailbox.
- OpenMail itself sends no telemetry (verify with your build); it stores mail credentials via env or
  keyring, never in the config file, and nothing in this guide requires sharing them with OpenAI.
- Limit exposure: restrict the account/scope, use a test mailbox first, and revoke the OAuth grant
  and rotate credentials when finished.

## Briefs and scheduling

ChatGPT has no OpenMail-specific scheduling here. Briefs are produced by `openmail-mcp brief ...`
(and delivered by OpenMail's own scheduler where configured), not by ChatGPT. Do not expect ChatGPT
to run a brief on a timer. Whether ChatGPT offers any generic scheduled-task feature that can call a
custom MCP server: UNVERIFIED and not claimed.

## Verification

The built-in OAuth server lives in `crates/openmail-authserver` and has server-side tests.
The [verification record](VERIFICATION.md) describes earlier tests with generic MCP clients.
Live ChatGPT verification and directory submission are pending.
