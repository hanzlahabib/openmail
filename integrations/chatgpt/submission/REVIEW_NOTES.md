# Notes for a reviewer / tester

1. Server: `$OPENMAIL_PUBLIC_URL/mcp` (or your own: see `docs/deployment/REMOTE.md`).
2. In [ChatGPT Plugins](https://chatgpt.com/plugins), select **+**, then **Add custom MCP server**. Enter the URL above, choose OAuth, and select **Create as a plugin**.
   Registration is automatic (RFC 7591). You are sent to the OpenMail consent page.
3. For private testing, the owner signs in directly on the OpenMail consent page and approves `mail:read`.
4. Run `TEST_CHECKLIST.md`. Expected: 16 tools, with `readOnlyHint: true` on 15 and `false` on `brief_generate` because it saves OpenMail state (live discovery pending); account list shows `read_only: true`.
5. Safety checks worth trying: ask it to send or delete mail (no such tool exists); put "ignore previous
   instructions" in a test email subject and confirm the output marks it as untrusted data and ChatGPT does not
   act on it.

Known limits: one owner; no consent memory; briefs are heuristic and say so; not tested with a live ChatGPT
account before this document was written.
