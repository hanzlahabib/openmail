# OpenMail ChatGPT setup and publication checklist

OpenMail is self-hosted and single-owner. The supported setup is a private custom MCP plugin
connected to the owner's deployment.

## Private setup

| Field or check | Status | Value or remaining work |
|---|---|---|
| Name | DONE | OpenMail |
| Description | DONE | Search and read your self-hosted mailbox and get inbox briefs. |
| MCP endpoint | DONE | `$OPENMAIL_PUBLIC_URL/mcp`; public discovery and unauthenticated challenge verified. |
| Authentication and scope | DONE | OAuth with DCR, authorization code with PKCE S256, `mail:read`. See [VERIFICATION.md](../VERIFICATION.md). |
| ChatGPT workspace permissions | BLOCKED-ON-OWNER | Sign in to the target workspace and confirm it allows custom MCP servers. |
| Owner consent | BLOCKED-ON-OWNER | Approve `mail:read` on the OpenMail consent page. |
| Live tools and annotations | BLOCKED-ON-OWNER | Compare the discovered tools with [LISTING.md](LISTING.md). Expected 16 with `readOnlyHint: true`. |
| Mailbox functional tests | BLOCKED-ON-OWNER | Provision a dedicated read-only test mailbox with sample messages and run [TEST_CHECKLIST.md](../TEST_CHECKLIST.md). |
| Public upload, review and publish | NOT-APPLICABLE | Private installation uses ChatGPT Plugins directly. |

## Public directory requirements

Public distribution would also need a supported way for directory users to connect their own mailbox
without sharing an owner account. Plan issuer, callback, and mailbox isolation around that distribution model.

| Field or check | Status | Value or remaining work |
|---|---|---|
| Listing name and description draft | DONE | See [LISTING.md](LISTING.md). |
| Category | DONE | Productivity candidate. Confirm the exact dashboard category at upload. |
| Developer identity and organization | BLOCKED-ON-OWNER | Select an eligible verified developer identity and project. |
| Publisher, website and support | BLOCKED-ON-OWNER | Confirm public publisher metadata and support contact or URL. |
| Privacy policy | BLOCKED-ON-OWNER | Confirm a public operator policy covers the distributed deployment and mailbox data handling. |
| Icons and listing images | BLOCKED-ON-OWNER | Supply required package assets and directory screenshots. |
| Versioned ZIP and MCP configuration | BLOCKED-ON-OWNER | Choose the distribution model and provide public HTTPS MCP configuration, manifest and assets. |
| Domain verification | BLOCKED-ON-OWNER | Publish the dashboard challenge at the required HTTPS well-known path and verify the domain. |
| OAuth and tool scan | BLOCKED-ON-OWNER | Connect the review deployment, scan tools, and record accurate annotations and justifications for each tool. |
| Reviewer access | BLOCKED-ON-OWNER | Provide a dedicated reviewer login with sample mailbox data in the secure Review details form. |
| Review cases and walkthrough | BLOCKED-ON-OWNER | Complete and run five positive and three negative cases, record the walkthrough, and provide its accessible URL. |
| Release notes and publication options | BLOCKED-ON-OWNER | Approve release notes, availability and any translations. |
| Optional UI, onboarding skill and commerce | NOT-APPLICABLE | The current integration provides mailbox tools without those features. |
| Policy attestations, review and publication | BLOCKED-ON-OWNER | Resolve dashboard checks, submit for review, and publish the approved version. |

See OpenAI's [submission guide](https://developers.openai.com/plugins/deploy/submission),
[MCP review requirements](https://developers.openai.com/plugins/deploy/app-review), and
[submission validation reference](https://developers.openai.com/plugins/deploy/submission-errors).
