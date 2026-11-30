# Mail delivery health — separate workstream (not attachments)

Status: **no findings are claimed.** Auditing SPF, DKIM, DMARC alignment and reverse DNS needs the
live sending domain's DNS and the mail server's signing configuration. This work had neither, and
the owner's rule is that live DNS, signing keys and mail-server configuration are not read or
changed without authorization. Attachment support does not change any of them.

What attachments *do* affect, and what was verified in code and tests:

| Concern | Result |
|---|---|
| Message-ID domain | `<uuid@account-domain>`; unchanged, so replies and bounces align with the sending identity. |
| Envelope vs header sender | `validate_sender` still requires From to be the account address or a configured alias. |
| 8-bit content | Attachments are always base64 (7-bit safe); `raw.is_ascii()` holds for every message built in tests, so no `8BITMIME` dependency is introduced by files. |
| Size limits | Rendered messages are capped (default 25 MiB encoded) and SMTP `552` maps to `MESSAGE_TOO_LARGE`. lettre does not expose the server's advertised `SIZE`, so the cap is configuration, not discovery. Check the real provider limit (Gmail/Outlook: 25 MiB; many hosts: 10–20 MiB). |
| DKIM body hash | DKIM signs what the relay receives. OpenMail submits one finished message and does not rewrite it afterwards, so signing sees the same bytes the Sent copy stores (minus headers the relay adds). |

## Checklist for the operator (read-only commands, run by the domain owner)

```bash
dig +short TXT example.com | grep -i spf            # one SPF record, ends in ~all or -all
dig +short TXT default._domainkey.example.com       # DKIM selector published; key length ≥ 2048
dig +short TXT _dmarc.example.com                   # p=none → quarantine → reject, with rua=
dig +short -x <sending IP>                          # PTR resolves to the mail hostname
dig +short <mail hostname>                          # …and that name resolves back to the IP
```

Send a test message from the real account to a mailbox you control and read the
`Authentication-Results` header (`spf=pass`, `dkim=pass`, `dmarc=pass`). A `dkim=fail` with
`body hash did not verify` points at something modifying the message after signing (a relay,
a footer injector); `dkim=none` means the sender is not signing. Neither is caused by attachments.

Fixing any of this is a separate change that needs the owner's explicit go-ahead.
