#!/usr/bin/env python3
"""Read-only, sanitized Sent-history audit for one mailbox.

Usage:
  IMAP_HOST=.. IMAP_USER=.. IMAP_PASS=.. python3 sent-audit.py [--expected FILE]

IMAP_PASS must come from the environment, never from argv or a file in the repo.
Folders are opened with EXAMINE (read-only) and only header fields are fetched
with BODY.PEEK, so no flags change and no bodies are read.

Output: folder LIST (names/flags), per-Sent-folder count and date range, and
sha256-truncated Message-ID/recipient hashes. With --expected FILE (one
recipient address per line) it also prints which expected recipients appear in
Sent (by hash) and which are MISSING; missing recipients must stay on hold.
If no Sent folder is found it says so and exits 2: that is not evidence of
"never sent", it means the history is unrecoverable from this mailbox.
"""
import argparse
import email
import email.utils
import hashlib
import imaplib
import os
import re
import sys

LIST_RE = re.compile(r'^\((?P<flags>[^)]*)\)\s+(?P<delim>"[^"]*"|NIL)\s+(?P<name>.+)$')
SENT_NAMES = {"sent", "sent items", "sent mail", "sent messages"}


def digest(value):
    return hashlib.sha256(value.strip().lower().encode()).hexdigest()[:12]


def parse_list_line(line):
    """Return (flags, delimiter, name) for one IMAP LIST response line."""
    m = LIST_RE.match(line.strip())
    if not m:
        return None
    name = m.group("name").strip()
    if name.startswith('"') and name.endswith('"'):
        name = name[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    delim = m.group("delim")
    delim = None if delim == "NIL" else delim.strip('"')
    return m.group("flags").split(), delim, name


def sent_folders(list_lines):
    """Folders carrying \\Sent special-use, else conventional Sent names."""
    parsed = [p for p in map(parse_list_line, list_lines) if p]
    special = [n for f, _, n in parsed if "\\sent" in [x.lower() for x in f]]
    if special:
        return special
    out = []
    for f, d, n in parsed:
        leaf = n.rsplit(d, 1)[-1] if d else n
        if leaf.lower() in SENT_NAMES and "\\noselect" not in [x.lower() for x in f]:
            out.append(n)
    return out


def reconcile(expected, sent_recipient_hashes):
    """Split expected addresses into (found, missing) by recipient hash."""
    found, missing = [], []
    for addr in expected:
        (found if digest(addr) in sent_recipient_hashes else missing).append(addr)
    return found, missing


def read_expected(path):
    with open(path, encoding="utf-8") as fh:
        return sorted({ln.strip().lower() for ln in fh if ln.strip() and not ln.startswith("#")})


def audit_folder(conn, name):
    typ, _ = conn.select('"%s"' % name.replace('"', '\\"'), readonly=True)
    if typ != "OK":
        print(f"FOLDER {name}: cannot open read-only")
        return None
    _, data = conn.search(None, "ALL")
    ids = data[0].split()
    print(f"FOLDER {name}: {len(ids)} messages")
    hashes, dates, seen = set(), [], set()
    for i in ids:
        _, r = conn.fetch(i, "(BODY.PEEK[HEADER.FIELDS (MESSAGE-ID DATE TO CC BCC)])")
        g = email.message_from_bytes(r[0][1])
        addrs = [a for _, a in email.utils.getaddresses(
            [g.get("To", ""), g.get("Cc", ""), g.get("Bcc", "")]) if a]
        mid = digest(g.get("Message-ID", ""))
        dup = "DUP" if mid in seen else ""
        seen.add(mid)
        hashes.update(digest(a) for a in addrs)
        dates.append(g.get("Date", ""))
        print(",".join([mid, g.get("Date", ""), ";".join(digest(a) for a in addrs), dup]))
    return hashes, dates


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--expected", help="file of recipient addresses to check against Sent")
    args = ap.parse_args(argv)
    for var in ("IMAP_HOST", "IMAP_USER", "IMAP_PASS"):
        if not os.environ.get(var):
            print(f"{var} must be set in the environment", file=sys.stderr)
            return 1
    conn = imaplib.IMAP4_SSL(os.environ["IMAP_HOST"])
    conn.login(os.environ["IMAP_USER"], os.environ["IMAP_PASS"])
    try:
        _, lines = conn.list()
        lines = [x.decode(errors="replace") for x in lines if x]
        print("LIST:")
        for ln in lines:
            print("  " + ln)
        folders = sent_folders(lines)
        if not folders:
            print("RESULT: no Sent folder exposed; history NOT recoverable here. HOLD all affected recipients.")
            return 2
        all_hashes = set()
        for name in folders:
            res = audit_folder(conn, name)
            if res:
                all_hashes |= res[0]
        if args.expected:
            found, missing = reconcile(read_expected(args.expected), all_hashes)
            print(f"RECONCILE: expected={len(found) + len(missing)} in_sent={len(found)} missing={len(missing)}")
            for addr in missing:
                print("MISSING " + digest(addr))
    finally:
        conn.logout()
    return 0


if __name__ == "__main__":
    sys.exit(main())
