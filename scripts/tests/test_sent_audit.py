import importlib.util
import pathlib
import unittest

spec = importlib.util.spec_from_file_location(
    "sent_audit", pathlib.Path(__file__).resolve().parents[1] / "sent-audit.py")
sa = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sa)


class SentAudit(unittest.TestCase):
    def test_parse_list_quoted_and_nil(self):
        self.assertEqual(sa.parse_list_line('(\\HasNoChildren \\Sent) "/" "Sent Items"'),
                         (["\\HasNoChildren", "\\Sent"], "/", "Sent Items"))
        self.assertEqual(sa.parse_list_line('() NIL INBOX')[1:], (None, "INBOX"))

    def test_special_use_wins(self):
        lines = ['(\\HasNoChildren) "/" "INBOX"', '(\\Sent) "." "Archive.Out"', '() "." "Sent"']
        self.assertEqual(sa.sent_folders(lines), ["Archive.Out"])

    def test_conventional_name_nested(self):
        self.assertEqual(sa.sent_folders(['() "." "INBOX.Sent"', '() "." "INBOX"']), ["INBOX.Sent"])

    def test_inbox_only_means_no_sent(self):
        self.assertEqual(sa.sent_folders(['(\\HasNoChildren) "/" "INBOX"']), [])

    def test_noselect_sent_skipped(self):
        self.assertEqual(sa.sent_folders(['(\\Noselect) "/" "Sent"']), [])

    def test_reconcile_case_insensitive(self):
        sent = {sa.digest("A@x.com")}
        self.assertEqual(sa.reconcile(["a@x.com", "b@x.com"], sent), (["a@x.com"], ["b@x.com"]))


if __name__ == "__main__":
    unittest.main()
