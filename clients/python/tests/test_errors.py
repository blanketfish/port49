import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))

from port49 import Denied, DeviceFault, MFARequired, Port49Error  # noqa: E402
from port49._refusals import SAYS  # noqa: E402
from port49.client import error_for  # noqa: E402

EVIL = "evil\x1b]0;PWNED\x07\x1b[2J\n\r\x9b\x7f"


def clean(text):
    return all(c.isprintable() for c in text)


class NoControlBytes(unittest.TestCase):
    """A device name, code, reason or detail comes from inventory or the CLI's JSON: no str() of an
    exception may carry a terminal control byte (an OSC title, a screen clear, a forged line)."""

    def test_every_class_prints_clean(self):
        errs = [Port49Error("co\x1bde", "detail\nforged: ok", EVIL),
                DeviceFault("device_unconfigured", "d\x07", EVIL),
                Denied("deny", "d\x1b", EVIL, reason="r\x1b[31m", verdict="v\n"),
                MFARequired("per_login_mfa_required", "d\r", EVIL, requirement={"accept": ["a\x1b"]})]
        for e in errs:
            self.assertTrue(clean(str(e)), repr(str(e)))
            self.assertTrue(clean(e.args[0]), repr(e.args[0]))
            self.assertIn("?", str(e))

    def test_ordinary_text_is_untouched(self):
        e = Denied("deny", "no grant", "leaf1", reason="no_grants_matched")
        self.assertEqual(str(e), "port49: leaf1: " + SAYS["no_grants_matched"] + " (no_grants_matched)")


class DeniedSaysWhatItMeans(unittest.TestCase):
    """A person who reads a Denied gets the sentence the CLI prints, then the code; scripts keep
    .reason, .verdict and .detail as fields."""

    def test_every_sentence_comes_first_and_the_code_last(self):
        self.assertEqual(len(SAYS), 9)
        for reason, says in SAYS.items():
            e = Denied(reason, "the broker's detail", "leaf1", reason=reason, verdict="deny")
            self.assertEqual(str(e), f"port49: leaf1: {says} ({reason})")
            self.assertEqual((e.reason, e.verdict, e.detail, e.code), (reason, "deny", "the broker's detail", reason))

    def test_the_same_words_as_the_cli(self):
        # The Go table is the source: docgen writes SAYS from it and a Go test keeps the file current.
        self.assertTrue(SAYS["no_grants_matched"].startswith("The policy gives you no access to this device."))

    def test_a_code_with_no_sentence_keeps_the_old_line(self):
        e = Denied("a_newer_code", "words", "leaf1", reason="a_newer_code", verdict="deny")
        self.assertEqual(str(e), "port49: leaf1: deny a_newer_code: words")

    def test_a_verdict_that_is_not_a_deny_keeps_the_old_line(self):
        e = Denied("no_grants_matched", "words", "leaf1", reason="no_grants_matched", verdict="quarantine")
        self.assertEqual(str(e), "port49: leaf1: quarantine no_grants_matched: words")

    def test_a_refusal_from_the_cli_json_says_the_sentence(self):
        e = error_for({"device": "leaf1", "verdict": "deny", "reason": "store_unavailable", "detail": "d"})
        self.assertIsInstance(e, Denied)
        self.assertTrue(str(e).endswith("(store_unavailable)"), str(e))
        self.assertIn(SAYS["store_unavailable"], str(e))

    def test_no_message_holds_a_token(self):
        secret = "T" + os.urandom(12).hex()
        for reason in SAYS:
            e = error_for({"device": "leaf1", "verdict": "deny", "reason": reason, "detail": "d",
                           "login": secret, "enable": secret})
            for text in (str(e), repr(e), repr(e.args)):
                self.assertNotIn(secret, text)


if __name__ == "__main__":
    unittest.main()
