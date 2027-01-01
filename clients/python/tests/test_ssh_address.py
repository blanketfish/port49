import os
import shutil
import stat
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from port49 import HostKeyError, hostkeys  # noqa: E402

BAD_ADDRESSES = [
    "127.0.0.1$(touch MARKER)",
    "127.0.0.1'$(touch MARKER)'",
    "127.0.0.1;touch MARKER",
    "127.0.0.1`touch MARKER`",
    "fe80::1%x'$(touch MARKER)'",
    "fe80::1%x y",
    "fe80::1%x\n",
    "fe80::1%",
    "fe80::1%é",
    "1.2.3.4%eth0",
    "leaf1.example.com",
    "127.0.0.1 -oProxyCommand=id",
    "127.0.0.1\n",
    "",
    "-oProxyCommand=id",
]
BAD_ADDRESSES_WITH_TEXT = [a for a in BAD_ADDRESSES if a]

BAD_USERNAMES = [
    "alice$(touch MARKER)", "alice;id", "alice`id`", "alice|id", "alice&id", "alice id", "alice'x", 'alice"x',
    "alice(x)", "alice{x}", "alice<x", "alice>x", "alice\\x", "alice\x01", "alice\x7f", "alice\x85", "alice\x1b[2J", "alice\n", "-oProxyCommand=id",
    "alice/x", "../x", "#x", "a*", "a?b", "a[b]", "a=b", "a,b", "a:b", "a%b", "a!b", "a^b", ".hidden", "@x", "+x", "jos\u00e9",
    "a\u2028b", "a\u202eb", "\uff04(id)", "",
]

GOOD_ADDRESSES = ["127.0.0.1", "10.0.0.1", "2001:db8::1", "::1", "::ffff:10.0.0.1", "fe80::1%lo", "fe80::1%eth0.100",
                  "fe80::1%br_0-a"]
GOOD_USERNAMES = ["alice", "a.b", "a_b", "a-b", "alice@example.com", "a+b", "A1", "_svc", "0day", "svc-backup2"]


class RulesTest(unittest.TestCase):
    def test_the_address_rule(self):
        for a in GOOD_ADDRESSES:
            self.assertTrue(hostkeys.valid_address(a), a)
        for a in BAD_ADDRESSES + [None, 5, b"127.0.0.1"]:
            self.assertFalse(hostkeys.valid_address(a), repr(a))

    def test_the_username_rules_on_the_list_the_go_commands_read(self):
        import ast
        path = os.path.join(os.path.dirname(__file__), "data", "usernames.tsv")
        with open(path, encoding="utf-8") as f:
            rows = [line.rstrip("\n").split("\t") for line in f if not line.startswith("#") and line.strip()]
        self.assertGreater(len(rows), 40)
        for quoted, strict, data in rows:
            name = ast.literal_eval(quoted)
            self.assertEqual(hostkeys.valid_username(name), strict == "1", repr(name))
            self.assertEqual(hostkeys.valid_username(name, handed_on=True), data == "1", repr(name))

    def test_the_username_rule(self):
        for u in GOOD_USERNAMES:
            self.assertTrue(hostkeys.valid_username(u), u)
        for u in BAD_USERNAMES + [None, 5]:
            self.assertFalse(hostkeys.valid_username(u), repr(u))


class LookupTakesOnlyWhatSSHMayBeGivenTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.kh = os.path.join(self.dir, "known_hosts")
        open(self.kh, "w").close()
        self.marker = os.path.join(self.dir, "ran")
        self.calls = os.path.join(self.dir, "calls")
        # An ssh that records each call and prints what lookup reads from `ssh -G`.
        self.fake = os.path.join(self.dir, "ssh")
        with open(self.fake, "w") as f:
            f.write("#!/bin/sh\necho \"$*\" >> '%s'\necho 'userknownhostsfile %s'\necho 'globalknownhostsfile /dev/null'\n"
                    % (self.calls, self.kh))
        os.chmod(self.fake, os.stat(self.fake).st_mode | stat.S_IXUSR)

    def config(self, *lines):
        path = os.path.join(self.dir, "ssh_config")
        head = ["IdentityFile none", "IdentityAgent none", f"UserKnownHostsFile {self.kh}", "GlobalKnownHostsFile /dev/null"]
        with open(path, "w", encoding="ascii") as f:
            f.write("\n".join([*head, *lines]) + "\n")
        return path

    def test_a_bad_address_starts_no_ssh(self):
        for a in BAD_ADDRESSES_WITH_TEXT:
            with self.subTest(address=a):
                with self.assertRaises(HostKeyError) as cm:
                    hostkeys.lookup("leaf1", a, username="alice", ssh=self.fake)
                self.assertEqual(cm.exception.code, "address")
                said = str(cm.exception)
                for want in ("the broker sent an address for leaf1 that is not an IP address",
                             "port49 did not start ssh", "Tell whoever runs port49", "misconfigured or broken into"):
                    self.assertIn(want, said)
                self.assertFalse(os.path.exists(self.calls))

    def test_a_device_with_no_address_is_not_called_a_break_in(self):
        with self.assertRaises(HostKeyError) as cm:
            hostkeys.lookup("leaf1", "", username="alice", ssh=self.fake)
        said = str(cm.exception)
        self.assertEqual(cm.exception.code, "address")
        self.assertIn("port49 has no address for leaf1", said)
        self.assertIn("device list", said)
        self.assertNotIn("broken into", said)
        self.assertFalse(os.path.exists(self.calls))

    def test_a_bad_username_starts_no_ssh(self):
        for u in BAD_USERNAMES:
            with self.subTest(username=u):
                with self.assertRaises(HostKeyError) as cm:
                    hostkeys.lookup("leaf1", "127.0.0.1", username=u, ssh=self.fake)
                self.assertEqual(cm.exception.code, "address")
                said = str(cm.exception)
                if u == "":
                    self.assertIn("the broker sent no username for leaf1", said)
                else:
                    self.assertIn("the username for leaf1 has a character ssh does not take", said)
                    self.assertIn("the policy sets the name", said)
                    self.assertNotIn("broken into", said)
                self.assertFalse(os.path.exists(self.calls))

    def test_the_refusal_names_the_character(self):
        said = hostkeys.hand_on_refusal("leaf1", "10.0.0.1", "o'brien")
        self.assertIn('the character "\'"', said)
        self.assertIn("the first character '-'", hostkeys.hand_on_refusal("leaf1", "10.0.0.1", "-x"))

    @unittest.skipUnless(shutil.which("ssh"), "needs OpenSSH's ssh")
    def test_the_real_ssh_runs_nothing_from_the_address_or_username(self):
        configs = {"Match exec": 'Match exec "/bin/true %h %r"', "ProxyCommand": "ProxyCommand /bin/true %r@%h %p"}
        for name, line in configs.items():
            for field in ("address", "quoted address", "username"):
                with self.subTest(config=name, field=field):
                    addr, user = "127.0.0.1", "alice"
                    if field == "address":
                        addr = f"127.0.0.1$(touch {self.marker})"
                    elif field == "quoted address":
                        addr = f"127.0.0.1'$(touch {self.marker})'"
                    else:
                        user = f"alice$(touch {self.marker})"
                    with self.assertRaises(HostKeyError):
                        hostkeys.lookup("leaf1", addr, username=user, ssh_config=self.config(line))
                    self.assertFalse(os.path.exists(self.marker))

    def test_plain_addresses_and_usernames_reach_ssh(self):
        for a in GOOD_ADDRESSES:
            for u in GOOD_USERNAMES:
                with self.subTest(address=a, username=u):
                    if os.path.exists(self.calls):
                        os.unlink(self.calls)
                    hostkeys.lookup("leaf1", a, username=u, ssh=self.fake)
                    with open(self.calls) as f:
                        got = f.read()
                    self.assertIn('HostName="' + a.replace("%", "%%") + '"', got)
                    self.assertIn("-l " + u, got)


if __name__ == "__main__":
    unittest.main()
