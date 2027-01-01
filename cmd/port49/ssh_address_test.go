//go:build linux

package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/broker/api"
)

// quietSSH keeps the real ssh away from the user's own files: its -F config is
// the rig's, and no identity is loaded and no agent is asked.
var quietSSH = []string{"IdentityFile none", "IdentityAgent none"}

// lowerTempDir is a private directory whose path has no capital letter: ssh
// lowercases a host name before it expands %h.
func lowerTempDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "sshaddr")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	if d != strings.ToLower(d) {
		t.Skipf("TMPDIR %s has a capital letter", d)
	}
	return d
}

// recordingSSH is an ssh stand-in that appends every call but -V to a file and
// exits 0; it returns the file's path.
func recordingSSH(t *testing.T, r *sshRig) string {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "calls")
	script := "#!/bin/sh\n" +
		"if [ \"$1\" = -V ]; then echo 'OpenSSH_10.2p1, OpenSSL 3.5.5' >&2; exit 0; fi\n" +
		"echo \"$*\" >> '" + log + "'\n" +
		"if [ \"$1\" = -G ]; then echo 'userknownhostsfile " + r.known + "'; fi\n" +
		"exit 0\n"
	fake := filepath.Join(dir, "ssh")
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	r.flags[1] = fake
	return log
}

func recorded(log string) string {
	b, _ := os.ReadFile(log)
	return string(b)
}

var badAddresses = []string{
	"127.0.0.1$(touch MARKER)",
	"127.0.0.1'$(touch MARKER)'",
	"127.0.0.1;touch MARKER",
	"127.0.0.1`touch MARKER`",
	"fe80::1%x'$(touch MARKER)'",
	"fe80::1%x y",
	"fe80::1%",
	"leaf1.example.com",
	"127.0.0.1 -oProxyCommand=id",
	"127.0.0.1\n",
	"",
	"-oProxyCommand=id",
}

var badUsernames = []string{
	"alice$(touch MARKER)",
	"alice;id",
	"alice`id`",
	"alice|id",
	"alice&id",
	"alice id",
	"alice'x",
	"alice\"x",
	"alice(x)",
	"alice{x}",
	"alice<x",
	"alice>x",
	"alice\\x",
	"alice/x",
	"../x",
	"#x",
	"a*",
	"a?b",
	"a[b]",
	"a=b",
	"a,b",
	"a:b",
	"a%b",
	"a!b",
	"a^b",
	".hidden",
	"@x",
	"+x",
	"jos\u00e9",
	"a\u2028b",
	"a\u202eb",
	"alice\x01",
	"alice\x7f",
	"alice\u0085",
	"alice\x1b[2J",
	"-oProxyCommand=id",
	"",
}

// Nothing the broker sends as an address reaches ssh unless it is an IP
// address with a plain zone: no ssh process is started, not even `ssh -G`.
func TestSSHTakesOnlyAnIPAddress(t *testing.T) {
	for _, bad := range badAddresses {
		t.Run(bad, func(t *testing.T) {
			dev := startDeviceSSH(t, []string{"password"}, "LOGINTOKEN", 0)
			item := sshPermit
			item.Address = bad
			r := newSSHRig(t, dev, item, 0, dev.key)
			log := recordingSSH(t, r)
			code, out, errb := r.run(t, "leaf1")
			tokenNowhere(t, out, errb)
			if code != 1 || recorded(log) != "" {
				t.Fatalf("code %d, ssh calls %q, stderr %q", code, recorded(log), errb)
			}
			wants := []string{"port49 ssh: the broker sent an address for leaf1 that is not an IP address",
				"port49 did not start ssh", "Tell whoever runs port49", "misconfigured or broken into"}
			if bad == "" {
				wants = []string{"port49 ssh: port49 has no address for leaf1", "device list", "port49 did not start ssh"}
				if strings.Contains(errb, "broken into") {
					t.Errorf("a device with no address is called a break-in: %q", errb)
				}
			}
			for _, want := range wants {
				if !strings.Contains(errb, want) {
					t.Errorf("stderr lacks %q: %q", want, errb)
				}
			}
			if strings.ContainsAny(strings.TrimSuffix(errb, "\n"), "\x1b\n\x01") {
				t.Errorf("stderr holds a control character: %q", errb)
			}
		})
	}
}

func TestSSHTakesOnlyASafeUsername(t *testing.T) {
	for _, bad := range badUsernames {
		t.Run(bad, func(t *testing.T) {
			dev := startDeviceSSH(t, []string{"password"}, "LOGINTOKEN", 0)
			item := sshPermit
			item.Username = bad
			r := newSSHRig(t, dev, item, 0, dev.key)
			log := recordingSSH(t, r)
			code, out, errb := r.run(t, "leaf1")
			tokenNowhere(t, out, errb)
			if code != 1 || recorded(log) != "" {
				t.Fatalf("code %d, ssh calls %q, stderr %q", code, recorded(log), errb)
			}
			wants := []string{"port49 ssh: the username for leaf1 has a character ssh does not take", "the policy sets the name",
				"port49 did not start ssh"}
			if bad == "" {
				wants = []string{"port49 ssh: the broker sent no username for leaf1", "broken into"}
			} else if strings.Contains(errb, "broken into") {
				t.Errorf("a name the policy sets is called a break-in: %q", errb)
			}
			for _, want := range wants {
				if !strings.Contains(errb, want) {
					t.Errorf("stderr lacks %q: %q", want, errb)
				}
			}
			if strings.ContainsAny(strings.TrimSuffix(errb, "\n"), "\x1b\n\x01") {
				t.Errorf("stderr holds a control character: %q", errb)
			}
		})
	}
}

// With the real ssh and its own config: a hostile address or username makes
// no marker file, whatever the operator's ProxyCommand, ProxyJump or Match exec
// expands. Every config here ends in a ProxyCommand that connects nowhere, so
// no connection is tried for the address even if its check were gone.
func TestSSHRunsNothingFromTheBrokersAddressOrUsername(t *testing.T) {
	configs := map[string][]string{
		"ProxyCommand": {"ProxyCommand /bin/true %r@%h %p"},
		"ProxyJump":    {"Host jumpbox", "  ProxyCommand /bin/true", "Host leaf1", "  ProxyJump jumpbox"},
		"Match exec":   {`Match exec "/bin/true %h %r"`, "  ProxyCommand /bin/true"}, // nothing connects, whatever the address says
	}
	for name, cfg := range configs {
		for _, field := range []string{"address", "quoted address", "username"} {
			t.Run(name+"/"+field, func(t *testing.T) {
				marker := filepath.Join(lowerTempDir(t), "ran")
				dev := startDeviceSSH(t, []string{"password"}, "LOGINTOKEN", 0)
				item := sshPermit
				switch field {
				case "address":
					item.Address = "127.0.0.1$(touch " + marker + ")"
				case "quoted address":
					item.Address = "127.0.0.1'$(touch " + marker + ")'"
				default:
					item.Username = "alice$(touch " + marker + ")"
				}
				r := newSSHRig(t, dev, item, 0, dev.key, append(append([]string{}, quietSSH...), cfg...)...)
				code, out, errb := r.run(t, "leaf1")
				tokenNowhere(t, out, errb)
				if _, err := os.Stat(marker); err == nil {
					t.Fatalf("the marker file was made (code %d)", code)
				}
				if code != 1 {
					t.Fatalf("code %d, stderr %q", code, errb)
				}
			})
		}
	}
}

// The control: the plain address and name reach the real ssh, which runs the
// operator's ProxyCommand with them.
func TestSSHStillRunsTheOperatorsProxyCommandForAPlainAddress(t *testing.T) {
	marker := filepath.Join(lowerTempDir(t), "ran")
	dev := startDeviceSSH(t, []string{"password"}, "LOGINTOKEN", 0)
	r := newSSHRig(t, dev, sshPermit, 0, dev.key, append(append([]string{}, quietSSH...),
		"ProxyCommand /bin/sh -c 'echo %h > "+marker+"'")...)
	r.run(t, "leaf1")
	if b, err := os.ReadFile(marker); err != nil || strings.TrimSpace(string(b)) != "127.0.0.1" {
		t.Fatalf("the operator's ProxyCommand did not get the address: %q, %v", b, err)
	}
}

// What the rule accepts goes on to ssh, `ssh -G` first.
func TestSSHKeepsTakingPlainAddressesAndUsernames(t *testing.T) {
	addresses := []string{"127.0.0.1", "10.0.0.1", "2001:db8::1", "::1", "::ffff:10.0.0.1", "fe80::1%lo",
		"fe80::1%eth0.100", "fe80::1%br_0-a"}
	users := []string{"alice", "a.b", "a_b", "a-b", "alice@example.com", "a+b", "A1"}
	for _, a := range addresses {
		for _, u := range users {
			dev := startDeviceSSH(t, []string{"password"}, "LOGINTOKEN", 0)
			item := sshPermit
			item.Address, item.Username = a, u
			r := newSSHRig(t, dev, item, 0, dev.key)
			log := recordingSSH(t, r)
			code, _, errb := r.run(t, "leaf1")
			got := recorded(log)
			if code != 0 || strings.Count(got, "\n") != 2 || !strings.Contains(got, "HostName=\""+strings.ReplaceAll(a, "%", "%%")+"\"") ||
				!strings.Contains(got, "-l "+u) {
				t.Errorf("%s %s: code %d, calls %q, stderr %q", a, u, code, got, errb)
			}
		}
	}
}

func TestSSHAddressAndUsernameRules(t *testing.T) {
	for _, a := range []string{"127.0.0.1", "::1", "::ffff:1.2.3.4", "fe80::1%lo", "fe80::1%eth0.100"} {
		if !sshAddress(a) {
			t.Errorf("sshAddress(%q) = false", a)
		}
	}
	for _, a := range badAddresses {
		if sshAddress(a) {
			t.Errorf("sshAddress(%q) = true", a)
		}
	}
	for _, u := range []string{"alice", "a.b", "a_b", "a-b", "a@b", "a+b", "A1", "_svc", "0day", "svc-backup2"} {
		if !sshUsername(u) {
			t.Errorf("sshUsername(%q) = false", u)
		}
	}
	for _, u := range badUsernames {
		if sshUsername(u) {
			t.Errorf("sshUsername(%q) = true", u)
		}
	}
}

// The device name stays checked before anything is minted.
func TestSSHChecksTheDeviceNameBeforeTheMint(t *testing.T) {
	dev := startDeviceSSH(t, []string{"password"}, "LOGINTOKEN", 0)
	r := newSSHRig(t, dev, api.MintItem{}, 0, dev.key)
	log := recordingSSH(t, r)
	code, _, _ := r.run(t, "leaf1;id")
	if code != 2 || r.mints.Load() != 0 || recorded(log) != "" {
		t.Fatalf("code %d, mints %d, calls %q", code, r.mints.Load(), recorded(log))
	}
}

// The refusal names the character ssh does not take, and says whether it is the first.
func TestHandOnRefusalNamesTheCharacter(t *testing.T) {
	for user, want := range map[string]string{"o'brien": `the character "'"`, "-x": `the first character "-"`,
		"a/b": `the character "/"`, ".x": `the first character "."`, "jos\u00e9": `the character "\u00e9"`} {
		item := sshPermit
		item.Username = user
		r := handOnRefusal(item)
		if r == nil || r.code != "attribute_unsafe" || !strings.Contains(r.said(), want) || strings.Contains(r.detail(), user) {
			t.Errorf("%q: %+v, want %s", user, r, want)
		}
	}
	if r := handOnRefusal(sshPermit); r != nil {
		t.Errorf("a sound answer: %+v", r)
	}
}

// usernameRows are the usernames both rules are tested on, the same file the Python
// library's test reads: whether ssh may be started with the name, and whether an
// answer that only hands it on may carry it.
func usernameRows(t *testing.T) (names []string, strict, data []bool) {
	t.Helper()
	b, err := os.ReadFile("../../clients/python/tests/data/usernames.tsv")
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.Split(l, "\t")
		name, err := strconv.Unquote(f[0])
		if err != nil || len(f) != 3 {
			t.Fatalf("%q: %v", l, err)
		}
		names, strict, data = append(names, name), append(strict, f[1] == "1"), append(data, f[2] == "1")
	}
	return names, strict, data
}

func TestUsernameRulesOnTheSharedList(t *testing.T) {
	names, strict, data := usernameRows(t)
	for i, u := range names {
		if got := sshUsername(u); got != strict[i] {
			t.Errorf("sshUsername(%q) = %v", u, got)
		}
		if got := dataUsername(u); got != data[i] {
			t.Errorf("dataUsername(%q) = %v", u, got)
		}
	}
}

// What only hands a name on takes the two forms the policy allows; what starts ssh
// does not.
func TestAnAnswerThatOnlyHandsOnTakesApostropheAndTrailingDollar(t *testing.T) {
	for _, u := range []string{"o'brien", "svc_backup$"} {
		item := sshPermit
		item.Username = u
		if r := handOnRefusal(item); r == nil || r.code != "attribute_unsafe" {
			t.Errorf("%q: where ssh is started: %+v", u, r)
		}
		if r := dataHandOnRefusal(item, ""); r != nil {
			t.Errorf("%q: where the answer is handed on: %s", u, r.said())
		}
	}
	item := sshPermit
	item.Username = "a;b"
	if r := dataHandOnRefusal(item, ""); r == nil || r.code != "attribute_unsafe" {
		t.Errorf("a;b: %+v", r)
	}
	// The name asked for is the caller's own; any other name is the answer's.
	item = sshPermit
	item.Device = "sw:1"
	if r := dataHandOnRefusal(item, "sw:1"); r != nil {
		t.Errorf("the name asked for: %s", r.said())
	}
	if r := dataHandOnRefusal(item, "leaf1"); r == nil || r.code != "device_unconfigured" {
		t.Errorf("another name: %+v", r)
	}
	if r := dataHandOnRefusal(item, ""); r == nil {
		t.Error("a sweep names no device itself")
	}
}
