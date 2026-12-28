package port49d

import (
	"strings"
	"testing"
)

// wrongLines is what a refused command line prints: what is wrong, then where the flags are.
func wrongLines(name, why string) string {
	return name + ": " + why + "\nRun \"" + name + " --help\" for the flags.\n"
}

// Each command answers a flag it doesn't have with two lines, and not its whole help. healthcheck is one
// line and exit 1, for a container runtime.
func TestAWrongFlagIsTwoLines(t *testing.T) {
	for name := range commandPurposes {
		if name == "port49d key" || name == "port49d key issuing-ca" || name == "port49d inventory" {
			continue // its commands have the flags
		}
		got, code := runAs(t, append(strings.Fields(name), "--no-such-flag"))
		want, exit := wrongLines(name, "there is no flag --no-such-flag"), 2
		if usage, ok := commandUsage[name], strings.HasSuffix(name, " healthcheck"); ok {
			want, exit = "healthcheck: there is no flag --no-such-flag (usage: "+usage+")\n", 1
		}
		if got != want || code != exit {
			t.Errorf("%s: exit %d:\n%swant %d:\n%s", name, code, got, exit, want)
		}
	}
}

// Each command says what is wrong with its arguments.
func TestWrongArgumentsSayWhatIsWrong(t *testing.T) {
	const noWords = "it takes flags and no other words"
	for _, c := range []struct{ name, args, why string }{
		{"port49d key", "", "say which key to make: sealing, device, inventory or issuing-ca"},
		{"port49d key", "nope", "say which key to make: sealing, device, inventory or issuing-ca"},
		{"port49d key sealing", "extra", noWords},
		{"port49d key sealing", "--import", "--import needs a value after it"},
		{"port49d key sealing", "--id a/b", `--id can have letters, digits, - _ and . (not first), up to 128 characters`},
		{"port49d key device", "", "name the key file to make, such as leafs-v1"},
		{"port49d key device", "--dir /nonexistent a b", "too many words after the flags: it takes 1, and you gave 2"},
		{"port49d key device", "a b", "it takes one name"},
		{"port49d key device", "core-v2 --import x", "there is no flag --import"},
		{"port49d key device", "a/b", `a name can have letters, digits, - _ and . (not first), up to 128 characters`},
		{"port49d key inventory", "", "it needs --dir"},
		{"port49d key inventory", "--dir /nonexistent x", noWords},
		{"port49d check-config", "extra", noWords},
		{"port49d store-status", "extra", noWords},
		{"port49d store-roles", "extra", noWords},
		{"port49d init-revocations", "extra", noWords},
		{"port49d init-issuing-ca", "extra", noWords},
		{"port49d keys-diagnose", "", "it needs --device and --capture"},
		{"port49d keys-diagnose", "--device d", "it needs --capture"},
		{"port49-broker init-enrollments", "extra", noWords},
		{"port49-broker init-enrollments", "--out f", "--out is export-enrollments's"},
		{"port49-broker forget-issuing-ca", "", "it needs --current, the fingerprint of the old CA. A broker that can't start without that CA prints it"},
		{"port49-broker revoke", "--offline extra", noWords},
		{"port49-broker revoke", "--offline --list --lift", "--list takes no principal, certificate or --lift"},
	} {
		got, code := runAs(t, append(strings.Fields(c.name), strings.Fields(c.args)...))
		if want := wrongLines(c.name, c.why); code != 2 || got != want {
			t.Errorf("%s %s: exit %d:\n%swant:\n%s", c.name, c.args, code, got, want)
		}
	}
}
