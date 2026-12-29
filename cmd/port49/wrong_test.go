package main

import (
	"bytes"
	"strings"
	"testing"
)

// wrongLines is what a refused command line prints: what is wrong, then where the flags are.
func wrongLines(name, why string) string {
	return name + ": " + why + "\nRun \"" + name + " --help\" for the flags.\n"
}

// Each command answers a flag it doesn't have with two lines on stderr, and not its whole help.
func TestAWrongFlagIsTwoLines(t *testing.T) {
	for name := range commandPurposes {
		var out, errb bytes.Buffer
		code := run(append(strings.Fields(name), "--no-such-flag"), &out, &errb)
		if want := wrongLines("port49 "+name, "there is no flag --no-such-flag"); code != 2 || out.Len() != 0 || errb.String() != want {
			t.Errorf("%s: exit %d, stdout %q, stderr:\n%s", name, code, &out, &errb)
		}
	}
}

// Each command says what is wrong with its arguments.
func TestWrongArgumentsSayWhatIsWrong(t *testing.T) {
	const files = " --policy p --inventory i"
	const noWordsHere = "it takes flags and no other words"
	const oneWord = "too many words after the flags: it takes 1, and you gave 2"
	const svc = " --service https://x --ca c --cert c --key k"
	for _, c := range []struct{ name, args, why string }{
		{"version", "extra", noWordsHere},
		{"login", "alice", noWordsHere},
		{"login", "alice --oidc", noWordsHere},
		{"login", "--delete-key now", noWordsHere},
		{"login", "--oidc --directory", "--directory and --oidc are two logins; name one"},
		{"token", "", "name the device to get a token for"},
		{"token", "core --json", "flags come first: put --json before the other words"},
		{"token", "core edge", oneWord},
		{"token", "--ttl soon core", `--ttl can't take that value: write a length of time, such as 90s, 2m or 24h`},
		{"token", "--ttl", "--ttl needs a value after it"},
		{"refresh", "now", noWordsHere},
		{"identity", "now", noWordsHere},
		{"ssh", "", "name the device to connect to"},
		{"workload token", "", "name the devices, or a scope with --scope"},
		{"workload token", "--scope dc core", "name devices or a --scope, not both"},
		{"workload identity", "now", noWordsHere},
		{"explain", "", "it needs --device"},
		{"explain", "--device d x", noWordsHere},
		{"explain", "--policy p --device d --subject s", "it needs --inventory"},
		{"explain", "--device d" + files, "say who to ask about with --subject or --principal"},
		{"explain", "--device d --subject s --principal user:a@example.com" + files, "use --subject or --principal, not both"},
		{"explain", "--subject s" + files, "it needs --device"},
		{"policy test", "", "it needs --policy and --inventory"},
		{"policy test", "x", "it needs --policy and --inventory"},
		{"policy test", files + " x", noWordsHere},
		{"policy diff", "--old o", "it needs --new and --inventory"},
		{"policy replay", "", "name the decision log to check, or - for standard input"},
		{"policy replay", "a b", oneWord},
		{"policy replay", "--policy p log", "--policy and --inventory go together: give both, or neither"},
		{"access review", files, "it needs --subject"},
		{"grants remove", files, "it needs --subject"},
		{"grants remove", files + " --subject s --write --pr", "use --write or --pr, not both"},
		{"inventory diff", "", "it needs --policy"},
		{"inventory diff", "--policy p --old old", "name the two inventory files: --old FILE is the one in use now, --new FILE the one you want to use"},
		{"inventory diff", "--policy p --max-removed-percent 101 --old old --new new", "--max-removed-percent must be between 0 and 100"},
		{"inventory diff", "--service https://x --from 3", "it needs --ca, --cert and --key"},
		{"inventory diff", svc, "--from must be 1 or more: the number of the older published inventory"},
		{"inventory diff", svc + " --from 3 --policy p", "--policy doesn't go with --service"},
		{"inventory diff", "--policy p --from 3 --old old --new new", "--from needs --service"},
		{"inventory export", svc, "it needs --verify-key"},
		{"inventory export", svc + " --verify-key cmd/none --from 0", "--from must be 1 or more: the number of an older published inventory"},
		{"platform list", "--set 1.4.0 --policy p", "use --set, or --policy and --inventory, not both"},
		{"platform show", "", "name the platform"},
		{"platform show", "a b", oneWord},
		{"platform export", "--all", "--all needs --dir"},
		{"platform export", "--dir d arista_eos", "--dir needs --all"},
		{"platform export", "--classes juniper_junos", "--classes needs --port49d-config"},
		{"platform export", "--port49d-config c juniper_junos", "--port49d-config needs --classes"},
		{"platform export", "--all --dir d --classes --port49d-config c", "use --all or --classes, not both"},
		{"platform export", "--all --dir d arista_eos", noWordsHere},
		{"platform upgrade", files, "it needs --to"},
		{"devices check-config", files, "name the device with --device, or check many files with --batch"},
		{"devices check-config", files + " --device d", "name the configuration file to check"},
		{"devices check-config", files + " --device d a b", oneWord + "; --batch checks more than one file"},
		{"devices check-config", files + " --batch", "name the configuration files to check"},
		{"devices check-config", files + " --batch --device d a", "use --device or --batch, not both"},
		{"devices capabilities", files, "name the decision log to read, or - for standard input"},
		{"devices capabilities", files + " --since -1h log", "--since can't be less than 0"},
		{"keys status", files, "name the decision log to read, or - for standard input"},
		{"keys status", "log", "it needs --policy and --inventory"},
		{"keys status", "--since 1h", "it needs --policy and --inventory"},
		{"keys status", "--devices --json", "use one of --devices, --json and --csv"},
		{"keys status", "--csv --devices", "use one of --devices, --json and --csv"},
		{"keys status", files + " --devices log", "--devices works without log files. With them, use --list"},
		{"keys status", files + " --csv log", "--csv works without log files. With them, use --list"},
		{"keys show", files, "name the device"},
		{"hwkey setup", "now", noWordsHere},
		{"hwkey setup", "--sign-in-slot 9c", "--sign-in-slot must be 9a, or 9e if your site keeps the key you sign in with there"},
		{"agent", "now", noWordsHere},
		{"agent", "--no-such-flag", "there is no flag --no-such-flag"},
		{"hwkey setup", "--json", "--json is for port49 hwkey status"},
		{"revoke", "user:alice@example.com", `put --principal before "user:alice@example.com"`},
		{"revoke", "user:alice@example.com --yes", `put --principal before "user:alice@example.com"`},
		{"revoke", "alice", "say what to revoke: --principal, --cert, --device with --username, or --sid. --mine ends your own sessions"},
		{"revoke", "", "say what to revoke: --principal, --cert, --device with --username, or --sid. --mine ends your own sessions"},
		{"revoke", "--principal user:a@example.com user:b@example.com", noWordsHere},
		{"directory forget", "", "name the person or workload, as the log does, such as user:alice@example.com"},
		{"directory unlock", "a b", oneWord},
		{"directory reset-second-factor", "", "name the person, such as user:alice@example.com, or use --all"},
		{"directory reset-second-factor", "--all user:a@example.com", "name one person or use --all, not both"},
		{"directory import-enrollments", "file", noWordsHere + "; the export is read from standard input: port49 directory import-enrollments < file"},
	} {
		var out, errb bytes.Buffer
		code := run(append(strings.Fields(c.name), strings.Fields(c.args)...), &out, &errb)
		if want := wrongLines("port49 "+c.name, c.why); code != 2 || out.Len() != 0 || errb.String() != want {
			t.Errorf("port49 %s %s: exit %d, stdout %q, stderr:\n%swant:\n%s", c.name, c.args, code, &out, &errb, want)
		}
	}
}
