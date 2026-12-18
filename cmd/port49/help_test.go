package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/plainwords"
)

// helpOf is what `port49 NAME --help` prints.
func helpOf(t *testing.T, name string) string {
	t.Helper()
	var out, errb bytes.Buffer
	if code := run(append(strings.Fields(name), "--help"), &out, &errb); code != 2 || out.Len() != 0 {
		t.Errorf("port49 %s --help: exit %d, %d bytes on stdout; want 2 and the help on stderr alone", name, code, out.Len())
	}
	return errb.String()
}

// A command's help starts with what it is for, and has an example. Its words are the operator's.
func TestEachHelpSaysWhatTheCommandIsFor(t *testing.T) {
	for name, purpose := range commandPurposes {
		if name == "version" {
			continue // port49 version takes nothing, --help included
		}
		help := helpOf(t, name)
		flat := strings.Join(strings.Fields(help), " ")
		if want := "port49 " + name + ": " + purpose; !strings.HasPrefix(flat, want) {
			t.Errorf("port49 %s --help does not start with %q:\n%s", name, want, help)
		}
		for _, want := range []string{"\nUsage:\n", "\nExample:\n"} {
			if !strings.Contains(help, want) {
				t.Errorf("port49 %s --help has no %q", name, want)
			}
		}
		if strings.Contains(help, "Usage of") {
			t.Errorf("port49 %s --help is the flag package's", name)
		}
		if strings.Contains(help, "<serial>") {
			t.Errorf("port49 %s --help went through the mask for serial numbers:\n%s", name, help)
		}
		// A PIN is the security key's, and pin-source is a word to type.
		if bad := plainwords.Find(strings.NewReplacer("PIN", "", "pin-source", "").Replace(help)); len(bad) != 0 {
			t.Errorf("port49 %s --help says %q", name, bad)
		}
	}
}

// Each flag's text is a sentence, so it reads the same at a terminal and in the reference's table.
func TestEachFlagTextIsASentence(t *testing.T) {
	for name := range commandPurposes {
		if name == "version" {
			continue
		}
		var text []string
		flagName := ""
		check := func() {
			s := strings.Join(text, " ")
			if flagName != "" && (s == "" || strings.ToUpper(s[:1]) != s[:1] || !strings.HasSuffix(s, ".")) {
				t.Errorf("port49 %s %s: %q is not a sentence", name, flagName, s)
			}
		}
		for _, l := range strings.Split(helpOf(t, name), "\n") {
			switch {
			case strings.HasPrefix(l, "  -"):
				check()
				flagName, text = strings.TrimSpace(l), nil
			case strings.HasPrefix(l, "      ") && flagName != "":
				text = append(text, strings.TrimSpace(l))
			default:
				check()
				flagName = ""
			}
		}
	}
}

// exampleArgs is an example's arguments as a shell passes them, less a redirection.
func exampleArgs(t *testing.T, line string) []string {
	t.Helper()
	for _, r := range []string{" > ", " < "} {
		line, _, _ = strings.Cut(line, r)
	}
	var args []string
	for i, part := range strings.Split(line, `"`) {
		if i%2 == 1 {
			args = append(args, part)
		} else {
			args = append(args, strings.Fields(part)...)
		}
	}
	return args[1:]
}

// Each example is one the command accepts. The files it names are not there and nobody is signed in, so
// it stops there: what it may not do is fail on its flags.
func TestEachExampleIsAccepted(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("PORT49_CONFIG", "")
	t.Setenv("PORT49_TEST_AGENT_SOCKET", filepath.Join(t.TempDir(), "none.sock"))
	t.Chdir(t.TempDir())
	old := directoryStdin
	directoryStdin = strings.NewReader("")
	defer func() { directoryStdin = old }()
	for name, example := range commandExamples {
		for _, line := range strings.Split(strings.ReplaceAll(example, "\\\n", ""), "\n") {
			if !strings.HasPrefix(line, "port49 "+name) {
				t.Errorf("%s: the example %q is another command's", name, line)
				continue
			}
			var out, errb bytes.Buffer
			code := run(exampleArgs(t, line), &out, &errb)
			t.Logf("%s\n  exit %d: %s", line, code, strings.TrimSpace(errb.String()))
			for _, bad := range []string{"Usage:", "usage:", "flag provided but not defined", "invalid value"} {
				if strings.Contains(errb.String(), bad) {
					t.Errorf("%s: refused on its arguments: %s", line, errb.String())
					break
				}
			}
		}
	}
	for name := range commandPurposes {
		if commandExamples[name] == "" {
			t.Errorf("port49 %s has no example", name)
		}
	}
}

// With no command, or one it does not have, port49 lists its commands; a group's name alone lists the
// group's.
func TestNoCommandListsTheCommands(t *testing.T) {
	for _, tc := range []struct {
		args            []string
		first, has, not string
	}{
		{nil, "port49 signs you in", "  policy test ", "no command"},
		{[]string{"--help"}, "port49 signs you in", "  revoke ", "no command"},
		{[]string{"policy"}, "port49 policy needs", "  policy diff ", "  login "},
		{[]string{"policy", "--help"}, "port49 policy needs", "  policy diff ", "  login "},
		{[]string{"policy", "chekc"}, `port49: there is no command "port49 policy chekc"`, "  policy test ", "  login "},
		{[]string{"devices", "trust"}, `port49: there is no command "port49 devices trust"`, "  devices check-config ", "  login "},
		{[]string{"polcy", "test"}, `port49: there is no command "port49 polcy"`, "  policy test ", "Usage of"},
	} {
		var out, errb bytes.Buffer
		code := run(tc.args, &out, &errb)
		got := errb.String()
		if code != 2 || out.Len() != 0 || !strings.HasPrefix(got, tc.first) || !strings.Contains(got, tc.has) ||
			strings.Contains(got, tc.not) || !strings.Contains(got, "--help") {
			t.Errorf("%q: exit %d, stdout %q, stderr:\n%s", tc.args, code, out.String(), got)
		}
	}
}
