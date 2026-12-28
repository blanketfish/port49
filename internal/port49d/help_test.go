package port49d

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/cmdhelp"
	"github.com/blanketfish/port49/internal/plainwords"
)

// runAs runs a command line of port49d or port49-broker, as Main or BrokerMain would.
func runAs(t *testing.T, args []string) (string, int) {
	t.Helper()
	run := Main
	if args[0] == "port49-broker" {
		run = BrokerMain
	}
	return captureStd(t, func() int { return run(args[1:]) })
}

// A command's help starts with what it is for, and says nothing in the flag package's words or the
// spec's. Its exit code is what it was: 0 for a program and healthcheck, 2 for the rest.
func TestEachHelpSaysWhatTheCommandIsFor(t *testing.T) {
	inWords := regexp.MustCompile(`(?m)^      (\S.*)$`)
	for name, purpose := range commandPurposes {
		help, code := runAs(t, append(strings.Fields(name), "--help"))
		want := 2
		if !strings.Contains(name, " ") || strings.HasSuffix(name, " healthcheck") {
			want = 0
		}
		if code != want {
			t.Errorf("%s --help: exit %d, want %d", name, code, want)
		}
		flat := strings.Join(strings.Fields(help), " ")
		if !strings.HasPrefix(flat, name+": "+purpose) {
			t.Errorf("%s --help does not start with what it is for:\n%s", name, help)
		}
		if !strings.Contains(help, "\nUsage:\n") || strings.Contains(help, "Usage of") {
			t.Errorf("%s --help is not the command's own:\n%s", name, help)
		}
		if name != "port49d key" && name != "port49d inventory" && !strings.Contains(help, "\nExample:\n") {
			t.Errorf("%s --help has no example", name)
		}
		if bad := plainwords.Find(help); len(bad) != 0 {
			t.Errorf("%s --help says %q", name, bad)
		}
		for _, m := range inWords.FindAllStringSubmatch(help, 1) {
			if strings.ToUpper(m[1][:1]) != m[1][:1] {
				t.Errorf("%s --help: %q is not a sentence", name, m[1])
			}
		}
	}
	for _, name := range []string{"port49d", "port49-broker", "port49d key", "port49d inventory"} {
		help, _ := runAs(t, append(strings.Fields(name), "--help"))
		for _, c := range helpFor(name).Commands {
			if !strings.Contains(help, "\n  "+strings.TrimPrefix(c.Name, strings.Fields(name)[0]+" ")+" ") {
				t.Errorf("%s --help does not list %s", name, c.Name)
			}
		}
	}
}

// The command reference reads the source and not the running command, so a default it cannot see there
// would be missing from the page. Each default --help prints is on the page too.
func TestThePageHasEachDefault(t *testing.T) {
	var raw []byte
	for _, program := range []string{"port49d", "port49-broker"} {
		b, err := os.ReadFile("../../docs/site/reference/commands/" + program + ".md")
		if err != nil {
			t.Fatal(err)
		}
		raw = append(raw, b...)
	}
	checked := 0
	for name := range commandPurposes {
		_, entry, _ := strings.Cut(string(raw), "{#"+cmdhelp.Anchor(name)+"}\n")
		entry, _, _ = strings.Cut(entry, "\n## ")
		help, _ := runAs(t, append(strings.Fields(name), "--help"))
		_, flags, _ := strings.Cut(help, "\nFlags:\n")
		flags, _, _ = strings.Cut(flags, "\n\n")
		flat := strings.Join(strings.Fields(flags), " ")
		for _, m := range regexp.MustCompile(`Default: \S+`).FindAllString(flat, -1) {
			checked++
			if !strings.Contains(entry, m) {
				t.Errorf("%s: the page does not say %q", name, m)
			}
		}
	}
	if checked < 25 {
		t.Errorf("checked %d defaults; the scan is broken", checked)
	}
}

// Each example is one the command accepts. It is pointed at files and a port that are not there, so it
// stops there: what it may not do is fail on its flags.
func TestEachExampleIsAccepted(t *testing.T) {
	none := filepath.Join(t.TempDir(), "none")
	for name, example := range commandExamples {
		line := strings.ReplaceAll(example, "\\\n", "")
		for _, r := range []string{" > ", " < "} {
			line, _, _ = strings.Cut(line, r)
		}
		// A pipeline: the one command of ours in it is what runs here.
		for _, part := range strings.Split(line, " | ") {
			if strings.HasPrefix(part, name) {
				line = part
				break
			}
		}
		if strings.Contains(line, "issuing-ca new") {
			continue // it prints a new CA, key and all, whatever its files: tests in keyissuer_test.go run it, and nothing here prints it
		}
		f := strings.Fields(line)
		if f[0] == "sudo" {
			if f = f[1:]; f[0] == "-u" {
				f = f[2:]
			}
		}
		if !strings.HasPrefix(strings.Join(f, " "), name) {
			t.Errorf("%s: the example %q is another command's", name, example)
			continue
		}
		for flag, to := range map[string]string{"config": none, "broker-config": none, "dir": none, "metrics": "127.0.0.1:1"} {
			if cmdhelp.Names(commandUsage[name], flag) {
				f = append(f, "--"+flag, to)
			}
		}
		out, code := runAs(t, f)
		t.Logf("%s\n  exit %d: %s", strings.Join(f, " "), code, strings.TrimSpace(out))
		if code != 1 || strings.Contains(strings.ToLower(out), "usage:") || strings.Contains(out, "for the flags.") {
			t.Errorf("%s: exit %d, want it to get past its flags and stop at the missing files: %s", example, code, out)
		}
	}
	for name := range commandPurposes {
		if name != "port49d key" && name != "port49d inventory" && commandExamples[name] == "" {
			t.Errorf("%s has no example", name)
		}
	}
}
