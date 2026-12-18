package lab

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/blanketfish/port49/tests/lab/labcreds"
)

var l98HashLine = regexp.MustCompile(`^enable password sha512 \$6\$([./0-9A-Za-z]{16})\$([./0-9A-Za-z]{86})$`)

// The committed EOS startup file holds a placeholder, never a hash: no scanner exception is needed for it.
func TestL98CommittedEOSStartupHoldsOnlyThePlaceholder(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("configs", "l98-eos-startup.cfg"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "$6$") {
		t.Error("the committed file holds a crypt hash")
	}
	n := 0
	for _, ln := range strings.Split(string(raw), "\n") {
		if ln == "enable password sha512 "+l98HashPlaceholder {
			n++
		}
	}
	if n != 1 {
		t.Errorf("want exactly one placeholder line, found %d", n)
	}
	toml, err := os.ReadFile(filepath.Join("..", "..", ".gitleaks.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(toml), "l98-eos-startup") {
		t.Error(".gitleaks.toml has an entry for the L98 startup file")
	}
}

func TestL98StagedEOSStartupHasAValidLineAndAFreshSalt(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl is needed to make the hash")
	}
	committed, err := os.ReadFile(filepath.Join("configs", "l98-eos-startup.cfg"))
	if err != nil {
		t.Fatal(err)
	}
	a, err := l98StageEOSStartup(committed, labcreds.BreakglassPassword)
	if err != nil {
		t.Fatal(err)
	}
	b, err := l98StageEOSStartup(committed, labcreds.BreakglassPassword)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(a), l98HashPlaceholder) {
		t.Error("the placeholder is still there")
	}
	var la, lb string
	for _, ln := range strings.Split(string(a), "\n") {
		if strings.HasPrefix(ln, "enable password") {
			la = ln
		}
	}
	for _, ln := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(ln, "enable password") {
			lb = ln
		}
	}
	ma := l98HashLine.FindStringSubmatch(la)
	if ma == nil {
		t.Fatalf("the staged line is not a sha512 crypt line")
	}
	if la == lb {
		t.Error("two stagings made the same line: the salt is not random")
	}
	// The hash is the crypt of the lab's break-glass password under that salt.
	cmd := exec.Command("openssl", "passwd", "-6", "-salt", ma[1], "-stdin")
	cmd.Stdin = strings.NewReader(labcreds.BreakglassPassword)
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(out)) != "$6$"+ma[1]+"$"+ma[2] {
		t.Error("the staged hash is not the crypt of the break-glass password")
	}
	// Everything else in the file is the committed file.
	if strings.Replace(string(a), la, "enable password sha512 "+l98HashPlaceholder, 1) != string(committed) {
		t.Error("the staging changed more than the placeholder line")
	}
	if _, err := l98StageEOSStartup([]byte("hostname x\n"), "x"); err == nil {
		t.Error("a file with no placeholder was staged without a word")
	}
}

func TestL98StagedTopologyPointsAtTheStagedFile(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("topologies", "l98-eos.clab.yml"))
	if err != nil {
		t.Fatal(err)
	}
	out, err := l98StageTopology(raw, "/private/l98/leaf1-startup.cfg")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "startup-config: /private/l98/leaf1-startup.cfg") || strings.Contains(string(out), "../configs/") {
		t.Errorf("%s", out)
	}
	if _, err := l98StageTopology([]byte("name: x\n"), "/p"); err == nil {
		t.Error("a topology with no startup-config was staged")
	}
}

// An exec command (`clear line console 0`) is typed only at the exec prompt: not in configuration mode, not at ">".
func TestL98AtExecPrompt(t *testing.T) {
	for text, want := range map[string]bool{
		"xe1#": true, "show x\r\nxe1#": true, "xe1(config)#": false, "xe1(config-line)#": false, "xe1>": false,
		"xe1(config)#end\r\nxe1#": true, "xe1#configure terminal\r\nxe1(config)#": false, "": false,
	} {
		if got := l98AtExecPrompt("xe1", text); got != want {
			t.Errorf("%q: %v, want %v", text, got, want)
		}
	}
}

// The note's answer has a sentence for F, and the B1 sentence says only what was measured.
func TestL98AnswerSaysWhatFAndB1Showed(t *testing.T) {
	lines := l98Rendered(t, "cisco_iosxe")
	mk := func(f l98Obs) string {
		r := l98Run{Platform: "iosxe", Cells: []l98Obs{linesObs("C", lines, "in"), f}}
		return l98Answer(r, gradeL98(r))
	}
	good := l98Obs{ID: "F", Platform: "iosxe", Port49d: "running", Inventory: "in", StateOK: true, Want: 1, ReadBack: "all", PortUser: "in", Console: "config", LastCmd: "worked",
		Lines: []l98Line{{N: 1, Text: "the whole file", Verdict: "accepted"}}}
	if got := mk(good); !strings.Contains(got, "one write") || !strings.Contains(got, "the config shows every line") {
		t.Errorf("a clean F: %q", got)
	}
	// The sentence says only what was measured: "worked" only when the last command worked (the 17.13 note said both).
	refusedLast := good
	refusedLast.LastCmd = "refused"
	if got := mk(refusedLast); strings.Contains(got, "worked") || !strings.Contains(got, "was refused") || strings.Contains(got, "1 lines") || strings.Contains(got, "as it ships") {
		t.Errorf("an F whose last command was refused: %q", got)
	}
	if got := mk(good); !strings.Contains(got, "typed in the pasting session worked") || strings.Contains(got, "1 lines") {
		t.Errorf("an F whose last command worked: %q", got)
	}
	bad := good
	bad.ReadBack, bad.NotShown, bad.NotShownText = "missing", []int{3}, []string{"tacacs server port49-2"}
	if got := mk(bad); !strings.Contains(got, "tacacs server port49-2") || !strings.Contains(got, "did not finish cleanly") {
		t.Errorf("a lost line: %q", got)
	}
	bad = good
	bad.Lines = []l98Line{{N: 1, Text: "the whole file", Verdict: "refused"}}
	bad.PasteRefused = []l98Refusal{{Cmd: "ip http server", Words: "% Invalid input"}}
	if got := mk(bad); !strings.Contains(got, "ip http server") {
		t.Errorf("a refused command: %q", got)
	}
	b := linesObs("B", lines, "in")
	b.Lines[len(b.Lines)-1].Verdict = "refused"
	b.Lines[len(b.Lines)-1].Records = []string{"authorize_command deny command_denied"}
	i := slices.IndexFunc(lines, func(s string) bool { return strings.HasPrefix(s, "aaa authorization commands 15 default") })
	for j := i + 1; j < len(lines)-1; j++ {
		b.Lines[j].Records = []string{"authorize_command permit command_permitted"}
	}
	b1o := linesObs("B1", lines, "out")
	b1o.LockoutSSH, b1o.LockoutConsole = "commands_refused", "level1"
	r := l98Run{Platform: "iosxe", Cells: []l98Obs{linesObs("C", lines, "in"), b, b1o}}
	b1 := l98Answer(r, gradeL98(r))
	for _, want := range []string{"on every port49d it uses", "measured (B1, with one port49d, restarted to load the change)",
		"at SIGHUP", "`inventory.max_removed_percent`", "that was not measured here", "stop port49d instead", "not measured in B1"} {
		if !strings.Contains(b1, want) {
			t.Errorf("the B1 sentence lacks %q: %q", want, b1)
		}
	}
	if strings.Contains(b1, "restart port49d with the changed inventory") || strings.Contains(b1, "Do it on every") {
		t.Errorf("the B1 sentence: %q", b1)
	}
}

// The restart counts only when port49d's own log names the number of devices the inventory file holds.
func TestL98InventoryCountAndAdmittedLine(t *testing.T) {
	inv := "devices:\n  - {name: leaf1, platform: arista_eos, addresses: [1.1.1.1]}\n  - {name: xe1,  platform: cisco_iosxe, addresses: [1.1.1.2]}\n"
	if n := l98InventoryDevices(inv); n != 2 {
		t.Errorf("%d devices", n)
	}
	log := "port49d: listening on 0.0.0.0:49, metrics on 127.0.0.1:9049, 2 devices admitted"
	if !l98AdmittedIs([]string{log}, 2) || l98AdmittedIs([]string{log}, 3) {
		t.Error("the count in the log is not read")
	}
	if l98AdmittedIs(nil, 2) || l98AdmittedIs([]string{"port49d: started"}, 2) {
		t.Error("no line naming the devices is no proof")
	}
	if !l98AdmittedIs([]string{"x 7 devices admitted", log}, 2) {
		t.Error("the last line counts")
	}
}

func TestL98TrailingComments(t *testing.T) {
	if n := l98TrailingComments([]string{"! a", "cmd", "! b", "", "! c", "#d"}); n != 3 {
		t.Errorf("%d", n)
	}
	if n := l98TrailingComments([]string{"! a", "cmd"}); n != 0 {
		t.Errorf("%d", n)
	}
	// The real files: the notes quote these numbers.
	for ref, want := range map[string]int{"cisco_iosxe": 0, "arista_eos": 45} {
		d, err := l98OrderDWithComments(l98WithComments(t, ref))
		if err != nil {
			t.Fatal(err)
		}
		if n := l98TrailingComments(d); n != want {
			t.Errorf("%s: %d comment lines after the last command, want %d (the shipped file changed, or the count is wrong)", ref, n, want)
		}
	}
}

// Every login takes its own port49 user: a token port49 has spent is refused the second time.
func TestL98PortUsersAreNeverReused(t *testing.T) {
	seen := map[string]bool{}
	for n := 0; ; n++ {
		u, ok := l98PortUserFor(n)
		if !ok {
			if n != 9 {
				t.Errorf("ran out after %d users, the lab seeds nine", n)
			}
			break
		}
		if seen[u] {
			t.Errorf("%s was handed out twice", u)
		}
		seen[u] = true
	}
	if _, ok := l98PortUserFor(-1); ok {
		t.Error("a negative login count")
	}
}

func TestL98StagedHashIsFoundAndAbsentWhenNot(t *testing.T) {
	if h := l98StagedHash([]byte("a\nenable password sha512 $6$salt$abc\nb\n")); h != "$6$salt$abc" {
		t.Errorf("%q", h)
	}
	if h := l98StagedHash([]byte("enable password sha512 " + l98HashPlaceholder + "\n")); h != "" {
		t.Errorf("the placeholder is no hash: %q", h)
	}
}
