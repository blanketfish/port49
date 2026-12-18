package lab

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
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
