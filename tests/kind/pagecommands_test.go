//go:build kind

package kind

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/tests/kind/kindtest"
)

// pageCommands runs the shell commands of a docs page on the test's cluster.
type pageCommands struct {
	t         *testing.T
	s         *smoke
	home, bin string
	blocks    []string
}

// newPageCommands is the commands in text, with a home of their own and the pinned kubectl and helm.
func (s *smoke) newPageCommands(t *testing.T, text string) pageCommands {
	t.Helper()
	p := pageCommands{t: t, s: s, home: t.TempDir(), bin: t.TempDir(), blocks: pageBlocks(text)}
	if len(p.blocks) == 0 {
		t.Fatal("the page text has no shell block: the check no longer reads its commands")
	}
	for name, run := range map[string]string{
		"kubectl": kindtest.Bin(t, "KUBECTL_BIN") + "' --kubeconfig '" + s.c.Kubeconfig + "' --context '" + s.c.Context(),
		"helm":    kindtest.Bin(t, "HELM_BIN") + "' --kubeconfig '" + s.c.Kubeconfig + "' --kube-context '" + s.c.Context(),
		"port49d": filepath.Join(s.root, "bin", "port49d"),
	} {
		if err := os.WriteFile(filepath.Join(p.bin, name), []byte("#!/bin/sh\nexec '"+run+"' \"$@\"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return p
}

// try runs the one block with text in it, from the repository root as the pages say. inventory.yaml is the test's. replace is
// pairs of old and new text, for a command that a message asks to change.
func (p pageCommands) try(text string, replace ...string) (string, error) {
	p.t.Helper()
	var found []string
	for _, b := range p.blocks {
		if strings.Contains(b, text) {
			found = append(found, b)
		}
	}
	if len(found) != 1 {
		p.t.Fatalf("the docs have %d blocks of commands with %q, want one", len(found), text)
	}
	block := strings.ReplaceAll(found[0], "inventory=inventory.yaml", "inventory="+filepath.Join(filepath.Dir(p.s.policy), "inventory.yaml"))
	block = strings.NewReplacer(replace...).Replace(block)
	return p.exec(block)
}

// exec runs a block of shell commands with the home and the tools of the page's commands.
func (p pageCommands) exec(block string) (string, error) {
	p.t.Helper()
	// A rollout that never ends must fail here, where the cluster is still there to dump.
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sh", "-ec", block)
	cmd.Dir, cmd.WaitDelay = p.s.root, 10*time.Second
	cmd.Env = append(os.Environ(), "HOME="+p.home, "PATH="+p.bin+":"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// run is try for commands that have to succeed, and gives what they printed.
func (p pageCommands) run(text string) string {
	p.t.Helper()
	out, err := p.try(text)
	if err != nil {
		p.t.Fatalf("the page's commands with %q: %v: %s", text, err, kindtest.Filter(out))
	}
	return out
}
