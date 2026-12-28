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

	"gopkg.in/yaml.v3"

	"github.com/blanketfish/port49/tests/kind/kindtest"
	"github.com/blanketfish/port49/tests/shapes/shapetest"
)

// pageCommands runs the shell commands of a docs page on the test's cluster.
type pageCommands struct {
	t         *testing.T
	s         *smoke
	home, bin string
	blocks    []string
	dir       string // where the commands run, when it isn't the repository: a folder of the reader's own copies
	steps     []valuesStep
}

// newPageCommands is the commands in text, with a home of their own and the pinned kubectl and helm.
func (s *smoke) newPageCommands(t *testing.T, text string) pageCommands {
	t.Helper()
	p := pageCommands{t: t, s: s, home: t.TempDir(), bin: t.TempDir(), blocks: pageBlocks(text), steps: valuesSteps(text)}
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

// try runs the one block with text in it, from the repository root as the pages say. replace is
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
	block, err := shapetest.Replace(block, replace...)
	if err != nil {
		p.t.Fatal(err)
	}
	return p.sh(block)
}

// sh runs commands of the page. Their values.yaml is the test's.
func (p pageCommands) sh(block string) (string, error) {
	p.t.Helper()
	if strings.Contains(block, "-f values.yaml") {
		p.edit(nil)
		block = strings.ReplaceAll(block, "-f values.yaml", "-f "+p.valuesFile())
	}
	// A rollout that never ends must fail here, where the cluster is still there to dump.
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sh", "-ec", block)
	cmd.Dir, cmd.WaitDelay = p.s.root, 10*time.Second
	if p.dir != "" {
		cmd.Dir = p.dir
	}
	cmd.Env = append(os.Environ(), "HOME="+p.home, "PATH="+p.bin+":"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// blockAt is the nth (from 0) block that has text in it, for a page that shows the same commands twice.
func (p pageCommands) blockAt(text string, nth int) string {
	p.t.Helper()
	var found []string
	for _, b := range p.blocks {
		if strings.Contains(b, text) {
			found = append(found, b)
		}
	}
	if nth >= len(found) {
		p.t.Fatalf("the docs have %d blocks of commands with %q, want a block number %d", len(found), text, nth+1)
	}
	return found[nth]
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

func (p pageCommands) valuesFile() string { return filepath.Join(p.home, "values.yaml") }

// edit changes the values file that a reader of the pages keeps. The first time, it holds what the release runs with.
func (p pageCommands) edit(change func(values map[string]any)) {
	p.t.Helper()
	raw, err := os.ReadFile(p.valuesFile())
	if os.IsNotExist(err) {
		raw = []byte(p.s.helmRun("get", "values", release, "-o", "yaml"))
	} else if err != nil {
		p.t.Fatal(err)
	}
	values := parseValues(p.t, string(raw))
	if change != nil {
		change(values)
	}
	if raw, err = yaml.Marshal(values); err != nil {
		p.t.Fatal(err)
	}
	writeFile(p.t, p.valuesFile(), string(raw))
}

// tryUpgrade writes the page's one edit of values.yaml with mark in it, and runs the commands under it. fill puts the test's own
// values in place of the page's examples; it gets the map inventoryService.
func (p pageCommands) tryUpgrade(mark, cmd string, fill func(service map[string]any)) (string, error) {
	p.t.Helper()
	step, err := oneStep(p.steps, mark, cmd)
	if err != nil {
		p.t.Fatal(err)
	}
	p.edit(func(values map[string]any) {
		if err := applyValues(values, step.Values); err != nil {
			p.t.Fatal(err)
		}
		if fill != nil {
			fill(values["inventoryService"].(map[string]any))
		}
	})
	return p.sh(step.Commands)
}

// upgrade is tryUpgrade for commands that have to succeed.
func (p pageCommands) upgrade(mark, cmd string, fill func(service map[string]any)) {
	p.t.Helper()
	if out, err := p.tryUpgrade(mark, cmd, fill); err != nil {
		p.t.Fatalf("the page's edit with %q: %v: %s\npods now (fixed fields only):\n%s", mark, err, kindtest.Filter(out), p.podFacts())
	}
}

func parseValues(t *testing.T, text string) map[string]any {
	t.Helper()
	values := map[string]any{}
	if err := yaml.Unmarshal([]byte(text), &values); err != nil {
		t.Fatal(err)
	}
	return values
}

// podFacts is what a rollout that does not end leaves to look at, as fixed fields from kubectl and nothing else: per pod of the namespace its phase, and
// per container whether it is ready, its restarts, the reason it waits or ended, and the exit code. No log text, no event text, no name of a Secret.
func (p pageCommands) podFacts() string {
	p.t.Helper()
	const tmpl = `{{range .items}}{{.metadata.name}} phase={{.status.phase}}{{range .status.containerStatuses}} [{{.name}} ready={{.ready}} restarts={{.restartCount}}` +
		`{{with .state.waiting}} waiting={{.reason}}{{end}}{{with .state.terminated}} terminated={{.reason}} exit={{.exitCode}}{{end}}` +
		`{{with .lastState.terminated}} last_exit={{.exitCode}} last={{.reason}}{{end}}]{{end}}{{"\n"}}{{end}}`
	out, err := p.s.c.KubectlTry("", "-n", ns, "get", "pods", "-o", "go-template="+tmpl)
	if err != nil {
		return "(the pods could not be listed)"
	}
	return out
}
