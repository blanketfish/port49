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

	"github.com/blanketfish/port49/internal/tacacs/wire"
	"github.com/blanketfish/port49/tests/kind/kindtest"
	"github.com/blanketfish/port49/tests/shapes/shapetest"
)

// Cell 10: a new sealing key, with the commands of the Helm tab on the page "Key rotation". It is the last cell: it leaves the
// release on e2, and the old file is out of the Secret, so a cell that installs with the stack's values (c1) after it breaks.
func (s *smoke) cellSealingKey(t *testing.T) {
	tab := s.sealingKeyTab(t)
	login := func(when string) shapetest.Device {
		t.Helper()
		dev := s.device("t-port49d-0")
		if st := dev.Login("alice", s.mint(s.forward("pod/t-broker-0", 8443))()); st != wire.AuthenStatusPass {
			t.Fatalf("%s: a login: status %d", when, st)
		}
		if !dev.Permits("alice") {
			t.Fatalf("%s: the session's authorization was refused", when)
		}
		return dev
	}
	// files is the names in the Secret, never what is in them.
	files := func() string {
		t.Helper()
		return strings.TrimSpace(s.c.Kubectl("-n", ns, "get", "secret", "port49-encryption", "-o", `go-template={{range $k, $v := .data}}{{$k}} {{end}}`))
	}
	// used is the page's check: the name of every key file that the two ConfigMaps give.
	used := func() string {
		t.Helper()
		var names []string
		for _, l := range strings.Split(strings.TrimSpace(tab.run("get configmap")), "\n") {
			names = append(names, l[strings.LastIndex(l, "/")+1:])
		}
		return strings.Join(names, " ")
	}
	want := func(what, got, want string) {
		t.Helper()
		if got != want {
			t.Fatalf("%s: %q, want %q", what, got, want)
		}
	}

	login("before the rotation")
	if out := tab.run("helm get values"); !strings.Contains(out, "id: c1") || !strings.Contains(out, "key: encryption.key") {
		t.Fatalf("the page's command doesn't show the names in use: %s", kindtest.Filter(out))
	}
	if err := os.Mkdir(filepath.Join(tab.home, "port49-secrets"), 0o700); err != nil {
		t.Fatal(err)
	}
	tab.run("port49d key sealing")
	if out := tab.run("create secret generic"); strings.Count(out, "32 bytes") != 2 {
		t.Fatalf("the page's describe doesn't show two keys of 32 bytes: %s", kindtest.Filter(out))
	}
	want("the Secret after the new key", files(), "encryption-e2 encryption.key")
	tab.run("encryption.previous.id=e2")
	want("the key files of step 1", used(), "encryption.key encryption-e2 encryption.key encryption-e2")
	login("after step 1")

	tab.run("encryption.id=e2")
	want("the key files of step 2", used(), "encryption-e2 encryption.key encryption-e2 encryption.key")
	if !s.device("t-port49d-0").Permits("alice") {
		t.Fatal("after step 2, a session from before it is refused: the old key doesn't open it")
	}
	login("after step 2")

	// What the page warns about: helm says yes, and the page's check shows the old key.
	s.helmRun("upgrade", release, s.chart, "--reuse-values", "--set", "encryption.previous=null")
	want("the key files after encryption.previous=null", used(), "encryption-e2 encryption.key encryption-e2 encryption.key")

	tab.run("encryption.previous.id= ")
	want("the key files of step 3", used(), "encryption-e2 encryption-e2")
	login("after step 3")
	if out := tab.run(`"op": "remove"`); !strings.Contains(out, "encryption-e2:") || strings.Contains(out, "encryption.key:") {
		t.Fatalf("the page's describe doesn't show what is left: %s", kindtest.Filter(out))
	}
	want("the Secret after step 3", files(), "encryption-e2")

	// Every process reads the Secret again, and opens what was sealed before the restart.
	s.c.Kubectl("-n", ns, "rollout", "restart", "statefulset/t-port49d", "statefulset/t-broker")
	for _, name := range []string{"port49d", "broker"} {
		s.c.Kubectl("-n", ns, "rollout", "status", "statefulset/t-"+name, "--timeout=6m")
	}
	if !s.device("t-port49d-0").Permits("alice") {
		t.Fatal("a session from before the restart is refused: the new key doesn't open it")
	}
	login("after a restart without the old file")
}

// sealingKeyTab is the shell commands of the Helm tab under "The encryption: key" on the key rotation page. The release there
// is port49, and t here.
type sealingKeyTab struct {
	t         *testing.T
	root      string
	home, bin string
	blocks    []string
}

func (s *smoke) sealingKeyTab(t *testing.T) sealingKeyTab {
	t.Helper()
	p := sealingKeyTab{t: t, root: s.root, home: t.TempDir(), bin: t.TempDir(),
		blocks: sealingKeyBlocks(readFile(t, filepath.Join(s.root, "docs", "site", "admin", "key-rotation.md")))}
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

// run runs the tab's one block of commands with text in it, from the repository root, and gives what it printed.
func (p sealingKeyTab) run(text string) string {
	p.t.Helper()
	var found []string
	for _, b := range p.blocks {
		if strings.Contains(b, text) {
			found = append(found, b)
		}
	}
	if len(found) != 1 {
		p.t.Fatalf("the tab has %d blocks of commands with %q, want one", len(found), text)
	}
	// A rollout that never ends must fail here, where the cluster is still there to dump.
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sh", "-ec", found[0])
	cmd.Dir, cmd.WaitDelay = p.root, 10*time.Second
	cmd.Env = append(os.Environ(), "HOME="+p.home, "PATH="+p.bin+":"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		p.t.Fatalf("the page's commands with %q: %v: %s", text, err, kindtest.Filter(string(out)))
	}
	return string(out)
}
