package kind

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blanketfish/port49/tests/kind/kindtest"
	"github.com/blanketfish/port49/tests/shapes/shapetest"
)

// writeShims puts the pinned kubectl, helm and port49d in dir as commands that name this cluster, so that a page's block runs as it is written.
func (s *smoke) writeShims(t *testing.T, dir string) {
	t.Helper()
	for name, run := range map[string]string{
		"kubectl": kindtest.Bin(t, "KUBECTL_BIN") + "' --kubeconfig '" + s.c.Kubeconfig + "' --context '" + s.c.Context(),
		"helm":    kindtest.Bin(t, "HELM_BIN") + "' --kubeconfig '" + s.c.Kubeconfig + "' --kube-context '" + s.c.Context(),
		"port49d": filepath.Join(s.root, "bin", "port49d"),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\nexec '"+run+"' \"$@\"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
}

// etcdInitBlock is the Helm README's block that gives port49 its etcd roles: the one with the Job's delete, its apply and its wait.
func etcdInitBlock(t *testing.T, readme string) string {
	t.Helper()
	var found []string
	for _, b := range pageBlocks(readme) {
		if strings.Contains(b, "delete job etcd-init --ignore-not-found") {
			found = append(found, b)
		}
	}
	if len(found) != 1 {
		t.Fatalf("the Helm README has %d blocks with the delete of the Job etcd-init, want one", len(found))
	}
	return found[0]
}

// runEtcdInit runs the README's block for etcd's roles as it is written, in a folder that has roles.sh and a home that has ~/port49-pki with the etcd files,
// against this cluster's namespace and the test's copy of the Job (the image and the names of this cluster). It gives the block's output.
func (s *smoke) runEtcdInit(roles string) (string, error) {
	t := s.t
	t.Helper()
	home, dir, bin := t.TempDir(), t.TempDir(), t.TempDir()
	s.writeShims(t, bin)
	for from, to := range map[string]string{"etcd/ca.pem": "etcd-ca.pem", "etcd/root.pem": "root.pem", "etcd/root-key.pem": "root-key.pem"} {
		if err := os.MkdirAll(filepath.Join(home, "port49-pki"), 0o700); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(home, "port49-pki", to), readFile(t, s.pkiFile(from)))
	}
	writeFile(t, filepath.Join(dir, "roles.sh"), roles)
	body, err := etcdExample(readFile(t, filepath.Join(s.chart, "examples", "etcd", "etcd-init-job.yaml")))
	if err != nil {
		t.Fatal(err)
	}
	job := s.writeTemp("etcd-init-job.yaml", body, 0o600)
	block, err := shapetest.Replace(etcdInitBlock(t, readFile(t, filepath.Join(s.chart, "README.md"))), "-n port49-etcd", "-n "+ns, "deploy/helm/port49/examples/etcd/etcd-init-job.yaml", job)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-ec", block)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "HOME="+home, "PATH="+bin+":"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	return string(out), err
}
