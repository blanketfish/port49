package kind

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/docblocks"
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
		"port49":  filepath.Join(s.root, "bin", "port49"),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\nexec '"+run+"' \"$@\"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
}

// etcdInitBlock is the Helm README's block that gives port49 its etcd roles: the one with the Job's delete, its apply and its wait. It is the block as
// the page writes it: pageBlocks' rewrite of port49- names into the release's t- ones is for the release's objects, and etcd's ConfigMap and Secret are not
// part of the release, so they keep the page's names, which the Job's volumes name.
func etcdInitBlock(t *testing.T, readme string) string {
	t.Helper()
	var found []string
	for _, b := range docblocks.Lang(readme, "sh") {
		if strings.Contains(b.Body, "delete job etcd-init --ignore-not-found") {
			found = append(found, b.Body)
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
	if err != nil {
		out = append(out, []byte("\npods now (fixed fields only):\n"+s.podFacts())...)
	}
	return string(out), err
}

// podFacts is what a rollout or a Job that does not end leaves to look at, as fixed fields from kubectl and nothing else: per pod of the namespace its
// phase, and per container whether it is ready, its restarts, the reason it waits or ended, and the exit code. No log text, no event text, no name of a
// Secret.
func (s *smoke) podFacts() string {
	s.t.Helper()
	const tmpl = `{{range .items}}{{.metadata.name}} phase={{.status.phase}}{{range .status.containerStatuses}} [{{.name}} ready={{.ready}} restarts={{.restartCount}}` +
		`{{with .state.waiting}} waiting={{.reason}}{{end}}{{with .state.terminated}} terminated={{.reason}} exit={{.exitCode}}{{end}}` +
		`{{with .lastState.terminated}} last_exit={{.exitCode}} last={{.reason}}{{end}}]{{end}}{{"\n"}}{{end}}`
	out, err := s.c.KubectlTry("", "-n", ns, "get", "pods", "-o", "go-template="+tmpl)
	if err != nil {
		return "(the pods could not be listed)"
	}
	return out
}
