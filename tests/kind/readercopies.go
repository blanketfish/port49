package kind

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// readerCopies is the folder where a reader keeps their own copies of the ExternalSecret examples: a link to the checkout's deploy/ folder (so that
// the pages' paths are what they say), the two files copied by the README's own `cp` block, the inventory's copied the same way, and the entries the stack
// needs switched on (UseCommentedEntries) in the copies. The shipped files are never written. The stack's Secrets and the cells that apply
// the pages' blocks read these same copies, so there is one text.
func (s *smoke) readerCopies() string {
	s.t.Helper()
	if s.copies != "" {
		return s.copies
	}
	dir := s.t.TempDir()
	if err := os.Symlink(filepath.Join(s.root, "deploy"), filepath.Join(dir, "deploy")); err != nil {
		s.t.Fatal(err)
	}
	var cp []string
	for _, b := range pageBlocks(readFile(s.t, filepath.Join(s.chart, "README.md"))) {
		if strings.Contains(b, "cp deploy/helm/port49/examples/external-secret.yaml") {
			cp = append(cp, b)
		}
	}
	if len(cp) != 1 {
		s.t.Fatalf("the Helm README has %d blocks that copy external-secret.yaml, want one", len(cp))
	}
	cmd := exec.Command("sh", "-ec", cp[0])
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		s.t.Fatalf("the README's block that copies the examples: %v: %s", err, out)
	}
	// The inventory's page copies its file in the block that also applies it, which the stack does later: so this one is copied here, the same bytes.
	writeFile(s.t, filepath.Join(dir, "external-secret-inventory.yaml"), readFile(s.t, filepath.Join(s.root, "deploy", "helm", "port49", "examples", "external-secret-inventory.yaml")))
	for _, f := range []string{"external-secret.yaml", "external-secret-install.yaml", "external-secret-inventory.yaml"} {
		body, err := UseCommentedEntries(f, readFile(s.t, filepath.Join(dir, f)))
		if err != nil {
			s.t.Fatal(err)
		}
		writeFile(s.t, filepath.Join(dir, f), body)
	}
	s.copies = dir
	return dir
}
