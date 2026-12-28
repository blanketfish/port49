package kind

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blanketfish/port49/tests/kind/kindtest"
)

// The README's `cp` block makes the reader's copies in the folder it runs in, from the path it names, and the stack's entries are switched on in the
// copies only: the shipped files are as they were.
func TestTheReaderCopiesAreMadeByTheREADMEsBlockAndLeaveTheShippedFilesAlone(t *testing.T) {
	root := kindtest.Root()
	shippedBefore := string(shipped(t, "external-secret-install.yaml"))
	s := &smoke{t: t, root: root, chart: filepath.Join(root, "deploy", "helm", "port49")}
	dir := s.readerCopies()
	for _, f := range []string{"external-secret.yaml", "external-secret-install.yaml", "external-secret-inventory.yaml"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Errorf("the reader's copy %s is missing: %v", f, err)
		}
	}
	if got := readFile(t, filepath.Join(dir, "external-secret-install.yaml")); !strings.Contains(got, "\n    - secretKey: idp-ca.pem\n") {
		t.Error("the stack's entry idp-ca.pem is not switched on in the copy")
	}
	if string(shipped(t, "external-secret-install.yaml")) != shippedBefore || strings.Contains(shippedBefore, "\n    - secretKey: idp-ca.pem\n") {
		t.Error("the shipped example has the stack's entry switched on")
	}
}
