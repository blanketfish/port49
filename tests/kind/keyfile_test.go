package kind

import (
	"strings"
	"testing"

	"github.com/blanketfish/port49/tests/kind/kindtest"
)

// keyFileMissing says whether `port49d inventory compare` failed because the file of --verify-key isn't there yet. The text is KubectlTry's error, whose stderr
// went through the secret filter: the file's path is masked in it, so only the words around the path can be matched.
func keyFileMissing(stderr string) bool {
	return strings.Contains(stderr, "named by --verify-key can't be used") && strings.Contains(stderr, "no such file or directory")
}

func TestKeyFileMissingReadsTheFilteredMessage(t *testing.T) {
	const missing = "port49d inventory compare: the inventory signing key file named by --verify-key can't be used: " +
		"open /etc/port49/config/inventory-signing.pub: no such file or directory\ncommand terminated with exit code 1\n"
	filtered := kindtest.Filter(missing)
	if strings.Contains(filtered, "inventory-signing.pub") {
		t.Fatal("the filter no longer masks the path; the comment above is out of date")
	}
	if !keyFileMissing(filtered) {
		t.Fatalf("the wait for the key's file would end at once: %s", filtered)
	}
	if other := "port49d inventory compare: port49d would refuse this list\ncommand terminated with exit code 1\n"; keyFileMissing(kindtest.Filter(other)) {
		t.Fatal("an answer of the comparison counts as a missing file, so the wait would never end")
	}
}
