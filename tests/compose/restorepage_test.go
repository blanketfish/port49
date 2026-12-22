package compose

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/docblocks"
)

// restorePage is the page whose Containers part restores the stack's three etcd members from a snapshot.
const restorePage = "../../docs/site/operate/servers/restore.md"

// The restore commands on the page name the members, their peer URLs and their volumes. They must be the ones
// compose.yaml gives the stack, or a restore made from the page builds a cluster that no member can join.
func TestTheRestorePageNamesTheComposeMembersAndVolumes(t *testing.T) {
	page, err := os.ReadFile(restorePage)
	if err != nil {
		t.Fatal(err)
	}
	composeFile, err := os.ReadFile("../../deploy/compose/compose.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var commands string
	for _, b := range docblocks.Lang(string(page), "sh") {
		if strings.Contains(b.Body, "etcdutl") || strings.Contains(b.Body, "/vol/etcd-") {
			commands += b.Body + "\n"
		}
	}
	if commands == "" {
		t.Fatal("restore.md has no block with the etcdutl restore of the Compose etcd members")
	}
	compose := string(composeFile)
	for _, n := range []string{"1", "2", "3"} {
		for _, want := range []string{"etcd-" + n + "=https://etcd-" + n + ":2380"} {
			if !strings.Contains(commands, want) {
				t.Errorf("the page's --initial-cluster lacks %q", want)
			}
			if !strings.Contains(compose, "ETCD_INITIAL_CLUSTER: ") || !strings.Contains(compose, want) {
				t.Errorf("compose.yaml no longer has %q in ETCD_INITIAL_CLUSTER", want)
			}
		}
		if !strings.Contains(compose, "etcd-"+n+"-data:/var/lib/etcd") || !strings.Contains(compose, "etcd-"+n+"-data:/vol/etcd-"+n+"-data") {
			t.Errorf("compose.yaml no longer mounts etcd-%s-data at /var/lib/etcd and, for setup, at /vol/etcd-%s-data", n, n)
		}
	}
	for _, want := range []string{"/vol/etcd-$n-data", "etcd-$n:2380", "--entrypoint etcdutl etcd-$n", "--entrypoint sh setup", "chown -R 65532:65532"} {
		if !strings.Contains(commands, want) {
			t.Errorf("the page's restore commands lack %q", want)
		}
	}
	if !regexp.MustCompile(`(?m)^\s+user: "65532:65532"`).MatchString(compose) {
		t.Error(`compose.yaml no longer runs etcd as "65532:65532", which the page's chown gives the restored data`)
	}
	if !strings.Contains(compose, "ETCD_DATA_DIR: /var/lib/etcd") {
		t.Error("compose.yaml no longer keeps etcd's data in /var/lib/etcd, where the page restores it")
	}
}
