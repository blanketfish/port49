package helm

import (
	"strings"
	"testing"
)

// The pod with etcd's root rights runs pinned software only: the image by digest, and etcdctl of the example's etcd by its SHA-256, the
// one the guide for Linux packages checks too.
func TestTheRootShellRunsPinnedSoftwareOnly(t *testing.T) {
	d := decodeDocs(t, "etcd-root-shell.yaml", []byte(read(t, "deploy/helm/port49/examples/etcd/etcd-root-shell.yaml")))[0]
	c := at(d, "spec", "containers", 0)
	if img := str(at(c, "image")); !strings.Contains(img, "@sha256:") {
		t.Errorf("the image %q isn't pinned by digest", img)
	}
	etcd := decodeDocs(t, "statefulset.yaml", []byte(read(t, "deploy/helm/port49/examples/etcd/statefulset.yaml")))[0]
	version, _, _ := strings.Cut(strings.TrimPrefix(str(at(etcd, "spec", "template", "spec", "containers", 0, "image")), "gcr.io/etcd-development/etcd:"), "@")
	script := str(at(c, "command", 2))
	guide := read(t, "deploy/systemd/README.md")
	_, sum, _ := strings.Cut(script, "a=amd64 sum=")
	sum, _, _ = strings.Cut(sum, " ")
	if !strings.Contains(script, "v="+version+"\n") || len(sum) != 64 || !strings.Contains(guide, sum) || !strings.Contains(guide, "etcd-"+version+"-linux-amd64.tar.gz") {
		t.Errorf("etcdctl isn't %s with the SHA-256 of the guide", version)
	}
	if check := strings.Index(script, "sha256sum -c"); check < 0 || check > strings.Index(script, "tar -x") || !strings.HasPrefix(script, "set -eu\n") {
		t.Error("the download isn't checked before it is unpacked")
	}
	for _, k := range []string{"runAsNonRoot", "readOnlyRootFilesystem"} {
		if at(c, "securityContext", k) != true {
			t.Errorf("%s isn't set", k)
		}
	}
}
