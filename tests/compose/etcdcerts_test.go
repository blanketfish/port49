//go:build compose

package compose

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/testpki"
	"github.com/blanketfish/port49/tests/shapes/shapetest"
)

const (
	etcdCertsPageC   = "../../docs/site/operate/keys/etcd-certificates.md"
	checkHealthPageC = "../../docs/site/operate/check-health.md"
	backupsPageC     = "../../docs/site/install/backups.md"
)

// TestComposeEtcdCertificates is operate/keys/etcd-certificates.md's Containers tabs, as the page writes them: the listing of when the certificates end;
// "Renew the certificates" (new files for the same names from the same CA in local/etcd/, `docker compose up -d`, the restart of the broker and port49d, the
// ready check, each store answers, a backup by hand with root's new certificate); and "Replace the CA" (both CAs in local/etcd/ca.pem and the restarts, the
// new CA's certificates, the old CA out and the restarts). A device login works at the start of each part and at the end; at the end a client with the old
// root certificate is refused and the new one is answered.
func TestComposeEtcdCertificates(t *testing.T) {
	see, _, ok1 := containerBlocks(t, etcdCertsPageC, "## See when they end")
	renew, _, ok2 := containerBlocks(t, etcdCertsPageC, "## Renew the certificates {#renew}")
	replace, _, ok3 := containerBlocks(t, etcdCertsPageC, "## Replace the CA {#replace-the-ca}")
	health, _, ok4 := containerBlocks(t, checkHealthPageC, "## 2. Check etcd {#store-status}")
	backup, _, ok5 := containerBlocks(t, backupsPageC, "## 1. Back up etcd")
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || len(see) != 1 || len(renew) != 3 || len(replace) != 1 || len(health) != 1 || len(backup) < 1 {
		t.Fatalf("the Containers tabs have %d, %d, %d, %d and %d blocks (tabs found: %t %t %t %t %t), want 1, 3, 1, 1 and at least 1",
			len(see), len(renew), len(replace), len(health), len(backup), ok1, ok2, ok3, ok4, ok5)
	}
	up, restart, ask := renew[0], renew[1], renew[2]
	s := newStack(t)
	r := newRestoreRun(t, s)
	s.run("up", "-d")
	s.ready("127.0.0.1:9050")
	s.ready("127.0.0.1:9049")
	brokerDir := filepath.Join(s.local, "broker")
	key, err := os.ReadFile(filepath.Join(s.local, "keys", "tacacs_v1"))
	if err != nil {
		t.Fatal(err)
	}
	dev := shapetest.Device{T: t, Addr: "127.0.0.1:49", Key: []byte(strings.TrimSuffix(string(key), "\n"))}
	mint := func() string { return shapetest.MintAfterStart(t, brokerDir, "127.0.0.1:8443", "smoke1") }
	login := func(when string) {
		t.Helper()
		loginOnceTheStoreAnswers(t, dev, mint)
		_ = when
	}
	storeStatus := func(when string) {
		t.Helper()
		var out string
		shapetest.WaitFor(t, when+": store-status to say 3/3 members for port49d and for the broker", 2*time.Minute, func() bool {
			out, _ = r.sh(health[0])
			return strings.Count(out, "3/3 members") >= 2
		})
	}
	restartAndAsk := func(what string) {
		t.Helper()
		r.must(what, restart)
		for _, l := range strings.Split(strings.TrimSpace(ask), "\n") {
			l := l
			shapetest.WaitFor(t, what+": "+l, time.Minute, func() bool { _, err := r.sh(l); return err == nil })
		}
	}
	snapshots := func() int {
		out, _ := r.sh("sudo -n ls /var/backups/port49 2>/dev/null | wc -l")
		n := 0
		for _, c := range strings.TrimSpace(out) {
			n = n*10 + int(c-'0')
		}
		return n
	}
	byHand := func(when string) {
		t.Helper()
		before := snapshots()
		r.must("the backup by hand, "+when, backup[0])
		if snapshots() != before+1 {
			t.Fatalf("%s: the backup by hand with root's certificate did not add one file to /var/backups/port49", when)
		}
	}
	endOf := func(listing, file string) string {
		for _, l := range strings.Split(listing, "\n") {
			if strings.HasPrefix(l, file+" ") {
				return l
			}
		}
		t.Fatalf("the page's listing has no line for %s:\n%s", file, listing)
		return ""
	}
	login("at the start")
	storeStatus("at the start")

	// The listing.
	first := r.must("the page's listing", see[0])
	if strings.Count(first, "notAfter=") < 5 {
		t.Fatalf("the page's listing shows %d certificate ends, want at least 5:\n%s", strings.Count(first, "notAfter="), first)
	}

	// Renew from the same CA.
	if err := s.cas.RenewEtcd(s.local, time.Now(), 23*time.Hour); err != nil {
		t.Fatal(err)
	}
	// The page says port49d and the broker take the new etcd certificate within two minutes, with no restart: their logs say so and their containers
	// are the ones that ran before.
	const takes = "new connections get the new certificate in"
	startedAt := func(svc string) string {
		id, err := exec.Command("docker", "compose", "-p", project, "-f", s.file, "ps", "-q", svc).Output()
		if err != nil || strings.TrimSpace(string(id)) == "" {
			t.Fatalf("no %s container: %v", svc, err)
		}
		out, err := exec.Command("docker", "inspect", "-f", "{{.State.StartedAt}} {{.RestartCount}}", strings.TrimSpace(string(id))).Output()
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(out))
	}
	took := func(svc string) int { return strings.Count(s.run("logs", "--no-color", svc), takes) }
	svcs := []string{"port49d", "port49-broker"}
	was, began := map[string]int{}, map[string]string{}
	for _, svc := range svcs {
		was[svc], began[svc] = took(svc), startedAt(svc)
	}
	r.must("the page's up -d", up)
	for _, svc := range svcs {
		svc := svc
		shapetest.WaitFor(t, svc+" to take the new etcd certificate without a restart", 3*time.Minute, func() bool { return took(svc) > was[svc] })
		if startedAt(svc) != began[svc] {
			t.Fatalf("%s restarted while it took the new etcd certificate", svc)
		}
	}
	login("with the new etcd certificate and no restart")
	if endOf(r.must("the listing again", see[0]), "local/etcd/etcd-2.pem") == endOf(first, "local/etcd/etcd-2.pem") {
		t.Fatal("the page's listing shows the same end for etcd-2's certificate after the renewal")
	}
	restartAndAsk("the restart after the renewal")
	storeStatus("after the renewal")
	byHand("after the renewal from the same CA")
	login("after the renewal from the same CA")

	// Replace the CA: the new PKI, both CAs trusted, every certificate renewed, the old CA out. The page's block runs up -d and restarts the members, the
	// broker and port49d, 20 seconds apart.
	oldDir := t.TempDir()
	for _, f := range []string{"ca.pem", "root.pem", "root-key.pem"} {
		b, err := os.ReadFile(filepath.Join(s.local, "etcd", f))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(oldDir, f), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	nextDir := t.TempDir()
	if _, err := testpki.WriteComposeCAs(nextDir, "alice@example.com", time.Now()); err != nil {
		t.Fatal(err)
	}
	oldCA, err := os.ReadFile(filepath.Join(s.local, "etcd", "ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	newCA, err := os.ReadFile(filepath.Join(nextDir, "etcd", "ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	writeCA := func(body []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(s.local, "etcd", "ca.pem"), body, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeCA(append(append([]byte{}, oldCA...), newCA...))
	r.must("step 1, trust both and restart", replace[0])
	s.ready("127.0.0.1:9050")
	s.ready("127.0.0.1:9049")
	storeStatus("with both CAs trusted")
	login("with both CAs trusted")
	files, err := filepath.Glob(filepath.Join(nextDir, "etcd", "*"))
	if err != nil || len(files) == 0 {
		t.Fatalf("the new PKI has no files: %v", err)
	}
	for _, f := range files {
		if filepath.Base(f) == "ca.pem" {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(s.local, "etcd", filepath.Base(f)), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	r.must("step 2, the new certificates", up)
	restartAndAsk("the restart after the new certificates")
	storeStatus("with the new certificates")
	byHand("after the CA is replaced and both are trusted")
	writeCA(newCA)
	r.must("step 3, the old CA out", replace[0])
	s.ready("127.0.0.1:9050")
	s.ready("127.0.0.1:9049")
	storeStatus("at the end")
	login("at the end")
	healthWith := func(dir string) bool {
		_, err := r.sh("docker compose run -T --rm --no-deps -v " + dir + ":/c:ro -e ETCDCTL_ENDPOINTS=https://etcd-1:2379 -e ETCDCTL_CACERT=/c/ca.pem " +
			"-e ETCDCTL_CERT=/c/root.pem -e ETCDCTL_KEY=/c/root-key.pem --entrypoint etcdctl etcd-init endpoint health")
		return err == nil
	}
	if !healthWith(filepath.Join(s.local, "etcd")) {
		t.Fatal("etcd does not answer root's new certificate at the end")
	}
	if healthWith(oldDir) {
		t.Fatal("etcd still answers root's certificate from the old CA")
	}
}
