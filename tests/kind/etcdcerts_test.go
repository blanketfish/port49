//go:build kind

package kind

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/testpki"
	"github.com/blanketfish/port49/tests/kind/kindtest"
	"github.com/blanketfish/port49/tests/shapes/shapetest"
)

const (
	etcdCertsPage    = "operate/keys/etcd-certificates.md"
	checkHealthPage  = "operate/check-health.md"
	helmReadme       = "deploy/helm/port49/README.md"
	takesNewCertLine = "new connections get the new certificate in"
)

// etcdRot is the commands of operate/keys/etcd-certificates.md for Helm, by hand, and the files they read in a home of their own. The kind stack puts etcd in the
// namespace of the release, where the pages say port49-etcd: the cell reads the pages' `-n port49-etcd` as `-n port49`, and nothing else of them.
type etcdRot struct {
	s      *smoke
	t      *testing.T
	home   string
	page   pageCommands // the Helm tabs of the page, and the blocks outside its tabs
	whole  pageCommands
	readme pageCommands
	health pageCommands
	etcdBy string // the image that etcd runs, for the client that looks into its data
	jobs   int
}

func (s *smoke) newEtcdRot(t *testing.T) *etcdRot {
	t.Helper()
	read := func(p string) string { return readFile(t, filepath.Join(s.root, p)) }
	page := read("docs/site/" + etcdCertsPage)
	e := &etcdRot{s: s, t: t}
	e.page = s.newPageCommands(t, nestedHelm(t, page))
	e.whole = s.newPageCommands(t, page)
	e.readme = s.newPageCommands(t, read(helmReadme))
	e.health = s.newPageCommands(t, nestedHelm(t, read("docs/site/"+checkHealthPage)))
	e.home = e.page.home
	e.whole.home, e.readme.home, e.health.home = e.home, e.home, e.home
	e.etcdBy = strings.TrimSpace(s.c.Kubectl("-n", ns, "get", "statefulset", "etcd", "-o", "jsonpath={.spec.template.spec.containers[0].image}"))
	return e
}

// inKind reads the pages' port49-etcd as the namespace of the stack.
func (e *etcdRot) inKind(block string) string {
	return strings.ReplaceAll(block, "-n port49-etcd", "-n "+ns)
}

// putPKI writes the files that the pages' commands read, in ~/port49-pki, from a folder that testpki wrote.
func (e *etcdRot) putPKI(dir, name string) {
	e.t.Helper()
	to := filepath.Join(e.home, name)
	if err := os.MkdirAll(to, 0o700); err != nil {
		e.t.Fatal(err)
	}
	files := map[string]string{"etcd-ca.pem": "etcd/ca.pem", "port49d.pem": "etcd/port49d.pem", "port49d-key.pem": "etcd/port49d-key.pem",
		"port49-broker.pem": "etcd/port49-broker.pem", "port49-broker-key.pem": "etcd/port49-broker-key.pem", "root.pem": "etcd/root.pem", "root-key.pem": "etcd/root-key.pem"}
	for i := 0; i < 3; i++ {
		files[fmt.Sprintf("etcd-%d.pem", i)] = fmt.Sprintf("etcd/etcd-%d.pem", i)
		files[fmt.Sprintf("etcd-%d-key.pem", i)] = fmt.Sprintf("etcd/etcd-%d-key.pem", i)
	}
	for dst, src := range files {
		writeFile(e.t, filepath.Join(to, dst), readFile(e.t, filepath.Join(dir, src)))
	}
}

// remake is the pages' way for a file that is in a Secret by hand: the command of the install that made the Secret, with --dry-run=client -o yaml | kubectl apply -f - at
// its end, for each Secret that holds a certificate or the CA.
func (e *etcdRot) remake() {
	e.t.Helper()
	pick := func(has string) string { return pickBlock(e.t, e.readme, []string{has}) }
	var cmds []string
	cmds = append(cmds, SecretCommands(pick("create secret generic etcd-tls"), "etcd-tls")...)
	cmds = append(cmds, SecretCommands(pick("create secret generic port49-etcd-port49d"), "port49-etcd-ca", "port49-etcd-port49d", "port49-etcd-broker")...)
	cmds = append(cmds, SecretCommands(pick("create secret generic port49-etcd-root"), "port49-etcd-root")...)
	if len(cmds) != 5 {
		e.t.Fatalf("the install's blocks give %d commands that make the Secrets with certificates, want 5 (etcd-tls, port49-etcd-ca, port49-etcd-port49d, port49-etcd-broker, port49-etcd-root)", len(cmds))
	}
	for _, c := range cmds {
		if out, err := e.page.sh(e.inKind(c)); err != nil {
			e.t.Fatalf("the page's way to make a Secret again: %v: %s\n%s", err, kindtest.Filter(out), firstWords(c))
		}
	}
}

// firstWords is the start of a command, for a failure: never its files' contents.
func firstWords(c string) string {
	if i := strings.Index(c, " --from-file"); i > 0 {
		return c[:i]
	}
	return c
}

func (e *etcdRot) login(when string) {
	e.t.Helper()
	api := e.s.forward("pod/t-broker-0", 8443)
	tok := shapetest.MintAfterStart(e.t, e.s.brokerDir, api, "smoke1")
	if st := e.s.device("t-port49d-0").Login("alice", tok); st != 0x01 {
		e.t.Fatalf("%s: a device login: status %d", when, st)
	}
}

func (e *etcdRot) uids() string {
	return e.s.c.Kubectl("-n", ns, "get", "pods", "t-port49d-0", "t-port49d-1", "t-broker-0", "t-broker-1", "-o", `jsonpath={range .items[*]}{.metadata.uid}:{.status.containerStatuses[0].restartCount} {end}`)
}

// storeStatus runs the check-health page's two commands until both say 3/3 members.
func (e *etcdRot) storeStatus(when string) {
	e.t.Helper()
	for _, who := range []string{"port49d store-status", "port49-broker store-status"} {
		blk := pickBlock(e.t, e.health, []string{who})
		var out string
		shapetest.WaitFor(e.t, when+": "+who+" to say 3/3 members", 4*time.Minute, func() bool {
			out, _ = e.health.sh(blk)
			return strings.Count(out, "3/3 members") >= 1
		})
	}
}

// etcdctl runs etcdctl in a Job, with the files of the Secret in the volume, and says whether it ended well and what it printed. It is the test's own client: the
// etcd image has no shell, and the pages' commands reach etcd through port49d, the broker and the backup job.
func (e *etcdRot) etcdctl(secret string, args ...string) (string, bool) {
	e.t.Helper()
	e.jobs++
	name := fmt.Sprintf("etcdctl-%d", e.jobs)
	var quoted []string
	for _, a := range args {
		quoted = append(quoted, fmt.Sprintf("%q", a))
	}
	e.s.c.Apply(fmt.Sprintf(`apiVersion: batch/v1
kind: Job
metadata: {name: %s, namespace: %s}
spec:
  backoffLimit: 0
  ttlSecondsAfterFinished: 600
  template:
    spec:
      restartPolicy: Never
      containers:
        - name: etcdctl
          image: %s
          command: [/usr/local/bin/etcdctl]
          args: ["--endpoints=https://etcd-0.etcd.%s.svc:2379,https://etcd-1.etcd.%s.svc:2379,https://etcd-2.etcd.%s.svc:2379", "--cacert=/c/ca.crt", "--cert=/c/tls.crt", "--key=/c/tls.key", "--command-timeout=20s", %s]
          volumeMounts: [{name: c, mountPath: /c, readOnly: true}]
      volumes: [{name: c, secret: {secretName: %s}}]
`, name, ns, e.etcdBy, ns, ns, ns, strings.Join(quoted, ", "), secret))
	var ok bool
	shapetest.WaitFor(e.t, "the Job "+name+" to end", 3*time.Minute, func() bool {
		done := strings.TrimSpace(e.s.c.Kubectl("-n", ns, "get", "job", name, "-o", "jsonpath={.status.succeeded}/{.status.failed}"))
		ok = strings.HasPrefix(done, "1/")
		return ok || strings.HasSuffix(done, "/1")
	})
	out, _ := e.s.c.KubectlTry("", "-n", ns, "logs", "job/"+name)
	return out, ok
}

// marker is what etcd holds before a rotation and must hold after it.
func (e *etcdRot) putMarker(value string) {
	e.t.Helper()
	if out, ok := e.etcdctl("port49-etcd-root", "put", "/rotation-check", value); !ok {
		e.t.Fatalf("etcdctl put with root's certificate: %s", kindtest.Filter(out))
	}
}

func (e *etcdRot) wantMarker(secret, value, when string) {
	e.t.Helper()
	out, ok := e.etcdctl(secret, "get", "/rotation-check", "--print-value-only")
	if !ok || strings.TrimSpace(out) != value {
		e.t.Fatalf("%s: etcd gave %q (answered: %t), want the value written before the rotation: its data is lost", when, kindtest.Filter(out), ok)
	}
}

// restartPrograms is the page's block that restarts the broker and port49d, one after the other, with the release's names and without port49-inventory (the
// page says to leave it out when you don't run it).
func (e *etcdRot) restartPrograms() {
	e.t.Helper()
	blk := pickBlock(e.t, e.page, []string{"for s in port49-inventory port49-broker port49-port49d"})
	blk = replaced(e.t, blk, "for s in port49-inventory port49-broker port49-port49d; do     # leave out port49-inventory if you don't run it", "for s in t-broker t-port49d; do")
	if out, err := e.page.sh(blk); err != nil {
		e.t.Fatalf("the page's restart of the broker and port49d: %v: %s", err, kindtest.Filter(out))
	}
}

// restartMembers deletes the etcd pods one at a time as the page says, and waits for 3/3 members and a login before the next.
func (e *etcdRot) restartMembers(when string) {
	e.t.Helper()
	del := e.inKind(pickBlock(e.t, e.page, []string{"delete pod etcd-0"}))
	for i := 0; i < 3; i++ {
		name := fmt.Sprintf("etcd-%d", i)
		if out, err := e.page.sh(replaced(e.t, del, "etcd-0", name)); err != nil {
			e.t.Fatalf("%s: the page's delete of %s: %v: %s", when, name, err, kindtest.Filter(out))
		}
		e.s.c.WaitReady(ns, name, 5*time.Minute)
		e.storeStatus(when + " after " + name)
		e.login(when + " after " + name)
	}
}

// Cell etcd_renew: operate/keys/etcd-certificates.md, "Renew the certificates", Helm by hand. New certificates for the same names from the same CA go into ~/port49-pki;
// the Secrets are made again with the install's commands and --dry-run=client -o yaml | kubectl apply -f -; port49d and the broker take them within two minutes without a
// restart (their pods are the same, their logs say it) and a device login goes on; the page's restart; both stores answer; the page's backup by hand with root's new
// certificate; and etcd still has what was written before, read with root's new certificate.
func (s *smoke) cellEtcdRenew(t *testing.T) {
	e := s.newEtcdRot(t)
	e.login("before the renewal")
	e.putMarker("before-renewal")
	was := e.uids()
	counts := func() string {
		var n []string
		for _, p := range []string{"t-port49d-0", "t-port49d-1", "t-broker-0", "t-broker-1"} {
			n = append(n, fmt.Sprint(strings.Count(s.c.Kubectl("-n", ns, "logs", p), takesNewCertLine)))
		}
		return strings.Join(n, ",")
	}
	before := counts()

	if err := s.cas.RenewKindEtcd(s.pki, ns, 3, time.Now(), 48*time.Hour); err != nil {
		t.Fatal(err)
	}
	e.putPKI(s.pki, "port49-pki")
	e.remake()
	shapetest.WaitFor(t, "port49d and the broker to take the new etcd certificate", 5*time.Minute, func() bool {
		now := strings.Split(counts(), ",")
		for i, b := range strings.Split(before, ",") {
			if now[i] == b {
				return false
			}
		}
		return true
	})
	if e.uids() != was {
		t.Fatalf("a pod restarted while port49d and the broker took the new certificate: %s, then %s", was, e.uids())
	}
	e.login("with the new certificates and no restart")
	e.wantMarker("port49-etcd-root", "before-renewal", "with root's new certificate and no restart")

	// The page: wait for etcd's pods to have the files, then restart the broker and port49d to end the old connections.
	time.Sleep(time.Minute)
	if out, err := e.page.sh(pickBlock(t, e.page, []string{"rollout restart statefulset/t-broker statefulset/t-port49d"})); err != nil {
		t.Fatalf("the page's restart: %v: %s", err, kindtest.Filter(out))
	}
	e.login("after the restart")
	e.storeStatus("after the renewal")

	// "Take a backup by hand": the page's run-once block, on the cluster's backup job.
	s.c.Apply(`apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: port49-backups, namespace: ` + ns + `}
spec:
  accessModes: [ReadWriteOnce]
  storageClassName: ` + scName + `
  resources: {requests: {storage: 1Gi}}
`)
	s.c.Apply(s.example(filepath.Join(s.chart, "examples", "backup-cronjob.yaml")))
	tab := s.newPageCommands(t, helmTabs(readFile(t, filepath.Join(s.root, "docs", "site", "install", "backups.md"))))
	cronjob := s.writeTemp("backup-cronjob.yaml", s.example(filepath.Join(s.chart, "examples", "backup-cronjob.yaml")), 0o600)
	if out, err := tab.try("delete job snapshot-check --ignore-not-found", "deploy/helm/port49/examples/backup-cronjob.yaml", cronjob); err != nil || !strings.Contains(out, "condition met") {
		t.Fatalf("the backup by hand with root's new certificate: %v: %s", err, kindtest.Filter(out))
	}
	e.wantMarker("port49-etcd-root", "before-renewal", "after the renewal")
}

// Cell etcd_ca: "Replace the CA", Helm by hand. The new CA and its certificates are made as the page says (the old folder aside, a file with both CAs); step 1 puts both
// CAs in the four Secrets (the page's block), restarts etcd's members one at a time with the page's command and the broker and port49d with the page's loop;
// step 2 makes every Secret again from the new files and restarts the broker and port49d; step 3 restarts everything in the same order. A device login works after every
// restart, etcd keeps its data, and at the end a client with root's certificate from the old CA, and the old CA alone, is refused while the new one is answered.
func (s *smoke) cellEtcdCA(t *testing.T) {
	e := s.newEtcdRot(t)
	e.login("before the CA is replaced")
	e.putMarker("before-new-ca")
	// A year on: the Secrets were renewed once by the page's own apply, so each holds the certificates and keys in its last-applied annotation. A step 1 that
	// leaves them out of an apply would take them out of the Secrets.
	e.putPKI(s.pki, "port49-pki")
	e.remake()
	holds := func() string {
		var b strings.Builder
		for _, sec := range []string{"etcd-tls", "port49-etcd-root", "port49-etcd-ca"} {
			b.WriteString(sec + ": " + s.c.Kubectl("-n", ns, "get", "secret", sec, "-o", `go-template={{range $k, $v := .data}}{{$k}} {{end}}`) + "\n")
		}
		return b.String() // the names of the entries, never what is in them
	}
	entries := holds()
	if !strings.Contains(entries, "etcd-0.crt") || !strings.Contains(entries, "tls.key") {
		t.Fatalf("the Secrets before step 1 lack their certificates: %s", entries)
	}

	oldFiles := t.TempDir()
	for _, f := range []string{"ca.pem", "root.pem", "root-key.pem"} {
		writeFile(t, filepath.Join(oldFiles, f), readFile(t, filepath.Join(s.pki, "etcd", f)))
	}
	s.secretFrom("old-root", map[string]string{"ca.crt": filepath.Join(oldFiles, "ca.pem"), "tls.crt": filepath.Join(oldFiles, "root.pem"), "tls.key": filepath.Join(oldFiles, "root-key.pem")})

	// "On your CA": the old folder aside, a new CA and every certificate, and the file with both CAs.
	e.putPKI(s.pki, "port49-pki-old")
	next := t.TempDir()
	cas, err := testpki.WriteKindCAs(next, ns, 3, "alice@example.com", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	e.putPKI(next, "port49-pki")
	cat := pickBlock(t, e.whole, []string{"cat ~/port49-pki-old/etcd-ca.pem"})
	if out, err := e.whole.sh(cat); err != nil {
		t.Fatalf("the page's cat of the two CAs: %v: %s", err, kindtest.Filter(out))
	}
	own := readFile(t, filepath.Join(e.home, "port49-pki", "etcd-ca-both.pem"))
	if strings.Count(own, "BEGIN CERTIFICATE") != 2 {
		t.Fatalf("etcd-ca-both.pem has %d certificates, want 2", strings.Count(own, "BEGIN CERTIFICATE"))
	}

	// Step 1: trust both, restart etcd's members, then the broker and port49d.
	blk := pickBlock(t, e.page, []string{"etcd-ca-both.pem", "patch_ca"})
	blk = replaced(t, blk, "patch_ca port49-etcd etcd-tls; patch_ca port49-etcd port49-etcd-root;", "patch_ca port49 etcd-tls; patch_ca port49 port49-etcd-root;")
	if out, err := e.page.sh(blk); err != nil {
		t.Fatalf("step 1, the page's block that puts both CAs in the Secrets: %v: %s", err, kindtest.Filter(out))
	}
	if after := holds(); after != entries {
		t.Fatalf("step 1 changed the entries of the Secrets: before\n%s\nafter\n%s", entries, after)
	}
	time.Sleep(2 * time.Minute) // "Wait two minutes, so that the pods have the file."
	e.restartMembers("step 1")
	e.restartPrograms()
	e.login("step 1, after the broker and port49d restarted")
	e.storeStatus("step 1")

	// Step 2: every certificate from the new CA, the Secrets made again, the broker and port49d restarted.
	e.remake()
	time.Sleep(2 * time.Minute)
	e.restartPrograms()
	e.login("step 2")
	e.storeStatus("step 2")
	e.wantMarker("port49-etcd-root", "before-new-ca", "step 2, with root's certificate from the new CA")

	// Step 3: the old CA is out of the files (step 2's commands did it), so everything restarts in the same order.
	e.restartMembers("step 3")
	e.restartPrograms()
	e.login("step 3")
	e.storeStatus("the end")
	e.wantMarker("port49-etcd-root", "before-new-ca", "at the end")
	if out, ok := e.etcdctl("old-root", "get", "/rotation-check", "--print-value-only"); ok {
		t.Fatalf("a client with root's certificate and the CA of the old PKI is answered at the end: %s", kindtest.Filter(out))
	}

	// The cells after this one use the new PKI.
	for _, f := range []string{"ca.pem", "root.pem", "root-key.pem", "port49d.pem", "port49d-key.pem", "port49-broker.pem", "port49-broker-key.pem", "port49-inventory.pem", "port49-inventory-key.pem"} {
		writeFile(t, filepath.Join(s.pki, "etcd", f), readFile(t, filepath.Join(next, "etcd", f)))
	}
	for i := 0; i < 3; i++ {
		for _, f := range []string{fmt.Sprintf("etcd-%d.pem", i), fmt.Sprintf("etcd-%d-key.pem", i)} {
			writeFile(t, filepath.Join(s.pki, "etcd", f), readFile(t, filepath.Join(next, "etcd", f)))
		}
	}
	s.cas.Etcd = cas.Etcd
}
