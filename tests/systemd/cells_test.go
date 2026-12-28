//go:build systemd

package systemd

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/tacacs/wire"
	"github.com/blanketfish/port49/internal/testpki"
	"github.com/blanketfish/port49/tests/shapes/shapetest"
	"github.com/blanketfish/port49/tests/systemd/sdtest"
)

// reloadCell: README says `systemctl reload port49-broker` re-reads the attestation roots (ExecReload=
// is a SIGHUP, internal/port49d/permfa.go). A second root is added and removed again; each reload says
// "re-read: N roots (was M)" and the broker is not restarted.
func reloadCell(t *testing.T, u stack) {
	t.Helper()
	b := u.b
	// ExecReload is `kill -HUP $MAINPID`: with the broker stopped or restarting there is no MAINPID and
	// the reload fails. An earlier cell may have left it restarting, so wait for it to be up and ready.
	shapetest.WaitFor(t, "the broker to be active with a main process", 2*time.Minute, func() bool {
		s := b.show("port49-broker", "ActiveState", "MainPID")
		return s["ActiveState"] == "active" && s["MainPID"] != "" && s["MainPID"] != "0"
	})
	shapetest.Ready(t, "127.0.0.1:9050")
	orig := readHost(t, filepath.Join(u.brokerDir, shapetest.RootsName))
	started := b.show("port49-broker", "ExecMainStartTimestamp")["ExecMainStartTimestamp"]
	lastReRead := func(since int64) (n, was int, ok bool) {
		all := sdtest.ReRead(b.journal("port49-broker", since))
		if len(all) == 0 {
			return 0, 0, false
		}
		l := all[len(all)-1]
		return l[0], l[1], true
	}
	reload := func(what string, want func(n, was int) bool) (int, int) {
		t.Helper()
		since := b.epoch()
		if out, err := b.exec("", "systemctl", "reload", "port49-broker"); err != nil {
			st := b.show("port49-broker", "ActiveState", "SubState", "MainPID", "ExecMainStatus", "NRestarts")
			t.Fatalf("systemctl reload port49-broker: %v\n%s\nActiveState=%s SubState=%s MainPID=%s ExecMainStatus=%s NRestarts=%s",
				err, filter(out), st["ActiveState"], st["SubState"], st["MainPID"], st["ExecMainStatus"], st["NRestarts"])
		}
		var n, was int
		shapetest.WaitFor(t, what, 30*time.Second, func() bool {
			var ok bool
			n, was, ok = lastReRead(since)
			return ok && want(n, was)
		})
		return n, was
	}
	base, _ := reload("the baseline reload to say how many roots it holds", func(n, was int) bool { return n == was })
	extra, err := testpki.NewPIV(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	added := strings.Count(string(extra.Anchors()), "BEGIN CERTIFICATE")
	b.put(rootsRef, "root:root", "0644", orig+"\n"+string(extra.Anchors()))
	reload(fmt.Sprintf("a reload to read %d roots (was %d)", base+added, base), func(n, was int) bool { return n == base+added && was == base })
	b.put(rootsRef, "root:root", "0644", orig)
	reload(fmt.Sprintf("a reload to read %d roots (was %d)", base, base+added), func(n, was int) bool { return n == base && was == base+added })
	if got := b.show("port49-broker", "ExecMainStartTimestamp", "ActiveState"); got["ExecMainStartTimestamp"] != started || got["ActiveState"] != "active" {
		t.Fatalf("a reload restarted or stopped the broker: started %q then %q, state %q", started, got["ExecMainStartTimestamp"], got["ActiveState"])
	}
}

// taskSevenExposure is what Task 7 measured, offline, with systemd 259 after the hardening: the score
// the units must not exceed. Debian trixie's systemd is older, so a higher online score is a finding to
// report, not a number to loosen.
var taskSevenExposure = map[string]float64{"port49d.service": 2.0, "port49-broker.service": 1.8,
	"port49-inventory.service": 1.8}

// hardeningCell records `systemd-analyze security` for the three units and fails above Task 7's numbers.
func hardeningCell(t *testing.T, b box) {
	t.Helper()
	scores, err := sdtest.ParseSecurity(b.sh("systemd-analyze security --no-pager port49d.service port49-broker.service port49-inventory.service"))
	if err != nil {
		t.Fatal(err)
	}
	for _, unit := range []string{"port49d.service", "port49-broker.service", "port49-inventory.service"} {
		got, ok := scores[unit]
		if !ok {
			t.Fatalf("systemd-analyze security printed no row for %s", unit)
		}
		fmt.Fprintf(os.Stderr, "systemd smoke: exposure of %s is %.1f (Task 7, offline: %.1f)\n", unit, got, taskSevenExposure[unit])
		if got > taskSevenExposure[unit] {
			t.Errorf("%s scores %.1f, above Task 7's %.1f: a directive the unit sets is not in force here", unit, got, taskSevenExposure[unit])
		}
	}
}

// listed is the names in dir, sorted.
func listed(b box, dir string) []string {
	names := strings.Fields(b.sh("ls -A " + dir))
	sort.Strings(names)
	return names
}

// backupsCell runs the shipped snapshot unit (with the ETCDCTL_ environment its comment says to set) and
// the shipped export unit. The snapshot is the success path: a 0600 file in the 0700 directory
// tmpfiles-etcd.conf makes, a second run that leaves the first one's file alone, retention keeping a recent one and dropping an old one. This
// smoke's broker has no directory_password verifier, so the export refuses ("so it holds no second
// factors", internal/port49d/enrollcmd.go): the cell holds the unit's other promise, that a failed
// run changes nothing: no temporary file, no dated file, and no retention sweep.
func backupsCell(t *testing.T, u stack) {
	t.Helper()
	b := u.b
	ex := filepath.Join(u.root, "deploy", "systemd", "examples")
	for _, f := range []string{"port49-etcd-snapshot.service", "port49-enrollments-export.service"} {
		b.put("/etc/systemd/system/"+f, "root:root", "0644", readHost(t, filepath.Join(ex, f)))
	}
	b.sh("mkdir -p /etc/systemd/system/port49-etcd-snapshot.service.d")
	b.put("/etc/systemd/system/port49-etcd-snapshot.service.d/smoke.conf", "root:root", "0644",
		"[Service]\nEnvironment=ETCDCTL_ENDPOINTS="+members[0]+" ETCDCTL_CACERT=/etc/etcd/pki/ca.pem ETCDCTL_CERT=/etc/etcd/pki/root.pem ETCDCTL_KEY=/etc/etcd/pki/root-key.pem\n")
	b.sh("systemctl daemon-reload")

	// The snapshot.
	const snapDir = "/var/backups/port49"
	b.sh("touch -d '20 days ago' " + snapDir + "/etcd-2000-01-01.db")
	b.sh("touch -d '3 days ago' " + snapDir + "/etcd-2000-01-02.db")
	if out, err := b.exec("", "systemctl", "start", "port49-etcd-snapshot.service"); err != nil {
		t.Fatalf("port49-etcd-snapshot.service: %v\n%s\n%s", err, filter(out), filter(b.journal("port49-etcd-snapshot", 0)))
	}
	made := func() []string {
		return slices.DeleteFunc(listed(b, snapDir), func(f string) bool { return f == "etcd-2000-01-01.db" || f == "etcd-2000-01-02.db" })
	}
	first := made()
	if len(first) != 1 || !regexp.MustCompile(`^etcd-\d{8}T\d{6}Z\.db$`).MatchString(first[0]) {
		t.Fatalf("%s holds %v, want one new snapshot named after its time", snapDir, first)
	}
	st, err := sdtest.ParseStat(b.sh("stat -c '%U:%G %a %n' " + snapDir + " " + snapDir + "/" + first[0]))
	if err != nil {
		t.Fatal(err)
	}
	if err := st[0].Want("root:root", "700"); err != nil {
		t.Error(err)
	}
	if err := st[1].Want("root:root", "600"); err != nil {
		t.Error(err)
	}
	if got := listed(b, snapDir); slices.Contains(got, "etcd-2000-01-01.db") || !slices.Contains(got, "etcd-2000-01-02.db") {
		t.Errorf("%s holds %v, want the 3-day-old one kept and the 20-day-old one gone", snapDir, got)
	}
	// A later run the same day replaces nothing: after damage, the last good snapshot is still there.
	sum := b.sh("sha256sum " + snapDir + "/" + first[0])
	b.sh("sleep 1; systemctl start port49-etcd-snapshot.service")
	if second := made(); len(second) != 2 || !slices.Contains(second, first[0]) || b.sh("sha256sum "+snapDir+"/"+first[0]) != sum {
		t.Errorf("after a second run %s holds %v, want the first snapshot unchanged and a new one", snapDir, second)
	}

	// The export.
	const expDir = "/var/backups/port49-broker"
	st, err = sdtest.ParseStat(b.sh("stat -c '%U:%G %a %n' " + expDir))
	if err != nil {
		t.Fatal(err)
	}
	if err := st[0].Want("port49-broker:port49-broker", "700"); err != nil {
		t.Error(err)
	}
	b.sh("runuser -u port49-broker -- sh -c \"cd " + expDir + " && umask 077 && touch -d '20 days ago' enrollments-2000-01-01.json && touch -d '3 days ago' enrollments-2000-01-02.json\"")
	since := b.epoch()
	if out, err := b.exec("", "systemctl", "start", "port49-enrollments-export.service"); err == nil {
		t.Fatalf("the export succeeded on a broker with no directory_password verifier:\n%s", filter(out))
	}
	if got := b.show("port49-enrollments-export", "Result")["Result"]; got != "exit-code" {
		t.Errorf("the export unit's Result is %q, want exit-code", got)
	}
	if j := b.journal("port49-enrollments-export", since); !strings.Contains(j, "no directory_password verifier") {
		t.Errorf("the export did not fail for the reason this cell expects:\n%s", filter(j))
	}
	if got := listed(b, expDir); strings.Join(got, " ") != "enrollments-2000-01-01.json enrollments-2000-01-02.json" {
		t.Errorf("a failed export changed %s: it holds %v, want the two files this cell made (no .tmp, no dated file, no retention sweep)", expDir, got)
	}
}

// deb is a package's file in dist/ for this machine's architecture, and the version in its name.
func (b box) deb(pkg string) (file, version string) {
	b.t.Helper()
	suffix := "_" + runtime.GOARCH + ".deb"
	debs, _ := filepath.Glob(filepath.Join(b.root, "dist", pkg+"_*"+suffix))
	if len(debs) != 1 {
		b.t.Fatalf("want exactly one dist/%s_*%s (make packages), found %d", pkg, suffix, len(debs))
	}
	return debs[0], strings.TrimSuffix(strings.TrimPrefix(filepath.Base(debs[0]), pkg+"_"), suffix)
}

// reports fails unless the installed binary runs and prints the package's version.
func (b box) reports(name, version string) {
	b.t.Helper()
	if got, want := strings.TrimSpace(b.sh("/usr/bin/"+name+" --version")), name+" "+version; got != want {
		b.t.Fatalf("%s --version printed %q, want %q", name, got, want)
	}
}

// kept lists what an admin still has after removing the server package, one line per file or directory:
// path, type, owner and mode. A file that nothing writes to while the services stop (the configuration, the
// keys, the backups) has a second line with its checksum. The broker and port49-inventory may still write their
// state, so that has none, and port49d may drain its accounting spool, so only the spool's directory is listed.
// Sockets are left out: port49-inventory takes its own away as it stops. The services run while the first list is
// made, so a file may go away while find reads its directory; that is no error.
const kept = `set -e
find /etc/port49 /etc/port49-inventory /var/backups/port49-broker /var/lib/port49-broker /var/lib/port49-broker-inventory /var/lib/port49-inventory -ignore_readdir_race ! -type s -printf '%p %y %u:%g %m\n'
find /var/spool/port49d -maxdepth 0 -printf '%p %y %u:%g %m\n'
find /etc/port49 /etc/port49-inventory /var/backups/port49-broker -type f -exec sha256sum {} + | while read -r sum path; do echo "$path#content $sum"; done`

// removeCell removes the server package while its units run. Removal stops them and takes the binaries, the
// units and their enable links away, and leaves what kept lists as it was. The client package, which
// conflicts with the server's, then installs and its binary starts. Last the server package comes back, and
// a sync and a login work on what the removal left. It runs after inventoryCell, whose NetBox still answers.
func removeCell(t *testing.T, u stack) {
	t.Helper()
	b := u.b
	// A sync that answers also means that the service has started and written what it had to.
	synced := func(when string) {
		t.Helper()
		shapetest.WaitFor(t, "port49-inventory to sync "+when, 2*time.Minute, func() bool {
			_, err := b.exec("", "sudo", "port49-inventory", "sync")
			return err == nil
		})
	}
	b.sh("systemctl start port49-inventory") // inventoryCell leaves it stopped
	synced("before the removal")
	units := []string{"port49-broker", "port49-inventory", "port49d"}
	// A service the package gains must be in this cell too: started before it, and its files in kept.
	var shipped []string
	for _, p := range strings.Fields(b.sh("dpkg -L port49-server")) {
		if name, ok := strings.CutSuffix(p, ".service"); ok && filepath.Dir(p) == "/usr/lib/systemd/system" {
			shipped = append(shipped, filepath.Base(name))
		}
	}
	sort.Strings(shipped)
	if strings.Join(shipped, " ") != strings.Join(units, " ") {
		t.Fatalf("port49-server ships the services %v and this cell covers %v: start the new one before the cell, add it to units, and add its directories to kept", shipped, units)
	}
	for _, unit := range units {
		if s := b.show(unit, "ActiveState")["ActiveState"]; s != "active" {
			t.Fatalf("%s is %s before the removal, so this cell could not show that the removal stops it", unit, s)
		}
	}
	before := sdtest.KeptFiles(b.sh(kept))
	for _, dir := range []string{"/etc/port49/", "/etc/port49-inventory/signing/", "/var/backups/port49-broker/", "/var/lib/port49-broker/",
		"/var/lib/port49-broker-inventory/", "/var/lib/port49-inventory/"} {
		found := false
		for path := range before {
			found = found || strings.HasPrefix(path, dir)
		}
		if !found {
			t.Fatalf("%s is empty before the removal, so this cell could not show that the removal keeps it", dir)
		}
	}
	b.sh("apt-get remove -y port49-server")
	for _, unit := range units {
		if s := b.show(unit, "ActiveState", "MainPID"); s["ActiveState"] == "active" || s["MainPID"] != "0" {
			t.Errorf("%s still runs after the package is removed (%s, main process %s)", unit, s["ActiveState"], s["MainPID"])
		}
		for _, p := range []string{"/usr/bin/" + unit, "/usr/lib/systemd/system/" + unit + ".service",
			"/etc/systemd/system/multi-user.target.wants/" + unit + ".service"} {
			if _, err := b.exec("", "test", "-e", p, "-o", "-L", p); err == nil {
				t.Errorf("%s is still there after the package is removed", p)
			}
		}
	}
	after := sdtest.KeptFiles(b.sh(kept))
	for _, p := range sdtest.KeptProblems(before, after) {
		t.Errorf("removing the package should leave this alone: %s", p)
	}
	b.sh("id port49d && id port49-broker && id port49-inventory")
	var left []string
	for path := range after {
		if !strings.HasSuffix(path, "#content") {
			left = append(left, path)
		}
	}
	sort.Strings(left)
	fmt.Fprintf(os.Stderr, "systemd smoke: removing port49-server left the users port49d, port49-broker and port49-inventory, and:\n%s\n", strings.Join(left, "\n"))

	client, version := b.deb("port49")
	if out, err := b.docker("", "cp", client, container+":/smoke/port49.deb"); err != nil {
		t.Fatalf("docker cp the client package: %v\n%s", err, out)
	}
	b.sh("apt-get install -y --no-install-recommends /smoke/port49.deb")
	b.reports("port49", version)
	b.sh("apt-get remove -y port49")

	b.sh("apt-get install -y --no-install-recommends /smoke/port49-server.deb")
	b.sh("systemctl enable --now port49-inventory port49-broker port49d")
	shapetest.Ready(t, "127.0.0.1:9050")
	shapetest.Ready(t, "127.0.0.1:9049")
	synced("after the package came back")
	// This host is leaf-01 since inventoryCell.
	if st := u.dev.Login("alice", shapetest.Mint(t, u.brokerDir, "127.0.0.1:8443", "leaf-01")); st != wire.AuthenStatusPass {
		t.Fatalf("a login after the package was removed and installed again: status %d", st)
	}
}
