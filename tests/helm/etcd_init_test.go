package helm

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// fakeEtcdctl is a stand-in for etcdctl with the behaviour etcd-init depends on: a role or user that exists is
// refused with "already exists", `auth status` says whether `auth enable` ran, and every command is logged with
// whether the root certificate was given. Once auth is on, a command without that certificate is refused, as etcd
// refuses an unauthenticated one. State lives in $FAKE_STATE.
const fakeEtcdctl = `#!/bin/sh
echo "$*" >> "$FAKE_STATE/calls"
if [ -e "$FAKE_STATE/auth" ] && [ "$ETCDCTL_CERT" != /etcd-root/tls.crt ]; then
  echo "Error: etcdserver: user name is empty" >&2; exit 1
fi
case "$1 $2" in
  "endpoint health") exit 0 ;;
  "auth status")
    if [ -e "$FAKE_STATE/auth" ]; then echo "Authentication Status: true"; else echo "Authentication Status: false"; fi
    exit 0 ;;
  "auth enable") : > "$FAKE_STATE/auth"; exit 0 ;;
  "role add"|"user add")
    if [ -e "$FAKE_STATE/$1-$3" ]; then echo "Error: etcdserver: $1 name already exists" >&2; exit 1; fi
    : > "$FAKE_STATE/$1-$3"; exit 0 ;;
  "role grant-permission") echo "$*" >> "$FAKE_STATE/grants"; exit 0 ;;
  "user grant-role") exit 0 ;;
esac
echo "Error: the fake etcdctl does not know: $*" >&2
exit 2
`

// etcd-init applies the roles as etcd's root whether auth is off (the first run: roles, root user, auth enable) or
// already on (an upgrade: the roles again, and no second `auth enable`), so changed roles reach a running cluster.
// The Job's own shell runs for real, on a fake etcdctl, with its paths moved and no cluster.
func TestTheEtcdInitJobAppliesRolesAgainWhenAuthIsOn(t *testing.T) {
	var job doc
	if err := yaml.Unmarshal([]byte(read(t, "deploy/helm/port49/examples/etcd/etcd-init-job.yaml")), &job); err != nil {
		t.Fatal(err)
	}
	if got := str(at(job, "spec", "template", "spec", "restartPolicy")); got != "Never" {
		t.Errorf("restartPolicy is %q, want Never: OnFailure deletes the pod when the Job gives up, and the log with its reason", got)
	}
	script := str(at(job, "spec", "template", "spec", "containers", 0, "command", 2))
	if script == "" {
		t.Fatal("no etcd-init script")
	}
	dir := t.TempDir()
	bin, state := filepath.Join(dir, "bin"), filepath.Join(dir, "state")
	for _, d := range []string{bin, state} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range map[string]string{"etcdctl": fakeEtcdctl, "apk": "#!/bin/sh\nexit 0\n"} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	roles := filepath.Join(dir, "roles.sh")
	run := func(rolesBody string) (string, error) {
		t.Helper()
		if err := os.WriteFile(roles, []byte(rolesBody), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh", "-c", strings.ReplaceAll(script, "/roles/roles.sh", roles))
		cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "FAKE_STATE="+state)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	readFile := func(name string) string {
		b, _ := os.ReadFile(filepath.Join(state, name))
		return string(b)
	}
	first := "# port49 roles\n" +
		"etcdctl role add port49_daemon\n" +
		"etcdctl role grant-permission port49_daemon read --prefix=true /port49/v1/a/\n" +
		"etcdctl user add port49-daemon --no-password\n" +
		"etcdctl user grant-role port49-daemon port49_daemon\n"

	// 1. Auth off: the roles, the root user, then auth enable.
	if out, err := run(first); err != nil {
		t.Fatalf("the first run: %v\n%s", err, out)
	} else if !strings.HasSuffix(out, "etcd-init: the roles are applied\n") {
		t.Errorf("the README says that the log ends with \"the roles are applied\", got:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(state, "auth")); err != nil {
		t.Fatal("the first run did not enable auth")
	}
	if g := strings.Count(readFile("grants"), "\n"); g != 1 {
		t.Fatalf("the first run applied %d grants, want 1", g)
	}

	// 2. Auth on, roles changed (a second grant): the new grant is applied, as root, and auth enable is not run again.
	second := first + "etcdctl role grant-permission port49_daemon readwrite --prefix=true /port49/v1/b/\n"
	out, err := run(second)
	if err != nil {
		t.Fatalf("the run with auth on: %v\n%s", err, out)
	}
	if g := readFile("grants"); !strings.Contains(g, "readwrite --prefix=true /port49/v1/b/") {
		t.Errorf("the changed role was not applied with auth on; grants so far:\n%s", g)
	}
	if n := strings.Count(readFile("calls"), "auth enable"); n != 1 {
		t.Errorf("auth enable ran %d times over two runs, want 1", n)
	}
	if !strings.Contains(out, "applying the roles again") {
		t.Errorf("the log does not say the roles are applied again:\n%s", out)
	}

	// 3. A command that fails for another reason than "already exists" still ends the Job, with auth on as off.
	if out, err := run(second + "etcdctl role revoke nonsense\n"); err == nil {
		t.Errorf("an unknown command did not fail the Job:\n%s", out)
	}
}
