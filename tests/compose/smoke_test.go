//go:build compose

// Package compose is the container shape's smoke test (plan 7f, Task 1; plan
// 12b, Task 6): deploy/compose brought up on a fresh PKI, a device login
// through it, the stack recreated with its volumes kept, and then the same
// session's next command answered, a token minted before redeemed, and the
// broker's broker.state_dir accepted as it was left. Then a device key
// version added with no restart, the admin cells (a revoke with no touch is
// 401, and the break-glass revoke and lift round trip), and a check that no
// secret is in any container's environment. `make compose-smoke` runs it;
// `go test ./...` never builds it.
package compose

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/tacacs/wire"
	"github.com/blanketfish/port49/internal/testpki"
	"github.com/blanketfish/port49/tests/shapes/shapetest"
)

const (
	project  = "port49smoke"
	rootsRef = "/etc/port49/broker/" + shapetest.RootsName
)

// stack runs docker compose on deploy/compose/compose.yaml as project,
// with local as PORT49_COMPOSE_LOCAL and config as PORT49_COMPOSE_CONFIG.
type stack struct {
	t                   *testing.T
	file, local, config string
	inventory           bool        // compose.inventory.yaml too
	extra               []string    // more compose files, after the others
	cas                 testpki.CAs // the CAs of local, in memory
}

func (s stack) run(args ...string) string {
	s.t.Helper()
	out, err := s.try(args...)
	if err != nil {
		s.t.Fatalf("docker compose %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

func (s stack) try(args ...string) (string, error) {
	out, err := s.compose(args...).CombinedOutput()
	return string(out), err
}

// compose is `docker compose` with args on the stack's files.
func (s stack) compose(args ...string) *exec.Cmd {
	files := []string{"compose", "-p", project, "-f", s.file}
	if s.inventory {
		files = append(files, "-f", filepath.Join(filepath.Dir(s.file), "compose.inventory.yaml"))
	}
	for _, f := range s.extra {
		files = append(files, "-f", f)
	}
	cmd := exec.Command("docker", append(files, args...)...)
	cmd.Env = append(os.Environ(), "PORT49_COMPOSE_LOCAL="+s.local, "PORT49_COMPOSE_CONFIG="+s.config)
	return cmd
}

// newStack writes the trial PKI and a copy of the shipped config, rendered
// for the admin cells (AdminBroker, AdminPolicy), and returns the stack with
// the cleanup that takes it down, volumes too, even on failure.
func newStack(t *testing.T) stack {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	local := t.TempDir()
	cas, err := testpki.WriteComposeCAs(local, "alice@example.com", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	_, subject := shapetest.AdminSetup(t, filepath.Join(local, "broker"))
	shipped := filepath.Join(root, "deploy", "compose", "config")
	cfg := t.TempDir()
	entries, err := os.ReadDir(shipped)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(shipped, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		switch e.Name() {
		case "inventory.yaml":
			// The shipped file lists no device. The tests mint a login for smoke1, which is this host as the stack's
			// network presents it (the gateway).
			b = []byte("devices:\n  - {name: smoke1, platform: arista_eos, addresses: [172.30.49.1]}\n")
		case "port49-broker.yaml":
			b = []byte(shapetest.AdminBroker(t, string(b), rootsRef))
		case "policy.yaml":
			b = []byte(shapetest.AdminPolicy(t, string(b), subject))
		}
		if err := os.WriteFile(filepath.Join(cfg, e.Name()), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	s := stack{t: t, file: filepath.Join(root, "deploy", "compose", "compose.yaml"), local: local, config: cfg, cas: cas}
	// A run that was killed leaves its project, volumes included, behind: start from nothing.
	s.down()
	t.Cleanup(func() {
		if t.Failed() {
			out, _ := s.try("logs", "--no-color")
			t.Logf("docker compose logs:\n%s", shapetest.Filtered(root, out))
		}
		s.down()
	})
	return s
}

// down removes the project with every volume, those of compose.inventory.yaml too.
func (s stack) down() {
	s.inventory = true
	s.try("down", "-v", "--remove-orphans")
}

// ready is shapetest.Ready (the cleanup prints the logs on a failure).
func (s stack) ready(addr string) {
	s.t.Helper()
	shapetest.Ready(s.t, addr)
}

// waitMarks waits up to 30s for marks.json to exist and be non-empty in the
// broker-state volume, looked at from a throwaway container on the image
// the volume was made from.
func waitMarks(t *testing.T) {
	t.Helper()
	var out []byte
	var err error
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(time.Second) {
		out, err = exec.Command("docker", "run", "--rm", "-v", project+"_broker-state:/s", "--entrypoint", "test",
			"port49-setup:dev", "-s", "/s/marks.json").CombinedOutput()
		if err == nil {
			return
		}
	}
	t.Fatalf("broker.state_dir/marks.json was not written in 30s after the revoke: %v\n%s", err, out)
}

// composeRotator writes through a throwaway container on the setup image,
// which mounts the volumes the stack's processes read, as root (setup.sh's
// own owner and modes).
type composeRotator struct {
	s      stack
	policy []byte
}

func (c composeRotator) KeyDir() string     { return "/etc/port49/keys" }
func (c composeRotator) BasePolicy() []byte { return c.policy }

func (c composeRotator) sh(stdin []byte, script string, args ...string) error {
	cmd := exec.Command("docker", append([]string{"run", "--rm", "-i",
		"-v", project + "_port49d-keys:/k", "-v", project + "_port49d-etc:/e", "-v", project + "_broker-etc:/b",
		"--entrypoint", "sh", "port49-setup:dev", "-c", script, "sh"}, args...)...)
	cmd.Stdin = strings.NewReader(string(stdin))
	if out, err := cmd.CombinedOutput(); err != nil {
		// The script's output is names and exit codes, never the bytes it was given.
		return fmt.Errorf("%v: %s", err, out)
	}
	return nil
}

// WritePolicy is the operator's way (README): write config/policy.yaml, then
// `docker compose up -d`, whose setup copies it into both -etc volumes. port49d
// reads it at policy_watch_interval, with no restart.
func (c composeRotator) WritePolicy(policyYAML []byte) error {
	if err := os.WriteFile(filepath.Join(c.s.config, "policy.yaml"), policyYAML, 0o644); err != nil {
		return err
	}
	before := c.containers()
	if out, err := c.s.try("up", "-d"); err != nil {
		return fmt.Errorf("docker compose up -d: %v\n%s", err, out)
	}
	if after := c.containers(); after != before {
		return fmt.Errorf("up -d recreated port49d or the broker (%s, then %s): the policy reached it by a boot, not a reload", before, after)
	}
	return nil
}

// containers is the ids of port49d and the broker, so a recreate shows as a change.
func (c composeRotator) containers() string {
	var ids []string
	for _, svc := range []string{"port49d", "port49-broker"} {
		out, _ := c.s.try("ps", "-q", svc)
		ids = append(ids, svc+"="+strings.TrimSpace(out))
	}
	return strings.Join(ids, " ")
}

// WriteKey makes keys/<name> root:65532 0440 in port49d-keys, never replacing one.
func (c composeRotator) WriteKey(name string, secret []byte) error {
	return c.sh(secret, `set -eu; umask 077; cd /k
{ [ ! -e "$1" ] && [ ! -L "$1" ]; } || exit 1
t=$(mktemp ./.key.XXXXXX); trap 'rm -f "$t"' EXIT
cat > "$t"; chown 0:65532 "$t"; chmod 0440 "$t"; ln "$t" "$1"`, name)
}

// volumeSHA256 is the sha256 of path in volume, hashed in a throwaway container
// (hex only: the bytes never leave it).
func volumeSHA256(t *testing.T, volume, path string) string {
	t.Helper()
	out, err := exec.Command("docker", "run", "--rm", "-v", project+"_"+volume+":/v:ro", "--entrypoint", "sha256sum",
		"port49-setup:dev", "/v/"+path).CombinedOutput()
	if err != nil {
		t.Fatalf("sha256sum %s in %s: %v", path, volume, err)
	}
	return strings.Fields(string(out))[0]
}

// volumeHolds reports whether file in volume contains text.
func volumeHolds(t *testing.T, volume, file, text string) bool {
	t.Helper()
	err := exec.Command("docker", "run", "--rm", "-v", project+"_"+volume+":/v:ro", "--entrypoint", "grep",
		"port49-setup:dev", "-q", text, "/v/"+file).Run()
	return err == nil
}

func (c composeRotator) StartedAt() string {
	c.s.t.Helper()
	id := strings.TrimSpace(c.s.run("ps", "-q", "port49d"))
	out, err := exec.Command("docker", "inspect", "-f", "{{.State.StartedAt}}", id).CombinedOutput()
	if err != nil {
		c.s.t.Fatalf("docker inspect port49d: %v", err)
	}
	return strings.TrimSpace(string(out))
}

func TestComposeSmoke(t *testing.T) {
	s := newStack(t)
	brokerDir := filepath.Join(s.local, "broker")
	s.run("build") // then a plain up, so WritePolicy's up -d reloads (see composeUp)
	s.run("up", "-d")
	s.ready("127.0.0.1:9050")
	s.ready("127.0.0.1:9049")
	// Both services report healthy through their own `healthcheck --ready` (plan 13, Task 10), which
	// runs inside the container, so the image has the subcommand and the config path it names.
	for _, svc := range []string{"port49d", "port49-broker"} {
		shapetest.WaitFor(t, svc+" reports healthy", 2*time.Minute, func() bool {
			id := strings.TrimSpace(s.run("ps", "-q", svc))
			out, err := exec.Command("docker", "inspect", "-f", "{{.State.Health.Status}}", id).CombinedOutput()
			return err == nil && strings.TrimSpace(string(out)) == "healthy"
		})
	}

	key, err := os.ReadFile(filepath.Join(s.local, "keys", "tacacs_v1"))
	if err != nil {
		t.Fatal(err)
	}
	dev := shapetest.Device{T: t, Addr: "127.0.0.1:49", Key: key}
	mint := func() string { return shapetest.Mint(t, brokerDir, "127.0.0.1:8443", "smoke1") }
	if st := dev.Login("alice", mint()); st != wire.AuthenStatusPass {
		t.Fatalf("a device login through the stack: status %d", st)
	}
	if !dev.Permits("alice") || !dev.Permits("alice", "show", "version") {
		t.Fatal("the session's authorization was refused")
	}
	// Decision 54 ruling 14: the etcd floor, naming every member, never a VIP.
	shapetest.FloorLine(t, s.run("logs", "--no-color", "port49d"),
		[]string{"https://etcd-1:2379", "https://etcd-2:2379", "https://etcd-3:2379"})
	later := mint() // redeemed after the recreate

	// A revocation writes the broker's copy of the marks into
	// broker.state_dir (marks.json), which the recreate must keep.
	// The live form is the API with a security key press (spec §5.1.6), which a
	// stack with no key cannot make: the break-glass form writes the same mark
	// through etcd as the broker's own user. carol is not a principal the later
	// cells use.
	s.run("run", "--rm", "--no-deps", "port49-broker", "revoke", "--offline",
		"--principal", "user:carol@example.com") // s.run fails the test on a non-zero exit
	first := s.run("logs", "--no-color", "port49-broker")
	if !strings.Contains(first, "broker.state_dir/marks.json is absent") {
		t.Fatalf("a first start did not say its copy starts from the store:\n%s", first)
	}

	// The broker writes its copy from the store's watch, after the offline
	// revoke has returned (internal/port49d/markscopy.go): wait for marks.json
	// before the recreate, or a fast `down` makes "is absent" flaky.
	waitMarks(t)

	// Recreate every container; the named volumes stay.
	s.run("down")
	s.run("up", "-d")
	s.ready("127.0.0.1:9050")
	s.ready("127.0.0.1:9049")

	second := s.run("logs", "--no-color", "port49-broker")
	if strings.Contains(second, "is absent") || strings.Contains(second, "cannot tell whether the store was restored") {
		t.Fatalf("the recreated broker did not find its broker.state_dir as it was left:\n%s", second)
	}
	if !dev.Permits("alice", "show", "version") {
		t.Fatal("the session's next command after the recreate was refused: its context did not survive in etcd")
	}
	// A redemption spends its token, so the one this cell is about waits until a fresh one has passed.
	loginOnceTheStoreAnswers(t, dev, mint)
	if st := dev.Login("alice", later); st != wire.AuthenStatusPass {
		t.Fatalf("a token minted before the recreate: status %d", st)
	}
	// The volume as the image made it, and as the broker left it.
	st, err := exec.Command("docker", "run", "--rm", "-v", project+"_broker-state:/s", "--entrypoint", "stat",
		"port49-setup:dev", "-c", "%u %g %a", "/s", "/s/marks.json").CombinedOutput()
	if err != nil {
		t.Fatalf("stat the broker-state volume: %v\n%s", err, st)
	}
	lines := strings.Split(strings.TrimSpace(string(st)), "\n")
	if len(lines) != 2 || lines[0] != "65532 65532 700" || !strings.HasPrefix(lines[1], "65532 ") {
		t.Fatalf("broker-state: %q, want the directory 65532 65532 700 and marks.json owned by 65532", lines)
	}
	sp, err := exec.Command("docker", "run", "--rm", "-v", project+"_port49d-spool:/s", "--entrypoint", "stat",
		"port49-setup:dev", "-c", "%u %g %a", "/s").CombinedOutput()
	if err != nil || strings.TrimSpace(string(sp)) != "65532 65532 700" {
		t.Fatalf("port49d-spool: %q (%v), want 65532 65532 700", sp, err)
	}

	// A key version added with no restart (decision 54 ruling 2).
	policy, err := os.ReadFile(filepath.Join(s.config, "policy.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	shapetest.RotateCell(t, dev, "alice", mint, "127.0.0.1:9049", 90*time.Second, composeRotator{s: s, policy: policy})

	// The policy is config/'s, copied at every up: the version 2 line the
	// rotation added through config/ is still in both volumes after another up.
	s.run("up", "-d")
	for _, v := range []string{"port49d-etc", "broker-etc"} {
		if !volumeHolds(t, v, "policy.yaml", "tacacs_v2") {
			t.Fatalf("a second `up -d` reverted the version 2 policy in %s", v)
		}
	}

	// A key is placed once (setup.sh): a different local/keys/tacacs_v1 is
	// refused with a line naming the file and the volume's bytes stay; a key
	// removed from local/ stops nothing and is kept.
	keyPath := filepath.Join(s.local, "keys", "tacacs_v1")
	want := sha256.Sum256(key)
	wantHex := hex.EncodeToString(want[:])
	if err := os.WriteFile(keyPath, []byte("a-different-fake-key-value-0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := s.try("up", "-d"); err == nil {
		t.Fatalf("`up -d` with a changed local/keys/tacacs_v1 succeeded:\n%s", out)
	}
	if logs := s.run("logs", "--no-color", "setup"); !strings.Contains(logs, "tacacs_v1") ||
		!strings.Contains(logs, "keys are never replaced in place") {
		t.Fatalf("setup's refusal does not name the file and say keys are never replaced in place:\n%s", logs)
	}
	if got := volumeSHA256(t, "port49d-keys", "tacacs_v1"); got != wantHex {
		t.Fatal("the key in the port49d-keys volume changed under a different local/keys/tacacs_v1")
	}
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	s.run("up", "-d") // a key gone from local/ stops nothing
	if logs := s.run("logs", "--no-color", "setup"); !strings.Contains(logs, "is gone; keeping the installed") {
		t.Fatalf("setup did not say it kept the installed key:\n%s", logs)
	}
	if got := volumeSHA256(t, "port49d-keys", "tacacs_v1"); got != wantHex {
		t.Fatal("the key in the port49d-keys volume changed when local/keys/tacacs_v1 was removed")
	}
	if err := os.WriteFile(keyPath, key, 0o600); err != nil {
		t.Fatal(err)
	}
	s.run("up", "-d")
	s.ready("127.0.0.1:9049")

	// The admin cells: a revoke with no touch is 401 and changes nothing, and
	// the break-glass form (every broker stopped) revokes and lifts.
	const bob = "user:bob@example.com"
	shapetest.AdminNeedsTouch(t, brokerDir, "127.0.0.1:8443", bob)
	for _, lift := range []bool{false, true} {
		args := []string{"run", "--rm", "--no-deps", "port49-broker", "revoke", "--offline", "--principal", bob}
		if lift {
			args = append(args, "--undo")
		}
		s.run("stop", "port49-broker")
		s.run(args...)
		s.run("start", "port49-broker")
		s.ready("127.0.0.1:9050")
		if lift {
			shapetest.OfflineLifted(t, brokerDir, "127.0.0.1:8443", bob)
		} else {
			shapetest.OfflineRevoked(t, brokerDir, "127.0.0.1:8443", bob)
		}
	}
	brokerSameCACell(t, s, dev)
	brokerBundleCell(t, s, dev, mint)
	rotateEncryptionKey(t, s, dev, mint)
	fmt.Fprintln(os.Stderr, "compose smoke: login, floor line, recreate, session kept, token redeemed, state_dir kept, key version added, admin cells, encryption key rotated")
}

// loginOnceTheStoreAnswers logs in with a fresh token each time until one passes. On a slow host an etcd
// cluster that has just started can miss port49d's store timeout for a moment, and port49d answers ERROR
// then, as it should. Any other answer fails the test at once.
func loginOnceTheStoreAnswers(t *testing.T, dev shapetest.Device, mint func() string) {
	t.Helper()
	shapetest.WaitFor(t, "a login after the restart", 30*time.Second, func() bool {
		st := dev.Login("alice", mint())
		if st != wire.AuthenStatusPass && st != wire.AuthenStatusError {
			t.Fatalf("a login after the restart: status %d", st)
		}
		return st == wire.AuthenStatusPass
	})
}

// volumeFileExists reports whether path is in volume (a throwaway container; the bytes never leave it).
func volumeFileExists(t *testing.T, volume, path string) bool {
	t.Helper()
	return exec.Command("docker", "run", "--rm", "-v", project+"_"+volume+":/v:ro", "--entrypoint", "test",
		"port49-setup:dev", "-e", "/v/"+path).Run() == nil
}

// rotateEncryptionKey is the README's rotation through its third step (Task 6 re-review, I-4): the
// new sealing key placed beside the old, made current with the old as previous, then the old one
// removed from local/ first and from the volumes, and every later `up` starts clean with the old
// key still gone (setup skips a sealing key that is in neither place). The new key's bytes are an
// obviously fake 32-byte value.
func rotateEncryptionKey(t *testing.T, s stack, dev shapetest.Device, mint func() string) {
	t.Helper()
	// The page's blocks, as written: step 1 makes the key and saves it, then checks the config and restarts; a second block asks readyz. Step 3's
	// block deletes the old key. Only the volume names take this test's project.
	steps, _, ok := containerBlocks(t, encryptionKeyPage, "## Step 1")
	if !ok {
		t.Fatal("the encryption key page has no Containers tab under step 1")
	}
	step3, _, ok := containerBlocks(t, encryptionKeyPage, "## Step 3")
	if !ok {
		t.Fatal("the encryption key page has no Containers tab under step 3")
	}
	var make1, restart1, ready1, delete3 string
	for _, blk := range steps {
		switch {
		case strings.Contains(blk, "key encryption --id e2"):
			make1 = blk
		case strings.Contains(blk, "check-config"):
			restart1 = blk
		case strings.Contains(blk, "/readyz"):
			ready1 = blk
		}
	}
	for _, blk := range step3 {
		if strings.Contains(blk, "rm local/secrets/encryption.key") {
			delete3 = blk
		}
	}
	if make1 == "" || restart1 == "" || ready1 == "" || delete3 == "" {
		t.Fatalf("the Containers tabs of steps 1 and 3 lack a block: key made %t, restart with check-config %t, readyz %t, old key deleted %t",
			make1 != "", restart1 != "", ready1 != "", delete3 != "")
	}
	vols := func(block string) string { // the two volumes the page names, with this test's project
		return replaced(t, block, "port49_port49d-etc", project+"_port49d-etc", "port49_broker-etc", project+"_broker-etc")
	}
	r := newRestoreRun(t, s)
	r.home = t.TempDir()
	r.must("the page's block that makes the new key and saves it", vols(make1))
	for _, v := range []string{"port49d-etc", "broker-etc"} {
		key := map[string]string{"port49d-etc": "encryption-e2.key", "broker-etc": "broker-encryption-e2.key"}[v]
		if !volumeFileExists(t, v, "secrets/"+key) {
			t.Fatalf("the page's block made no %s in %s", key, v)
		}
	}
	// Each component's sealing key has its own name, as `port49d key encryption` writes them: @KEY@ in a
	// block is "encryption" for port49d and "broker-encryption" for the broker.
	edit := func(block string) {
		t.Helper()
		for f, key := range map[string]string{"port49d.yaml": "encryption", "port49-broker.yaml": "broker-encryption"} {
			cur := "  current: {id: c1, secret_ref: file:/etc/port49/secrets/" + key + ".key}\n"
			block := strings.ReplaceAll(block, "@KEY@", key)
			p := filepath.Join(s.config, f)
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			// Always from the shipped text, so step 3 does not depend on step 2's edit.
			if !strings.Contains(string(b), cur) && !strings.Contains(string(b), "id: e2") {
				t.Fatalf("%s has no encryption block the smoke recognises", f)
			}
			out := string(b)
			if i := strings.Index(out, "encryption:\n"); i >= 0 {
				j := i + len("encryption:\n")
				for strings.HasPrefix(out[j:], "  ") {
					j += strings.Index(out[j:], "\n") + 1
				}
				out = out[:i] + block + out[j:]
			}
			if err := os.WriteFile(p, []byte(out), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	restart := func() {
		t.Helper()
		r.must("the page's check and restart", restart1)
		for _, l := range strings.Split(strings.TrimSpace(ready1), "\n") { // "Wait a few seconds, then check"
			shapetest.WaitFor(t, "the page's readyz check", time.Minute, func() bool { _, err := r.sh(l); return err == nil })
		}
		s.ready("127.0.0.1:9050")
		s.ready("127.0.0.1:9049")
		loginOnceTheStoreAnswers(t, dev, mint)
	}
	// Step 1: the new key added as previous, as the page's yaml shows.
	edit("encryption:\n  current: {id: c1, secret_ref: file:/etc/port49/secrets/@KEY@.key}\n" +
		"  previous: {id: e2, secret_ref: file:/etc/port49/secrets/@KEY@-e2.key}\n")
	restart()
	// Step 2: e2 current, c1 previous.
	edit("encryption:\n  current: {id: e2, secret_ref: file:/etc/port49/secrets/@KEY@-e2.key}\n" +
		"  previous: {id: c1, secret_ref: file:/etc/port49/secrets/@KEY@.key}\n")
	restart()
	// Step 3: previous removed; local/ first, then the volumes.
	edit("encryption:\n  current: {id: e2, secret_ref: file:/etc/port49/secrets/@KEY@-e2.key}\n")
	r.must("the page's block that deletes the old key", vols(delete3))
	restart()
	// Another up: setup starts clean and the old key stays gone.
	s.run("up", "-d")
	for v, key := range map[string]string{"port49d-etc": "encryption", "broker-etc": "broker-encryption"} {
		if volumeFileExists(t, v, "secrets/"+key+".key") {
			t.Fatalf("the old encryption key is back in %s after another up", v)
		}
		if !volumeFileExists(t, v, "secrets/"+key+"-e2.key") {
			t.Fatalf("the new encryption key is missing from %s", v)
		}
	}
}

// TestTheStackHasNoEnvSecret: no running container's environment holds a
// device key or a sealing key. Failures name the variable, never its value.
func TestTheStackHasNoEnvSecret(t *testing.T) {
	s := newStack(t)
	s.run("build")
	s.run("up", "-d")
	for _, id := range strings.Fields(s.run("ps", "-q")) {
		out, err := exec.Command("docker", "inspect", "-f", "{{range .Config.Env}}{{println .}}{{end}}", id).Output()
		if err != nil {
			t.Fatalf("docker inspect %s: %v", id, err)
		}
		for _, kv := range strings.Split(string(out), "\n") {
			name, _, _ := strings.Cut(kv, "=")
			if strings.HasPrefix(name, "PORT49_KEY_") || strings.HasPrefix(name, "PORT49_ENC") {
				t.Errorf("container %.12s has %s in its environment", id, name)
			}
		}
	}
}
