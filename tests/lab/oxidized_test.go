//go:build lab

package lab

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/testpki"
)

// Oxidized on the lab's compose stack (plan 8, L49): the example's wrapper
// mints a token per node, Oxidized logs in to the lab's devices with it.
const (
	// oxidizedImage is compose/oxidized.yaml's image, pinned by digest; a unit
	// test holds the two equal. `oxidized --version` says 0.37.0-101-g65125713.
	oxidizedImage = "oxidized/oxidized:latest@sha256:b58a2db261be348990a2345ad3cec8dba03b373ac817865ef1080bd7db7d2ccc"
	oxidizedREST  = "http://127.0.0.1:18888"
	// oxidizedAnchor is the workload CA in the broker's container
	// (compose/oxidized.yaml mounts it there).
	oxidizedAnchor = "/etc/port49-workload/workload-ca.pem"
	// oxidizedUser is the username the policy gives the workload (l48Subject).
	oxidizedUser = l48Subject
	// brokerPublished is the compose stack's broker on the host.
	brokerPublished = "https://127.0.0.1:8449"
)

// oxidized is Oxidized as TestL49Oxidized runs it: the compose stack with the
// overlay, its directory under c.local, and the workload's PKI beside it.
type oxidized struct {
	t        *testing.T
	l        *lab
	c        *composeStack
	dir      string // c.local/oxidized: Oxidized's config directory
	workload string // c.local/workload: the workload's CA, certificate and key
	nodes    string // the wrapper's OXIDIZED_NODES file
	repo     string
	script   string // the backup script runWrapper runs
	// wrapperKnownHosts is the known_hosts the wrapper checks and writes
	// (OXIDIZED_KNOWN_HOSTS); "" is Oxidized's own, c.local/oxidized/known_hosts. The
	// wrapper must never reach the operator's ~/.ssh. L90 points it at a decoy so the
	// wrapper does not fill the file whose absence a cell measures.
	wrapperKnownHosts string
	http              *http.Client
	form              string // the form of the last backup fetched, "" when it was none we know
	// secrets are the tokens the wrapper has put in router.db, for the leak
	// checks of every note and log; they are never printed.
	secrets []string
}

// routerDBSecrets are the password column (4) of a router.db's lines: the
// minted login token. The username column (3) is the account name, which notes
// name, so it is not a secret.
func routerDBSecrets(raw string) []string {
	var out []string
	for _, ln := range strings.Split(raw, "\n") {
		f := strings.Split(ln, "\t")
		if len(f) < 5 {
			continue
		}
		if f[4] != "" {
			out = append(out, f[4])
		}
	}
	return out
}

// learnTokens registers the tokens now in router.db as secrets.
func (o *oxidized) learnTokens() {
	raw, err := os.ReadFile(filepath.Join(o.dir, "router.db"))
	if err != nil {
		return
	}
	o.secrets = append(o.secrets, routerDBSecrets(string(raw))...)
}

// exampleJunosRole is the example's role for Junos devices, which examples/oxidized/policy.yaml grants with
// max_privilege: readonly. Junos is sent its rules at login, so a CLI role granted there is what it gets.
const exampleJunosRole = "config_backup_junos"

// exampleGrants are the example's roles in order, each with the platforms the lab grants it on and the ceiling the
// example gives it. IOS XR and SR Linux, which the example doesn't name, get the first.
var exampleGrants = []struct{ role, scope, platform, max string }{
	{"config_backup_eos", "oxidized_eos", "^(arista|nokia)_|^cisco_iosxr$", "admin"},
	{"config_backup_iosxe", "oxidized_iosxe", "^cisco_iosxe$", "admin"},
	{"config_backup_nxos", "oxidized_nxos", "^cisco_nxos$", "readonly"},
	{exampleJunosRole, "oxidized_junos", "^juniper_", "readonly"},
}

// exampleRole is the role block of examples/oxidized/policy.yaml (raw): the
// text between "roles:" and "subjects:", comment lines dropped, and the names
// of its roles in order, which are those of exampleGrants.
func exampleRole(raw string) (block string, names []string, err error) {
	_, after, ok := strings.Cut(raw, "\nroles:\n")
	if !ok {
		return "", nil, errors.New("examples/oxidized/policy.yaml has no roles: block")
	}
	body, _, ok := strings.Cut(after, "\nsubjects:")
	if !ok {
		return "", nil, errors.New("examples/oxidized/policy.yaml has no subjects: block after its roles")
	}
	var lines []string
	for _, ln := range strings.Split(body, "\n") {
		if t := strings.TrimSpace(ln); t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		lines = append(lines, ln)
	}
	if len(lines) == 0 || !strings.HasPrefix(lines[0], "  - name: ") {
		return "", nil, errors.New("examples/oxidized/policy.yaml's role does not start with `  - name:`")
	}
	for _, ln := range lines {
		if name, ok := strings.CutPrefix(ln, "  - name: "); ok {
			names = append(names, name)
		}
	}
	var want []string
	for _, g := range exampleGrants {
		want = append(want, g.role)
	}
	if !slices.Equal(names, want) {
		return "", nil, fmt.Errorf("examples/oxidized/policy.yaml's roles are %q, want %q", names, want)
	}
	return strings.Join(lines, "\n") + "\n", names, nil
}

// workloadE2EFiles gives the compose stack's broker the identity block (the
// stack's human anchor, and the workload anchor oxidizedAnchor with
// spiffe_trust_domains [port49.lab]) and a policy granting l48ID svc-oxidized
// on every device. roleBlock, with the name roleName, is the role it gets: a
// `permit: ["**"]` one for phase A, examples/oxidized/policy.yaml's for the
// rest.
func workloadE2EFiles(files map[string]string, roleBlock string, roleNames ...string) error {
	if len(roleNames) != 1 && len(roleNames) != len(exampleGrants) {
		return fmt.Errorf("workloadE2EFiles takes one role, or the example's: %q", roleNames)
	}
	b := files["port49-broker.yaml"]
	m := clientCALine.FindStringSubmatchIndex(b)
	if m == nil {
		return errors.New("port49-broker.yaml has no client_ca_file to replace")
	}
	i, j := m[0], m[1]+1
	anchor := b[m[2]:m[3]]
	files["port49-broker.yaml"] = b[:i] + "  identity:\n    humans:\n      - {type: certificate, client_ca_file: " + anchor + "}\n" +
		"    workloads:\n      - {type: certificate, client_ca_file: " + oxidizedAnchor + ", spiffe_trust_domains: [port49.lab]}\n" + b[j:]
	// One role goes to every device. The example's go as examples/oxidized/policy.yaml grants them, one for each platform.
	grants := fmt.Sprintf("  - {subject: svc_oxidized, scope: all_devices, roles: [%s], max_privilege: admin}\n", roleNames[0])
	scopes := ""
	if len(roleNames) > 1 {
		grants = ""
		for i, g := range exampleGrants {
			scopes += fmt.Sprintf("  - {name: %s, match: {platform: {re: %q}}, on_missing: exclude}\n", g.scope, g.platform)
			grants += fmt.Sprintf("  - {subject: svc_oxidized, scope: %s, roles: [%s], max_privilege: %s}\n", g.scope, roleNames[i], g.max)
		}
	}
	for _, add := range []struct{ key, entries string }{
		{"scopes:\n", scopes},
		{"roles:\n", roleBlock},
		{"subjects:\n", fmt.Sprintf("  - {name: svc_oxidized, principal: [%q], username: %s, token_ttl: 900s}\n", l48ID, oxidizedUser)},
		{"grants:\n", grants},
	} {
		if !strings.Contains(files["policy.yaml"], add.key) {
			return fmt.Errorf("policy.yaml has no %q block to add to", strings.TrimSpace(add.key))
		}
		files["policy.yaml"] = strings.Replace(files["policy.yaml"], add.key, add.key+add.entries, 1)
	}
	return nil
}

// oxidizedEdit is what a test other than L49 changes in the stack: its config
// files, Oxidized's junos model ("" for the image's own), and the backup script
// (nil for the example's as it is).
type oxidizedEdit struct {
	Files  func(files map[string]string) error
	Model  string
	Script func(script string) (string, error)
}

// allRole is phase A's role: everything, so what Oxidized's models send is
// recorded whatever it is.
const allRole = "  - {name: oxidized_all, privilege: admin, permit: [\"**\"]}\n"

// startOxidized brings the compose stack up (startComposeWith with
// compose/oxidized.yaml), runs the wrapper once, then starts Oxidized and waits
// for its REST API. Oxidized exits on an empty router.db (NoNodesFound) and
// the wrapper never writes an empty one, so the order is: stack without
// Oxidized (its service is under the profile "oxidized"); one wrapper run,
// which writes router.db and exits 75 at /reload because Oxidized is not up
// (a setup step, not a cell: it mints one token for the node); then
// `--profile oxidized up -d oxidized`. router.db holds that run's live token
// until a later run replaces it. restricted false gives the workload phase A's
// role (permit **); true gives examples/oxidized/policy.yaml's. The stack's
// configs are copied into its volumes once, at `up`, so a different role is a
// different start. A fault is t.Fatal: INVALID, never a measured "no".
// edit, when not nil, changes the stack's files last.
func startOxidized(t *testing.T, l *lab, restricted bool, phase string, edit *oxidizedEdit) *oxidized {
	t.Helper()
	repo, err := repoRoot()
	if err != nil {
		t.Fatal(err)
	}
	roleBlock, roleNames := allRole, []string{"oxidized_all"}
	if restricted {
		raw, err := os.ReadFile(filepath.Join(repo, "examples", "oxidized", "policy.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		if roleBlock, roleNames, err = exampleRole(string(raw)); err != nil {
			t.Fatal(err)
		}
	}
	o := &oxidized{t: t, l: l, repo: repo, http: &http.Client{Timeout: 15 * time.Second},
		script: filepath.Join(repo, "examples", "oxidized", "port49-oxidized-run")}
	if edit != nil && edit.Script != nil {
		if o.script, err = editedScript(o.script, t.TempDir(), edit.Script); err != nil {
			t.Fatalf("INVALID: %v", err)
		}
	}
	// The overlay runs Oxidized as the host user (compose/oxidized.yaml says why).
	t.Setenv("PORT49_LAB_UID", strconv.Itoa(os.Getuid()))
	t.Setenv("PORT49_LAB_GID", strconv.Itoa(os.Getgid()))
	o.c = l.startComposeWith(t, composeOptions{Overlay: "oxidized.yaml", Phase: phase,
		Files: func(files map[string]string) error {
			if err := workloadE2EFiles(files, roleBlock, roleNames...); err != nil {
				return err
			}
			if restricted {
				// phase B: a spent token's receipt lapses in minutes (L49)
				if err := withReceiptIdleTTL(files, receiptIdleTTL); err != nil {
					return err
				}
			}
			if edit != nil {
				return edit.Files(files)
			}
			return nil
		},
		Prepare: func(c *composeStack) error {
			if err := o.prepare(c); err != nil || edit == nil || edit.Model == "" {
				return err
			}
			// Oxidized takes a model here before its own of the same name.
			if err := os.MkdirAll(filepath.Join(o.dir, "model"), 0o700); err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(o.dir, "model", "junos.rb"), []byte(edit.Model), 0o600)
		}})
	// The broker's runner purges every unspent token at its first takeover,
	// some seconds after /readyz: a token minted before then can be purged
	// between the mint and the device's redeem (token_not_found; run set 3,
	// Junos phase A). Nothing is minted until the takeover's last line.
	// The broker now holds its own mints until then (decision 36, the mint
	// gate at a start: 503 store_unavailable, which the wrapper's port49
	// workload retries); the wait stays as harness hygiene, so the setup
	// run's deadline is not spent on the gate.
	if err := awaitTakeover(o.c.brokerErr, 3*time.Minute); err != nil {
		t.Fatalf("%v (INVALID, not a measured no)", err)
	}
	// The wrapper's first run: router.db written, /reload refused (exit 75).
	if code, said := o.runWrapper("15m"); code != 75 {
		t.Fatalf("the setup wrapper run exited %d, want 75 (router.db written, Oxidized not up yet): %s", code, tailOf(said, 800))
	}
	if fi, err := os.Stat(filepath.Join(o.dir, "router.db")); err != nil || fi.Size() == 0 {
		t.Fatalf("the setup wrapper run left no router.db: %v", err)
	}
	// Oxidized goes down before the stack does (cleanups run last-in first).
	t.Cleanup(func() {
		if out, err := o.c.run("--profile", "oxidized", "rm", "-sfv", "oxidized"); err != nil {
			t.Errorf("removing Oxidized: %v\n%s", err, tailOf(out, 500))
		}
	})
	// Oxidized's log may hold a login failure naming a username, which is a
	// token: it stays on disk and is never quoted in a note. It is followed
	// from before `up`, so a crash at startup is in it.
	since := time.Now().UTC().Format(time.RFC3339Nano)
	if out, err := o.c.run("--profile", "oxidized", "up", "-d", "oxidized"); err != nil {
		t.Fatalf("starting Oxidized: %v\n%s", err, tailOf(out, 1000))
	}
	if err := o.c.follow(composeProject+"-oxidized-1", since, filepath.Join(o.c.dir, "oxidized.out"),
		filepath.Join(o.c.dir, "oxidized.err")); err != nil {
		t.Fatal(err)
	}
	if err := o.awaitREST(3 * time.Minute); err != nil {
		t.Fatalf("Oxidized's REST API never answered: %v\nOxidized's last output:\n%s\ncompose.log (tail):\n%s", err,
			o.startupTail(), o.c.tail(30))
	}
	return o
}

// takeoverSaid is the broker runner's last takeover line, printed after its
// purge of unspent tokens (internal/port49d/runner.go, takeover).
var takeoverSaid = regexp.MustCompile(`runner: \d+ live context\(s\) carried onto the policy in force`)

// takeoverDone says whether the broker's stderr holds the takeover's last line.
func takeoverDone(said string) bool { return takeoverSaid.MatchString(said) }

// awaitTakeover waits, up to within, for the broker's stderr file at path to
// say its runner's takeover is done.
func awaitTakeover(path string, within time.Duration) error {
	deadline := time.Now().Add(within)
	for {
		raw, _ := os.ReadFile(path)
		if takeoverDone(string(raw)) {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the broker's runner did not finish its takeover within %s (no %q line in %s)",
				within, "carried onto the policy in force", path)
		}
		time.Sleep(time.Second)
	}
}

// startupTail is the last lines Oxidized wrote, for a failure message, or a
// line saying they were withheld because they hold a compact JWS.
func (o *oxidized) startupTail() string {
	out, _ := o.c.run("--profile", "oxidized", "logs", "--no-color", "--tail", "50", "oxidized")
	if err := leakIn(out, o.secrets); err != nil {
		return "(withheld: " + err.Error() + ")"
	}
	return out
}

// writeWorkloadPKI writes the workload's CA, certificate and keys into dir
// (testpki.WriteWorkloadLab), and makes the CA certificate world-readable:
// it is a public certificate the broker container (uid 65532) mounts and must
// read, as the OIDC harness does for idp-ca.pem. The keys stay 0600.
func writeWorkloadPKI(dir, id string, now time.Time) error {
	if err := testpki.WriteWorkloadLab(dir, id, now); err != nil {
		return err
	}
	return os.Chmod(filepath.Join(dir, testpki.WorkloadCA), 0o644)
}

// prepare writes what the overlay mounts, under c.local, before `up`: the
// workload PKI (keys outside the tree), and Oxidized's directory with examples/oxidized/config
// (rest on 127.0.0.1:18888), an empty router.db, and known_hosts filled by
// ssh-keyscan of the platform's device.
func (o *oxidized) prepare(c *composeStack) error {
	// port49 workload refuses a key in a directory others can write, and a checkout
	// under ~/git is one: the workload's keys live in a private directory outside
	// the tree (labPrivateSub). Only the public CA is copied under c.local, for the
	// overlay's workload-pki step to install.
	o.workload = privateDir(o.t, "oxidized-workload-"+filepath.Base(c.dir))
	o.t.Cleanup(func() { _ = os.RemoveAll(o.workload) })
	if err := writeWorkloadPKI(o.workload, l48ID, time.Now()); err != nil {
		return err
	}
	ca, err := os.ReadFile(filepath.Join(o.workload, testpki.WorkloadCA))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(c.local, "workload"), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(c.local, "workload", testpki.WorkloadCA), ca, 0o644); err != nil {
		return err
	}
	o.dir = filepath.Join(c.local, "oxidized")
	if err := os.MkdirAll(o.dir, 0o700); err != nil {
		return err
	}
	raw, err := os.ReadFile(filepath.Join(o.repo, "examples", "oxidized", "config"))
	if err != nil {
		return err
	}
	// The stacks start with remove_secret false, so that a backup is whole, and phase E of L49 puts the example's own value back.
	cfg, err := harnessOxidizedConfig(string(raw), false)
	if err != nil {
		return err
	}
	known, err := o.keyscan(o.l.p.addr, 90*time.Second)
	if err != nil {
		return err
	}
	o.nodes = filepath.Join(c.local, "oxidized-nodes")
	for path, body := range map[string]string{
		filepath.Join(o.dir, "config"):      cfg,
		filepath.Join(o.dir, "router.db"):   "",
		filepath.Join(o.dir, "known_hosts"): known,
		o.nodes:                             o.l.p.node + "\n",
	} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			return err
		}
	}
	return nil
}

// keyscan is `ssh-keyscan -T 10 addr`, retried while the device's sshd comes up.
func (o *oxidized) keyscan(addr string, within time.Duration) (string, error) {
	deadline := time.Now().Add(within)
	for {
		out, err := exec.Command("ssh-keyscan", "-T", "10", addr).Output()
		if err == nil && strings.TrimSpace(string(out)) != "" {
			return string(out), nil
		}
		if time.Now().After(deadline) {
			return "", fmt.Errorf("ssh-keyscan %s found no host key in %s: %v", addr, within, err)
		}
		time.Sleep(3 * time.Second)
	}
}

// get is one GET on Oxidized's REST API: status and body.
func (o *oxidized) get(path string) (int, []byte, error) {
	resp, err := o.http.Get(oxidizedREST + path)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return resp.StatusCode, body, err
}

// awaitREST waits for the REST API to answer.
func (o *oxidized) awaitREST(within time.Duration) error {
	deadline := time.Now().Add(within)
	for {
		code, _, err := o.get("/nodes?format=json")
		if err == nil && code == http.StatusOK {
			return nil
		}
		if err == nil {
			err = fmt.Errorf("/nodes answered %d", code)
		}
		if time.Now().After(deadline) {
			return err
		}
		time.Sleep(2 * time.Second)
	}
}

// nodeListed says whether a /nodes?format=json answer lists node, by name or
// full_name.
func nodeListed(raw []byte, node string) bool {
	var nodes []map[string]any
	if json.Unmarshal(raw, &nodes) != nil {
		return false
	}
	for _, n := range nodes {
		if str(n, "name") == node || str(n, "full_name") == node {
			return true
		}
	}
	return false
}

// awaitNode waits for Oxidized to list node (the wrapper's reload loads
// router.db). A node it never lists is a setup fault, t.Fatal: INVALID, never
// a failed cell.
func (o *oxidized) awaitNode(node string, within time.Duration) {
	o.t.Helper()
	deadline := time.Now().Add(within)
	for {
		if code, body, err := o.get("/nodes?format=json"); err == nil && code == http.StatusOK && nodeListed(body, node) {
			return
		}
		if time.Now().After(deadline) {
			o.t.Fatalf("Oxidized never listed node %s within %s (INVALID, not a measured no)\nOxidized's last output:\n%s",
				node, within, o.startupTail())
		}
		time.Sleep(2 * time.Second)
	}
}

// lastRun reads the "last" run out of a /node/show answer: its status and end
// time. Oxidized writes the time as "2006-01-02 15:04:05 UTC".
func lastRun(raw []byte) (string, time.Time, error) {
	var show struct {
		Last *struct {
			Status string `json:"status"`
			End    string `json:"end"`
		} `json:"last"`
	}
	if err := json.Unmarshal(raw, &show); err != nil {
		return "", time.Time{}, fmt.Errorf("node/show is not JSON: %w", err)
	}
	if show.Last == nil {
		return "", time.Time{}, nil // never run
	}
	var end time.Time
	for _, layout := range []string{"2006-01-02 15:04:05 MST", "2006-01-02 15:04:05 -0700", time.RFC3339} {
		if t, err := time.Parse(layout, show.Last.End); err == nil {
			end = t
			break
		}
	}
	if end.IsZero() && show.Last.End != "" {
		return show.Last.Status, time.Time{}, fmt.Errorf("node/show's end time %q is in no known layout", show.Last.End)
	}
	return show.Last.Status, end, nil
}

// nodeStatus is `GET /node/show/<node>?format=json`: the last run's status
// ("" and the zero time for a node that has not run) and end time.
func (o *oxidized) nodeStatus(node string) (string, time.Time, error) {
	code, body, err := o.get("/node/show/" + node + "?format=json")
	if err != nil {
		return "", time.Time{}, err
	}
	if code != http.StatusOK {
		return "", time.Time{}, fmt.Errorf("node/show/%s answered %d", node, code)
	}
	return lastRun(body)
}

// fetchConfig is `GET /node/fetch/<node>?format=json`: the configuration
// Oxidized holds for the node.
func (o *oxidized) fetchConfig(node string) (string, error) {
	code, body, err := o.get("/node/fetch/" + node + "?format=json")
	if err != nil {
		return "", err
	}
	if code != http.StatusOK {
		return "", fmt.Errorf("node/fetch/%s answered %d", node, code)
	}
	text, form, err := oxidizedText(body)
	o.form = form
	return text, err
}

// oxidizedCommands are the commands in the daemon's authorize_command
// records for username, in order and once each. verdict, when not "", keeps
// only the records with that verdict ("permit" or "deny").
func oxidizedCommands(recs []map[string]any, username, verdict string) []string {
	var out []string
	seen := map[string]bool{}
	for _, r := range recs {
		if str(r, "event") != "authorize_command" || str(sub(r, "session"), "username") != username {
			continue
		}
		if verdict != "" && str(r, "verdict") != verdict {
			continue
		}
		cmd := strings.Join(strs(sub(r, "request"), "vector"), " ")
		if cmd == "" || seen[cmd] {
			continue
		}
		seen[cmd] = true
		out = append(out, cmd)
	}
	return out
}

// editedScript writes a changed copy of the backup script into dir.
func editedScript(path, dir string, edit func(string) (string, error)) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	text, err := edit(string(raw))
	if err != nil {
		return "", err
	}
	out := filepath.Join(dir, filepath.Base(path))
	return out, os.WriteFile(out, []byte(text), 0o600)
}

// runWrapper runs examples/oxidized/port49-oxidized-run, or a test's changed copy, as the host user with
// PORT49_BIN=bin/port49, the stack's broker URL and CA, the workload files,
// OXIDIZED_NODES holding the platform's node, OXIDIZED_ROUTER_DB the volume's
// router.db, OXIDIZED_REST, and PORT49_TTL=ttl. It returns the exit code and
// stderr (the wrapper never prints a token; it is leak-checked all the same,
// and replaced by a withheld line if it holds one).
func (o *oxidized) runWrapper(ttl string) (int, string) {
	code, said := o.runWrapperRaw(ttl)
	return code, scrubWrapperSaid(said, o.secrets)
}

func (o *oxidized) runWrapperRaw(ttl string) (int, string) {
	cmd := exec.Command("bash", o.script)
	cmd.Dir = o.repo
	cmd.Env = append(os.Environ(),
		"PORT49_BIN="+filepath.Join(o.repo, "bin", "port49"),
		"PORT49_BROKER="+brokerPublished,
		"PORT49_BROKER_CA="+filepath.Join(o.c.local, "broker", testpki.LabCA),
		"PORT49_CERT="+filepath.Join(o.workload, testpki.WorkloadCert),
		"PORT49_KEY="+filepath.Join(o.workload, testpki.WorkloadKey),
		"OXIDIZED_NODES="+o.nodes,
		"OXIDIZED_ROUTER_DB="+filepath.Join(o.dir, "router.db"),
		"OXIDIZED_REST="+oxidizedREST,
		"OXIDIZED_KNOWN_HOSTS="+o.wrapperKH(),
		"PORT49_TTL="+ttl)
	var errb bytes.Buffer
	cmd.Stderr = &errb
	err := cmd.Run()
	o.learnTokens() // whatever the exit, router.db may now hold new tokens
	var ee *exec.ExitError
	switch {
	case err == nil:
		return 0, errb.String()
	case errors.As(err, &ee):
		return ee.ExitCode(), errb.String()
	}
	return -1, errb.String() + strings.TrimSpace(err.Error())
}

// wrapperKH is the known_hosts file the wrapper is given.
func (o *oxidized) wrapperKH() string {
	if o.wrapperKnownHosts != "" {
		return o.wrapperKnownHosts
	}
	return filepath.Join(o.dir, "known_hosts")
}

// oxidizedText is the configuration in an answer to `?format=json`, and the
// form it had. oxidized-web sends a list of lines, each with its line end; one
// string is read too. Any other form is an error: read as text, it is one long
// line in which no line of the configuration is found.
func oxidizedText(body []byte) (text, form string, err error) {
	var lines []string
	if json.Unmarshal(body, &lines) == nil && len(lines) > 0 {
		return strings.Join(lines, ""), "a list of lines", nil
	}
	if json.Unmarshal(body, &text) == nil && text != "" {
		return text, "one string", nil
	}
	return "", "", fmt.Errorf("the backup is neither a JSON list of lines nor a JSON string, or it is empty (%d bytes)", len(body))
}

// harnessOxidizedConfig is examples/oxidized/config as the lab runs it: Oxidized's REST on the harness's port, and
// vars.remove_secret as the harness says. The example ships it true, which leaves secrets out of a backup; the stacks run it
// false so that a backup is whole, and L49's phase E runs it true, as the example is.
func harnessOxidizedConfig(example string, removeSecret bool) (string, error) {
	if !strings.Contains(example, "rest: 127.0.0.1:8888\n") {
		return "", errors.New("examples/oxidized/config has no `rest: 127.0.0.1:8888` line")
	}
	const shipped = "\nvars:\n  remove_secret: true\n"
	if !strings.Contains(example, shipped) {
		return "", errors.New("examples/oxidized/config has no `vars: {remove_secret: true}`: the example ships the setting, and the lab changes it from there")
	}
	cfg := strings.Replace(example, "rest: 127.0.0.1:8888\n", "rest: 127.0.0.1:18888\n", 1)
	if !removeSecret {
		cfg = strings.Replace(cfg, shipped, "\nvars:\n  remove_secret: false\n", 1)
	}
	return cfg, nil
}
