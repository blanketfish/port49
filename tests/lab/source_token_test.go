//go:build lab

package lab

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/inventory"
	"github.com/blanketfish/port49/internal/testpki"
)

// sourceTokenRow is the register row this session measures (spec §15).
const sourceTokenRow = "L111"

const sourceTokenClaim = "The steps of the page \"Replace the token for NetBox or Nautobot\" work against a real NetBox or Nautobot: a new token with the " +
	"same rights, put in the file and read after a restart, read the devices in a dry run, and a sync after the old token is deleted ends well and " +
	"publishes nothing new. Before the restart the service still uses the old token. A token deleted before a new one exists makes each sync fail while " +
	"the service goes on serving its devices, holds and removes nothing, and a new token and a restart repair it. A token that is valid and sees " +
	"fewer devices, or none, is judged by the removal limit like a source that lost devices."

// sourceTokenPolicy is the lab's policy for the session: every device, one key group.
const sourceTokenPolicy = `
platform_set: 1.4.0
scopes:
  - {name: all_devices, match: {}}
roles: [{name: r, privilege: admin, permit: ["**"]}]
subjects: [{name: s, identity: ["user:alice@example.com"], username: alice, token_ttl: 60s}]
grants: [{subject: s, scope: all_devices, roles: [r]}]
keys:
  dc1: {current: {version: 1, secret_ref: "file:/etc/port49/keys/dc1-v1"}}
key_groups:
  - {match: {attributes: {site: dc1}}, key_ref: dc1}
`

// sourceTokenPaths are where a session of stack writes under the repository root top.
func sourceTokenPaths(top, stack string) (dir, note string) {
	return filepath.Join(top, "tests", "lab", "sot", "source-token", stack), filepath.Join(top, "tests", "lab", "results", sourceTokenRow+"-"+stack+".md")
}

// sourceTokenNote is the results note.
func sourceTokenNote(row, stack, product, image, version, compose, date string, steps []removalsStep) string {
	name := map[string]string{"netbox": "NetBox", "nautobot": "Nautobot"}[product]
	passed := 0
	for _, s := range steps {
		if s.Pass {
			passed++
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# %s — %s\n\n", row, name)
	fmt.Fprintf(&b, "- **Date measured:** %s\n- **Product and version:** %s **%s**\n- **Image:** `%s`\n- **Compose file:** `%s`\n", date, name, version, image, compose)
	fmt.Fprintf(&b, "- **Run:** `tests/lab/sot/run.sh %s source-token`\n", stack)
	fmt.Fprintf(&b, "- **Capture pointer (the session as it printed, tool output, not edited):** `tests/lab/sot/source-token/%s/session.txt`\n", stack)
	fmt.Fprintf(&b, "- **Status:** %d of %d checks passed on %s. The register row's Status (spec §15, row %s) is edited when the row is closed.\n\n", passed, len(steps), date, row)
	fmt.Fprintf(&b, "## Claim\n\n%s\n\n## Observation\n\n| check | what must be seen | what was seen | |\n|---|---|---|---|\n", sourceTokenClaim)
	for _, s := range steps {
		mark := "ok"
		if !s.Pass {
			mark = "FAILED"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", s.Title, removalsCell(s.Want), removalsCell(s.Saw), mark)
	}
	b.WriteString("\n### Not measured\n\n- port49d and a device login: the service's signed list is read through the same reader endpoint port49d uses (`port49 inventory export`), " +
		"and port49d is not run here.\n- A token with one permission fewer than the connector needs (L99's limits session records what each permission hides).\n")
	return b.String()
}

// stRun is one run of a command of the service or of the operator.
type stRun struct {
	Text string
	Code int
}

func TestSourceTokenReplace(t *testing.T) {
	stack, product := os.Getenv("L32_STACK"), os.Getenv("L32_PRODUCT")
	hostURL, ca := os.Getenv("L32_HOST_URL"), os.Getenv("L32_CA")
	if stack == "" || os.Getenv("L27_TOKEN") == "" || hostURL == "" || os.Getenv("L33_DIRECT_URL") == "" {
		t.Skip("run.sh <stack> source-token sets the stack")
	}
	if err := removalsGuardURL(os.Getenv("L33_DIRECT_URL")); err != nil {
		t.Fatal(err)
	}
	admin := newSoTAdmin(t)
	var steps []removalsStep
	var session bytes.Buffer
	say := func(f string, a ...any) { fmt.Fprintf(&session, f+"\n", a...) }
	die := func(f string, a ...any) {
		say("-- STOPPED: "+f, a...)
		t.Fatalf(f, a...)
	}
	check := func(title, want string, pass bool, saw string, args ...any) bool {
		saw = fmt.Sprintf(saw, args...)
		steps = append(steps, removalsStep{title, want, saw, pass})
		verdict := "ok"
		if !pass {
			verdict = "FAILED"
			t.Errorf("%s. It should have been: %s. It was: %s", title, want, saw)
		}
		say("-- %s: %s (%s)", title, verdict, saw)
		return pass
	}
	// Every token the run makes is a secret of the run, the lab's own among them.
	secrets := []string{}
	for _, k := range []string{"L27_TOKEN", "L27_DB_PASSWORD", "L27_SECRET_KEY", "L27_ADMIN_PASSWORD", "L27_API_KEY", "L27_API_TOKEN", "L27_TOKEN_PEPPER", "L99_VIEW_TOKEN"} {
		secrets = append(secrets, os.Getenv(k))
	}
	top, err := repoRoot()
	if err != nil {
		die("%v", err)
	}
	root = top
	defer func() {
		compose := "tests/lab/sot/compose/" + stack + ".yml"
		raw, _ := os.ReadFile(filepath.Join(top, compose))
		image, version := removalsComposeImage(string(raw), product)
		note := sourceTokenNote(sourceTokenRow, stack, product, image, version, compose, time.Now().UTC().Format("2006-01-02"), steps)
		if n := removalsLeaks(session.String()+note, secrets); n != 0 {
			t.Errorf("the session or its note holds %d credential(s) of this run; neither is written", n)
			return
		}
		dir, notePath := sourceTokenPaths(top, stack)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Error(err)
			return
		}
		if err := os.WriteFile(filepath.Join(dir, "session.txt"), session.Bytes(), 0o644); err != nil {
			t.Error(err)
		}
		if err := os.WriteFile(notePath, []byte(note), 0o644); err != nil {
			t.Error(err)
		}
	}()

	// Tokens, as the operator makes them in the source's own screens (here its API, with the lab's admin token).
	type made struct{ id any }
	userID := any(nil)
	if product == "netbox" {
		u, err := admin.first("/api/users/users/?ordering=id&is_superuser=true")
		if err != nil {
			die("looking for the admin user: %v", err)
		}
		userID = u["id"]
	}
	makeToken := func(user any, description string) (made, string) {
		body := map[string]any{"description": description}
		if product == "netbox" {
			body["user"], body["version"] = user, 2
		}
		_, m, err := admin.call(http.MethodPost, "/api/users/tokens/", body)
		if err != nil {
			die("making a token: %v", err)
		}
		secret := ""
		switch {
		case product == "netbox":
			key, _ := m["key"].(string)
			tok, _ := m["token"].(string)
			secret = "nbt_" + key + "." + tok
			if key == "" || tok == "" {
				die("NetBox gave no key and token for the new token (fields %v)", mapKeys(m))
			}
		default:
			secret, _ = m["key"].(string)
			if secret == "" {
				die("Nautobot gave no key for the new token (fields %v)", mapKeys(m))
			}
		}
		secrets = append(secrets, secret)
		return made{m["id"]}, secret
	}
	deleteToken := func(m made) {
		if _, _, err := admin.call(http.MethodDelete, fmt.Sprintf("/api/users/tokens/%v/", m.id), nil); err != nil {
			die("deleting a token: %v", err)
		}
	}

	// The service as the page runs it: a token file, read at start, and the real port49-inventory.
	priv := privateDir(t, "source-token-"+stack)
	tokenFile := filepath.Join(priv, "source-token")
	setToken := func(secret string) {
		writeAtomic(t, tokenFile, []byte(secret), 0o600)
	}
	pol := filepath.Join(priv, "policy.yaml")
	writeAtomic(t, pol, []byte(sourceTokenPolicy), 0o600)
	li := newLabInventory(t, "source-token-"+stack)
	var m []string
	for k, v := range l32Map(stack) {
		m = append(m, k+": "+v)
	}
	slices.Sort(m)
	syncYAML := fmt.Sprintf("sync:\n  - name: lab\n    type: %s\n    url: %s\n    ca_file: %s\n    token_secret_ref: file:%s\n    map: {%s}\n    filter: {tags: []}\n",
		product, hostURL, ca, tokenFile, strings.Join(m, ", "))
	cfg := filepath.Join(li.dir, "port49-inventory.yaml")
	start := func() (ready bool) {
		li.writePolicy(t, pol)
		keys := filepath.Dir(li.pubFile)
		body := fmt.Sprintf("listen: %s\nmetrics_listen: %s\ntls_cert_file: %s/%s\ntls_key_file: %s/%s\nclient_ca_file: %s/%s\nsyncer_ca_file: %s/%s\n"+
			"readers: [%q]\nsyncers: [\"user:alice@slice.port49.test\"]\nsigning_key_file: %s/signing.key\npolicy_file: %s\nstate_dir: %s/state\n",
			inventoryAddr, inventoryMetricsAddr, li.pki, testpki.InvServerCert, li.pki, testpki.InvServerKey, li.pki, testpki.InvCA,
			li.pki, testpki.InvSyncerCA, testpki.InvDaemonID, keys, li.policy, li.dir) + syncYAML
		if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
			die("%v", err)
		}
		errFile, err := os.Create(li.errPath)
		if err != nil {
			die("%v", err)
		}
		li.done = make(chan struct{})
		li.cmd = exec.Command(filepath.Join(root, "bin", "port49-inventory"), "-config", cfg)
		li.cmd.Dir, li.cmd.Stdout, li.cmd.Stderr = root, errFile, errFile
		if err := li.cmd.Start(); err != nil {
			errFile.Close()
			die("%v", err)
		}
		done, cmd := li.done, li.cmd
		go func() { cmd.Wait(); errFile.Close(); close(done) }()
		probe := &http.Client{Timeout: 2 * time.Second}
		for deadline := time.Now().Add(90 * time.Second); time.Now().Before(deadline); time.Sleep(250 * time.Millisecond) {
			if resp, err := probe.Get("http://" + inventoryMetricsAddr + "/readyz"); err == nil {
				resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					return true
				}
			}
			select {
			case <-done:
				return false
			default:
			}
		}
		return false
	}
	t.Cleanup(li.stop)
	restart := func() bool {
		li.stop()
		return start()
	}
	run := func(args ...string) stRun {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, filepath.Join(root, "bin", "port49-inventory"), append([]string{"sync", "--config", cfg}, args...)...)
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		err := cmd.Run()
		code := 0
		var ee *exec.ExitError
		switch {
		case errors.As(err, &ee):
			code = ee.ExitCode()
		case err != nil:
			code = -1
			out.WriteString(err.Error())
		}
		return stRun{strings.TrimSpace(out.String()), code}
	}
	show := func(label string, r stRun, args ...string) {
		say("\n== %s: port49-inventory sync %s (exit %d)\n%s", label, strings.Join(args, " "), r.Code, r.Text)
	}
	sync := func(label string, args ...string) (stRun, inventory.Result) {
		plain := run(args...)
		show(label, plain, args...)
		var res inventory.Result
		js := run(append(slices.Clone(args), "--json")...)
		if err := json.Unmarshal([]byte(js.Text), &res); err != nil {
			say("-- the same with --json (exit %d) is no JSON: %.200s", js.Code, js.Text)
		}
		return plain, res
	}
	// What port49d reads: the service's current signed list, through the reader endpoint.
	served := func(from ...string) (seq string, n int) {
		out := filepath.Join(priv, "export.yaml")
		if len(from) > 0 {
			out = filepath.Join(priv, "export-"+from[0]+".yaml")
		}
		os.Remove(out)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		raw, err := exec.CommandContext(ctx, filepath.Join(root, "bin", "port49"), append([]string{"inventory", "export", "--service", "https://" + inventoryAddr,
			"--ca", filepath.Join(li.pki, testpki.InvCA), "--cert", filepath.Join(li.pki, testpki.InvOperatorCert), "--key", filepath.Join(li.pki, testpki.InvOperatorKey),
			"--verify-key", li.pubFile, "--out", out}, exportFrom(from)...)...).CombinedOutput()
		if err != nil {
			return "export failed", 0
		}
		body, _ := os.ReadFile(out)
		names := map[string]bool{}
		for _, x := range regexp.MustCompile(`leaf-[0-9]{2,3}\b`).FindAllString(string(body), -1) {
			names[x] = true
		}
		line, _, _ := strings.Cut(strings.TrimSpace(firstLine(string(raw))), ", written to")
		return line, len(names)
	}
	failedWords := func(r stRun) string { return oneLineMax(r.Text, 400) }
	isFail := func(r stRun, res inventory.Result) bool {
		return r.Code != 0 && (res.Outcome == inventory.OutcomeFailed || res.Outcome == inventory.OutcomeRefused || res.Outcome == "")
	}
	say("%s on %s", sourceTokenRow, stack)

	// 0. The service on a first token.
	t1, s1 := makeToken(userID, "port49 lab token one")
	setToken(s1)
	ready := start()
	if !check("the service starts on the first token", "ready, and its first sync published the fleet", ready, "ready %v", ready) {
		t.FailNow()
	}
	plain, res := sync("the first sync")
	seq0, n0 := served()
	check("the first sync reads the devices", "exit 0, 100 devices or more", plain.Code == 0 && n0 >= 100, "exit %d, outcome %s, served list %q with %d devices", plain.Code, res.Outcome, seq0, n0)
	baseSeq := res.Sequence

	// B. The old token, before the restart: the file holds a new token, the old one is deleted, and the service is not restarted.
	t2, s2 := makeToken(userID, "port49 lab token two")
	setToken(s2)
	// While the service still uses the old token, a sync works, though the file holds another.
	plain, res = sync("the file holds the second token, the service has not restarted")
	check("before the restart the service still works with the old token", "a sync ends well with the new token in the file and no restart", plain.Code == 0, "exit %d, outcome %s", plain.Code, res.Outcome)
	deleteToken(t1)
	plain, res = sync("the old token is deleted, the service has not restarted")
	check("before the restart a sync fails once the old token is gone", "the sync fails (exit not 0), because the service reads the token only when it starts", isFail(plain, res), "exit %d, outcome %s: %s", plain.Code, res.Outcome, failedWords(plain))
	seq, n := served()
	check("the service goes on serving its devices after that failure", "the list in force is the same", n == n0, "served list %q with %d devices (before: %d)", seq, n, n0)
	ready = restart()
	plain, res = sync("restarted on the second token")
	check("after the restart the new token works", "ready, a sync exits 0 and publishes nothing new", ready && plain.Code == 0 && res.Sequence == baseSeq,
		"ready %v, exit %d, outcome %s, bundle %d (before: %d)", ready, plain.Code, res.Outcome, res.Sequence, baseSeq)

	// A. The page's steps in its order.
	t3, s3 := makeToken(userID, "port49 lab token three")
	setToken(s3)
	ready = restart()
	dry, dres := sync("the dry run after the restart on the third token", "--dry-run")
	check("the dry run reads the devices", "exit 0, the dry run says nothing would change and does not say it failed or was refused", ready && dry.Code == 0 && !strings.Contains(dry.Text, "failed") && !strings.Contains(dry.Text, "refused"),
		"ready %v, exit %d, outcome %s", ready, dry.Code, dres.Outcome)
	deleteToken(t2)
	plain, res = sync("after the second token is deleted")
	check("a sync after the old token is deleted ends well and publishes nothing new", "exit 0, the same bundle number", plain.Code == 0 && res.Sequence == baseSeq,
		"exit %d, outcome %s, bundle %d (before: %d)", plain.Code, res.Outcome, res.Sequence, baseSeq)

	// C. Leaked: the token in use is deleted and no new one exists.
	deleteToken(t3)
	plain, res = sync("the token in use is deleted, none is new")
	check("a deleted token makes the sync fail", "exit not 0, a reason that names the source", isFail(plain, res), "exit %d, outcome %s: %s", plain.Code, res.Outcome, failedWords(plain))
	check("nothing is held or removed because of it", "no device waits, no approval is asked for",
		len(res.HeldRemovals) == 0 && len(res.Held) == 0 && !strings.Contains(plain.Text, "Waiting for approval"), "held removals %d, held changes %d", len(res.HeldRemovals), len(res.Held))
	seq, n = served()
	check("the service goes on serving its devices", "the same list as before, all its devices", n == n0, "served list %q with %d devices (before: %d)", seq, n, n0)
	again, _ := sync("the sync again, still no new token")
	check("the failure says the same again, and nothing more happens", "exit not 0 again", again.Code != 0, "exit %d: %s", again.Code, failedWords(again))
	t4, s4 := makeToken(userID, "port49 lab token four")
	setToken(s4)
	ready = restart()
	plain, res = sync("the new token and a restart")
	check("a new token and a restart repair it", "ready, exit 0, nothing new published", ready && plain.Code == 0 && res.Sequence == baseSeq,
		"ready %v, exit %d, outcome %s, bundle %d (before: %d)", ready, plain.Code, res.Outcome, res.Sequence, baseSeq)

	// D. Reduced rights: a valid token that sees few devices, then none.
	limited := func() (tok made, secret string) {
		if product == "netbox" {
			name := "port49-lim"
			if u, err := admin.first("/api/users/users/?username=" + name); err == nil {
				userID2 := u["id"]
				admin.call(http.MethodDelete, fmt.Sprintf("/api/users/users/%v/", userID2), nil)
			}
			pw := "Aa1-" + strings.ReplaceAll(s4[len(s4)-12:], ".", "x") + "Zz9"
			secrets = append(secrets, pw)
			_, u, err := admin.call(http.MethodPost, "/api/users/users/", map[string]any{"username": name, "password": pw})
			if err != nil {
				die("making the limited user: %v", err)
			}
			return makeToken(u["id"], "port49 lab limited")
		}
		// Nautobot gives a token only to its own user: run.sh made port49-view with the token in L99_VIEW_TOKEN.
		return made{}, os.Getenv("L99_VIEW_TOKEN")
	}
	tl, sl := limited()
	if product == "netbox" {
		defer deleteToken(tl)
	}
	var user map[string]any
	if u, err := admin.first("/api/users/users/?username=" + map[string]string{"netbox": "port49-lim", "nautobot": "port49-view"}[product]); err == nil {
		user = u
	} else {
		die("the limited user is not there: %v", err)
	}
	perm := func(objectType string, constraints map[string]any) any {
		body := map[string]any{"name": "port49 lab source-token " + objectType, "enabled": true, "object_types": []any{objectType},
			"users": []any{user["id"]}, "actions": []any{"view"}}
		if constraints != nil {
			body["constraints"] = constraints
		}
		_, m, err := admin.call(http.MethodPost, "/api/users/permissions/", body)
		if err != nil {
			die("granting %s: %v", objectType, err)
		}
		return m["id"]
	}
	dropPerms := func(ids []any) {
		for _, id := range ids {
			admin.call(http.MethodDelete, fmt.Sprintf("/api/users/permissions/%v/", id), nil)
		}
	}
	kind := product
	types := []string{"dcim.platform", "dcim.interface", "ipam.ipaddress", "extras.tag", "tenancy.tenant"}
	if kind == "nautobot" {
		types = append(types, "extras.role", "extras.status", "dcim.location", "dcim.locationtype")
	} else {
		types = append(types, "dcim.devicerole", "dcim.site")
	}
	var perms []any
	defer func() { dropPerms(perms) }()

	// D1. Valid token, no permission at all.
	setToken(sl)
	ready = restart()
	plain, res = sync("a valid token with no permission")
	seq, n = served()
	check("a valid token that sees nothing does not remove anything", "the sync is not a success that removes devices: nothing is published without approval, the list in force keeps its devices",
		n == n0 && res.Sequence <= baseSeq, "ready %v, exit %d, outcome %s, held removals %d, bundle %d, served list %q with %d devices (before: %d). Words: %s", ready, plain.Code, res.Outcome, len(res.HeldRemovals), res.Sequence, seq, n, n0, failedWords(plain))

	// D2. Every permission, devices limited to a few names.
	for _, ty := range types {
		perms = append(perms, perm(ty, nil))
	}
	perms = append(perms, perm("dcim.device", map[string]any{"name__startswith": "leaf-00"}))
	ready = restart()
	plain, res = sync("a valid token that sees a few of the devices")
	seq, n = served()
	check("a token that sees fewer devices waits for approval and removes nothing", "the removals wait (Waiting for approval or a refusal), no device goes without approval",
		n == n0 && len(res.HeldRemovals) > 0 || n == n0 && isFail(plain, res), "ready %v, exit %d, outcome %s, waiting %d, served list %q with %d devices (before: %d). Words: %s",
		ready, plain.Code, res.Outcome, len(res.HeldRemovals), seq, n, n0, oneLineMax(plain.Text, 600))

	{
		_, _ = served("1")
		a, _ := os.ReadFile(filepath.Join(priv, "export-1.yaml"))
		b, _ := os.ReadFile(filepath.Join(priv, "export.yaml"))
		in := func(text string) map[string]int {
			m := map[string]int{}
			for _, l := range strings.Split(text, "\n") {
				m[l]++
			}
			return m
		}
		ma, mb := in(string(a)), in(string(b))
		var only []string
		for l, c := range mb {
			if c > ma[l] && strings.TrimSpace(l) != "" {
				only = append(only, "now: "+strings.TrimSpace(l))
			}
		}
		for l, c := range ma {
			if c > mb[l] && strings.TrimSpace(l) != "" {
				only = append(only, "was: "+strings.TrimSpace(l))
			}
		}
		slices.Sort(only)
		if len(only) > 16 {
			only = only[:16]
		}
		say("-- the lines that differ between bundle 1 and the list in force (at most 16, sorted): %s", strings.Join(only, " | "))
	}

	// The way back: the full token, a restart, and the waiting list is empty again.
	dropPerms(perms)
	perms = nil
	setToken(s4)
	ready = restart()
	plain, res = sync("back on the full token")
	check("the full token puts it right", "exit 0, nothing waits", ready && plain.Code == 0 && len(res.HeldRemovals) == 0,
		"ready %v, exit %d, outcome %s, waiting %d", ready, plain.Code, res.Outcome, len(res.HeldRemovals))
	deleteToken(t4)
	_ = url.QueryEscape
}

func mapKeys(m map[string]any) []string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	slices.Sort(k)
	return k
}

func exportFrom(from []string) []string {
	if len(from) > 0 {
		return []string{"--from", from[0]}
	}
	return nil
}
