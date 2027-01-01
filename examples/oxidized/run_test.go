// Package oxidized holds the Oxidized example's test: the wrapper run against
// a fake port49 and a fake Oxidized REST API (plan 8, Task 12). The real
// Oxidized is lab L49's (tests/lab).
package oxidized

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

type fakeOxidized struct {
	mu    sync.Mutex
	calls []string
	fail  map[string]bool // "METHOD /path" answered 500
	delay time.Duration   // every answer waits this long
}

func (f *fakeOxidized) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	key := r.Method + " " + r.URL.Path
	f.mu.Lock()
	f.calls = append(f.calls, key)
	failed := f.fail[key]
	f.mu.Unlock()
	time.Sleep(f.delay)
	if failed {
		http.Error(w, "no", http.StatusInternalServerError)
		return
	}
	// oxidized-web 0.18.1 parses a PUT's body as JSON (webapp.rb:126), and an
	// empty one raises: a 500 (lab L49, first EOS run).
	if r.Method == http.MethodPut {
		var opt map[string]any
		if err := json.NewDecoder(r.Body).Decode(&opt); err != nil {
			http.Error(w, "JSON::ParserError", http.StatusInternalServerError)
			return
		}
	}
	_, _ = w.Write([]byte("{}"))
}

// scenario is one run of the wrapper.
type scenario struct {
	tsv     string
	exit    int
	oldDB   string
	noWrite bool            // the fake port49 never touches --out
	fail    map[string]bool // REST calls the fake Oxidized answers 500
	hold    bool            // another run holds the lock beside router.db
	noDir   bool            // router.db's directory does not exist
	scope   string          // PORT49_SCOPE, when set
	// known_hosts: the addresses it lists before the run, what the fake ssh does with
	// an unknown one, and where runCase puts what it saw
	seed []string
	// seedKeys are known_hosts lines "host K", K naming one of the keys A, B, C made for the run;
	// answers says which key the device at an address shows when the fake ssh visits it
	seedKeys  []string
	answers   map[string]string
	noEOL     bool     // the seeded known_hosts ends without a newline
	hashSeed  bool     // known_hosts is hashed (ssh-keygen -H -f) after seeding
	seedRaw   []string // lines written to known_hosts as they are
	readOnly  bool     // known_hosts is mode 0400 after seeding
	lockDir   bool     // the folder of khPath cannot be written, so ssh-keygen -R fails
	awkFails  bool     // the awk that takes a refused node out of router.db fails
	sshNoSave bool
	sshSleep  string // seconds the fake ssh sleeps, as sleep takes it
	sshAfter  string // seconds it sleeps after it has saved the key
	jobs      int    // OXIDIZED_HOSTKEY_JOBS, when set
	budget    int    // OXIDIZED_HOSTKEY_BUDGET seconds, when set
	sshBin    string // OXIDIZED_SSH, when set (the fake otherwise)
	khPath    string // OXIDIZED_KNOWN_HOSTS, when set
	tsv2      string // what the fake port49 writes from its second call on, when set
	script    string // the script to run, when it is not the example's own
	models    string // OXIDIZED_MODELS, when set
	// stderrGone: the reader of stderr goes away after the first line, and Oxidized answers 300 ms late, so that what the script says
	// last is said to nobody
	stderrGone bool
	res        *sshResult
}

// sshResult is what the fake ssh and known_hosts held after a run.
type sshResult struct {
	calls      [][]string // one slice of arguments per ssh call
	knownHosts string
	khPath     string
	keys       map[string]string // "A", "B", "C" to the key fields the run used
	order      []string          // "mint" and "ssh", in the order the fakes ran
	maxConc    int               // the most ssh calls running at once
}

// run runs the wrapper with a fake port49 that writes tsv to --out and exits
// with exit, against a fake Oxidized; it returns the exit code, stderr, the
// REST calls and the router.db path.
func run(t *testing.T, tsv string, exit int, oldDB string) (int, string, []string, string) {
	t.Helper()
	return runCase(t, scenario{tsv: tsv, exit: exit, oldDB: oldDB})
}

// runWith is run, where write false is a fake port49 that never touches --out
// (its output could not be written, exit 75).
func runWith(t *testing.T, tsv string, exit int, oldDB string, write bool) (int, string, []string, string) {
	t.Helper()
	return runCase(t, scenario{tsv: tsv, exit: exit, oldDB: oldDB, noWrite: !write})
}

func runCase(t *testing.T, c scenario) (int, string, []string, string) {
	t.Helper()
	tsv, exit, oldDB, write := c.tsv, c.exit, c.oldDB, !c.noWrite
	for _, tool := range []string{"bash", "curl", "awk", "flock", "ssh-keygen"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed: the wrapper needs it", tool)
		}
	}
	dir := t.TempDir()
	fake := filepath.Join(dir, "port49")
	script := `#!/usr/bin/env bash
echo mint >> "$FAKE_ORDER"
printf '%s\n' "$@" > "$FAKE_ARGS"
out=""
while [ $# -gt 0 ]; do [ "$1" = --out ] && out=$2; shift; done
body=$FAKE_TSV
if [ -n "$FAKE_TSV2" ] && [ "$(grep -c mint "$FAKE_ORDER")" -ge 2 ]; then body=$FAKE_TSV2; fi
if [ "$FAKE_WRITE" = 1 ]; then printf '%s' "$body" > "$out"; fi
exit $FAKE_EXIT
`
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	// a fake ssh: it records its arguments and, like OpenSSH under accept-new, saves the
	// host key it was pointed at into UserKnownHostsFile (unless the scenario says it cannot)
	keyOf := map[string]string{}
	if c.res != nil && c.res.keys != nil {
		keyOf = c.res.keys // a second run of one test meets the same devices
	}
	makeKey := func(letter, kind string) {
		if keyOf[letter] != "" {
			return
		}
		base := filepath.Join(dir, "hostkey"+letter)
		// ssh-keygen -f names the file it writes; nothing here reads or writes a known_hosts
		if out, err := exec.Command("ssh-keygen", "-q", "-t", kind, "-N", "", "-f", base).CombinedOutput(); err != nil {
			t.Fatalf("ssh-keygen: %v: %s", err, out)
		}
		raw, err := os.ReadFile(base + ".pub")
		if err != nil {
			t.Fatal(err)
		}
		keyOf[letter] = strings.Join(strings.Fields(string(raw))[:2], " ")
	}
	makeKey("A", "ed25519")
	makeKey("B", "ed25519")
	makeKey("C", "ed25519")
	makeKey("D", "ecdsa")
	keyFields := keyOf["A"]
	if c.res != nil {
		c.res.keys = keyOf
	}
	answers := filepath.Join(dir, "answers")
	if err := os.MkdirAll(answers, 0o700); err != nil {
		t.Fatal(err)
	}
	for addr, ks := range c.answers { // "D,A": the device prefers D when the client allows its type
		var lines []string
		for _, k := range strings.Split(ks, ",") {
			lines = append(lines, keyOf[k])
		}
		if err := os.WriteFile(filepath.Join(answers, addr), []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	khPath := filepath.Join(dir, "known_hosts")
	var seeded strings.Builder
	for _, l := range c.seedKeys {
		f := strings.Fields(l)
		seeded.WriteString(f[0] + " " + keyOf[f[1]] + "\n")
	}
	for _, a := range c.seed {
		seeded.WriteString(a + " " + keyFields + "\n")
	}
	for _, l := range c.seedRaw {
		seeded.WriteString(l + "\n")
	}
	body := seeded.String()
	if c.noEOL {
		body = strings.TrimSuffix(body, "\n")
	}
	seedTo := firstNonEmpty(c.khPath, khPath)
	if c.khPath == "" || len(c.seed)+len(c.seedKeys)+len(c.seedRaw) > 0 {
		if err := os.WriteFile(seedTo, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if c.hashSeed { // -f names the test's own file
			if out, err := exec.Command("ssh-keygen", "-H", "-f", seedTo).CombinedOutput(); err != nil {
				t.Fatalf("ssh-keygen -H: %v: %s", err, out)
			}
		}
		if c.readOnly {
			if err := os.Chmod(seedTo, 0o400); err != nil {
				t.Fatal(err)
			}
		}
		if c.lockDir {
			d := filepath.Dir(seedTo)
			if err := os.Chmod(d, 0o500); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(d, 0o700) })
		}
	}
	sshLog := filepath.Join(dir, "ssh-calls")
	conc := filepath.Join(dir, "conc")
	if err := os.MkdirAll(conc, 0o700); err != nil {
		t.Fatal(err)
	}
	fakeSSH := filepath.Join(dir, "ssh")
	sshScript := `#!/usr/bin/env bash
printf '%s\n' "$*" >> "$FAKE_SSH_LOG"
echo ssh >> "$FAKE_ORDER"
touch "$FAKE_CONC/$$"
ls "$FAKE_CONC" | wc -l >> "$FAKE_CONC.max"
sleep "${FAKE_SSH_SLEEP:-0}"
rm -f "$FAKE_CONC/$$"
kh=""
for a in "$@"; do case $a in UserKnownHostsFile=*) kh=${a#UserKnownHostsFile=} ;; esac; done
addr=${@: -2:1}
algos=""
for a in "$@"; do case $a in HostKeyAlgorithms=*) algos=${a#HostKeyAlgorithms=} ;; esac; done
key=$FAKE_KEY
if [ -s "$FAKE_ANSWERS/$addr" ]; then
  key=""
  while read -r t k; do
    if [ -z "$algos" ] || [[ ,$algos, == *,$t,* ]]; then key="$t $k"; break; fi
  done < "$FAKE_ANSWERS/$addr"
fi
if [ "$FAKE_SSH_SAVE" = 1 ] && [ -n "$key" ]; then printf '%s %s\n' "$addr" "$key" >> "$kh" 2>/dev/null; fi
sleep "${FAKE_SSH_AFTER:-0}"
exit 255
`
	if err := os.WriteFile(fakeSSH, []byte(sshScript), 0o755); err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(dir, "router.db")
	if c.noDir {
		db = filepath.Join(dir, "missing", "router.db")
	}
	if oldDB != "" {
		if err := os.WriteFile(db, []byte(oldDB), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if c.hold {
		lock, err := os.OpenFile(db+".lock", os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = lock.Close() })
		if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			t.Fatal(err)
		}
	}
	nodes := filepath.Join(dir, "nodes")
	if err := os.WriteFile(nodes, []byte("leaf1\nvjunos1\nfw7\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := &fakeOxidized{fail: c.fail}
	if c.stderrGone {
		f.delay = 300 * time.Millisecond
	}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	fakeWrite := "0"
	if write {
		fakeWrite = "1"
	}
	cmd := exec.Command("bash", firstNonEmpty(c.script, "port49-oxidized-run"))
	cmd.Env = append(os.Environ(), "PORT49_BIN="+fake, "PORT49_BROKER=https://broker.example:8443",
		"PORT49_BROKER_CA=/ca.pem", "PORT49_CERT=/w.pem", "PORT49_KEY=/w-key.pem", "OXIDIZED_NODES="+nodes,
		"OXIDIZED_ROUTER_DB="+db, "OXIDIZED_REST="+srv.URL, "FAKE_TSV="+tsv, "FAKE_EXIT="+strconv.Itoa(exit),
		"FAKE_WRITE="+fakeWrite, "FAKE_ARGS="+filepath.Join(dir, "args"), "OXIDIZED_SSH="+firstNonEmpty(c.sshBin, fakeSSH),
		"OXIDIZED_KNOWN_HOSTS="+firstNonEmpty(c.khPath, khPath), "FAKE_TSV2="+c.tsv2, "FAKE_SSH_LOG="+sshLog, "FAKE_ORDER="+filepath.Join(dir, "order"), "FAKE_CONC="+conc, "FAKE_ANSWERS="+answers, "FAKE_SSH_SLEEP="+c.sshSleep, "FAKE_SSH_AFTER="+c.sshAfter, "FAKE_KEY="+keyFields, "FAKE_SSH_SAVE="+map[bool]string{true: "0", false: "1"}[c.sshNoSave])
	if c.scope != "" {
		cmd.Env = append(cmd.Env, "PORT49_SCOPE="+c.scope)
	}
	if c.models != "" {
		cmd.Env = append(cmd.Env, "OXIDIZED_MODELS="+c.models)
	}
	if c.jobs > 0 {
		cmd.Env = append(cmd.Env, "OXIDIZED_HOSTKEY_JOBS="+strconv.Itoa(c.jobs))
	}
	if c.budget > 0 {
		cmd.Env = append(cmd.Env, "OXIDIZED_HOSTKEY_BUDGET="+strconv.Itoa(c.budget))
	}
	if c.awkFails {
		realAwk, err := exec.LookPath("awk")
		if err != nil {
			t.Skip("awk is not installed")
		}
		bin := filepath.Join(dir, "bin")
		if err := os.MkdirAll(bin, 0o700); err != nil {
			t.Fatal(err)
		}
		fake := "#!/bin/sh\ncase \"$*\" in *\"NR == FNR\"*) exit 1 ;; esac\nexec " + realAwk + " \"$@\"\n"
		if err := os.WriteFile(filepath.Join(bin, "awk"), []byte(fake), 0o755); err != nil {
			t.Fatal(err)
		}
		cmd.Env = append(cmd.Env, "PATH="+bin+":"+os.Getenv("PATH"))
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if c.stderrGone {
		pr, pw, perr := os.Pipe()
		if perr != nil {
			t.Fatal(perr)
		}
		cmd.Stderr = pw
		go func() {
			buf := make([]byte, 1)
			for {
				if _, err := pr.Read(buf); err != nil || buf[0] == '\n' {
					break // the first line, whole, and then nobody reads
				}
			}
			_ = pr.Close()
		}()
		defer pw.Close()
	}
	err := cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	if c.res != nil {
		raw, _ := os.ReadFile(sshLog)
		for _, ln := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			if ln != "" {
				c.res.calls = append(c.res.calls, strings.Fields(ln))
			}
		}
		c.res.khPath = firstNonEmpty(c.khPath, khPath)
		kh, _ := os.ReadFile(c.res.khPath)
		c.res.knownHosts = string(kh)
		ord, _ := os.ReadFile(filepath.Join(dir, "order"))
		c.res.order = strings.Fields(string(ord))
		mx, _ := os.ReadFile(conc + ".max")
		for _, f := range strings.Fields(string(mx)) {
			if n, err := strconv.Atoi(f); err == nil && n > c.res.maxConc {
				c.res.maxConc = n
			}
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return code, stderr.String(), append([]string(nil), f.calls...), db
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

const minted = "leaf1\t10.0.0.11\tarista_eos\tsvc-oxidized\tTOKENLEAF1\t2026-10-08T03:00:00Z\n" +
	"vjunos1\t10.0.0.21\tjuniper_junos\tsvc-oxidized\tTOKENJUNOS1\t2026-10-08T03:00:00Z\n" +
	"fw7\t10.0.0.77\tpaloalto_panos\tsvc-oxidized\tTOKENFW7\t2026-10-08T03:00:00Z\n"

func TestTheRunWritesRouterDBAndQueuesEachNode(t *testing.T) {
	code, stderr, calls, db := run(t, minted, 0, "")
	raw, err := os.ReadFile(db)
	want := "leaf1\t10.0.0.11\teos\tsvc-oxidized\tTOKENLEAF1\nvjunos1\t10.0.0.21\tjunos\tsvc-oxidized\tTOKENJUNOS1\n"
	if code != 1 || err != nil || string(raw) != want { // fw7 was skipped: exit 1
		t.Fatalf("exit %d router.db %q stderr %s", code, raw, stderr)
	}
	if fi, err := os.Stat(db); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("router.db mode: %v %v", fi, err)
	}
	if !strings.Contains(stderr, "fw7 is NOT backed up: this script has no Oxidized model for platform paloalto_panos. Add paloalto_panos=<model> to OXIDIZED_MODELS") {
		t.Fatalf("stderr %s", stderr)
	}
	if lines := strings.Split(strings.TrimSpace(stderr), "\n"); lines[len(lines)-1] != skippedLine {
		t.Fatalf("the last line is %q", lines[len(lines)-1])
	}
	if strings.Join(calls, ",") != "GET /reload,PUT /node/next/leaf1,PUT /node/next/vjunos1" {
		t.Fatalf("calls %v", calls)
	}
	if strings.Contains(stderr, "TOKEN") {
		t.Fatalf("a token on stderr: %s", stderr)
	}
}

const skippedLine = "port49-oxidized-run: 1 device(s) skipped and NOT backed up (no Oxidized model, or an unsafe name): see the lines above. Other lines may name more"

const ownPlatform = "mx1\t10.0.0.21\tjunos_trial\tsvc-oxidized\tTOKENMX1\t2026-10-08T03:00:00Z\n"

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return lines[len(lines)-1]
}

// A device on a platform of one's own is skipped, and the run says that it is not backed up, what to add, and how many.
func TestAPlatformOfOnesOwnIsSaidToBeUnbackedUp(t *testing.T) {
	code, stderr, calls, _ := run(t, ownPlatform, 0, "")
	if code != 1 || len(calls) != 0 ||
		!strings.Contains(stderr, "mx1 is NOT backed up: this script has no Oxidized model for platform junos_trial. Add junos_trial=<model> to OXIDIZED_MODELS") ||
		lastLine(stderr) != skippedLine {
		t.Fatalf("exit %d calls %v stderr %s", code, calls, stderr)
	}
}

// README 5b: OXIDIZED_MODELS adds the platform, with entries split by spaces, commas or lines, and an entry may replace a built-in.
func TestOxidizedModelsBacksUpAPlatformOfOnesOwn(t *testing.T) {
	code, stderr, calls, db := runCase(t, scenario{tsv: ownPlatform, models: "junos_trial=junos"})
	raw, _ := os.ReadFile(db)
	if code != 0 || string(raw) != "mx1\t10.0.0.21\tjunos\tsvc-oxidized\tTOKENMX1\n" || strings.Join(calls, ",") != "GET /reload,PUT /node/next/mx1" ||
		strings.Contains(stderr, "NOT backed up") {
		t.Fatalf("exit %d router.db %q calls %v stderr %s", code, raw, calls, stderr)
	}
	two := ownPlatform + "mx2\t10.0.0.22\tsrx_trial\tsvc-oxidized\tTOKENMX2\t2026-10-08T03:00:00Z\n" +
		"j3\t10.0.0.23\tjuniper_junos\tsvc-oxidized\tTOKENJ3\t2026-10-08T03:00:00Z\n"
	for _, models := range []string{"junos_trial=junos srx_trial=junos", "junos_trial=junos,srx_trial=junos", "  junos_trial=junos\n\tsrx_trial=junos,\n", "juniper_junos=junos_x junos_trial=junos,srx_trial=junos"} {
		code, stderr, _, db := runCase(t, scenario{tsv: two, models: models})
		raw, _ := os.ReadFile(db)
		third := "junos"
		if strings.HasPrefix(models, "juniper_junos") {
			third = "junos_x" // an entry on top of a built-in replaces it
		}
		want := "mx1\t10.0.0.21\tjunos\tsvc-oxidized\tTOKENMX1\nmx2\t10.0.0.22\tjunos\tsvc-oxidized\tTOKENMX2\nj3\t10.0.0.23\t" + third + "\tsvc-oxidized\tTOKENJ3\n"
		if code != 0 || string(raw) != want {
			t.Errorf("%q: exit %d router.db %q stderr %s", models, code, raw, stderr)
		}
	}
}

// A malformed entry stops the run before anything is minted or touched. The message gives its position and the form to write, and
// never the entry's own text: whatever someone pasted there stays out of the mail.
func TestAMalformedModelsEntryStopsTheRunBeforeAnythingIsMinted(t *testing.T) {
	long := strings.Repeat("ab12", 20)
	for _, models := range []string{"hunter2", "=zzmodel", "zzplat=", "a=b=c", "junos_trial=ju/nos", "x=TOKENSECRETVALUE;", long, "junos_trial=junos secret99"} {
		var res sshResult
		code, stderr, calls, db := runCase(t, scenario{tsv: ownPlatform, models: models, oldDB: "old\tdb\n", res: &res})
		raw, _ := os.ReadFile(db)
		if code != 2 || len(calls) != 0 || len(res.order) != 0 || string(raw) != "old\tdb\n" ||
			!strings.Contains(stderr, "OXIDIZED_MODELS has a malformed entry: entry ") || !strings.Contains(stderr, "write platform=model, for example junos_trial=junos") ||
			!strings.Contains(stderr, "nothing was minted") {
			t.Errorf("%q: exit %d minted %v calls %v router.db %q stderr %s", models, code, res.order, calls, raw, stderr)
		}
		for _, e := range strings.Fields(strings.ReplaceAll(models, ",", " ")) {
			if e != "junos_trial=junos" && strings.Contains(stderr, e) {
				t.Errorf("%q: the entry %q is in the message: %s", models, e, stderr)
			}
		}
	}
	_, stderr, _, _ := runCase(t, scenario{tsv: ownPlatform, models: "junos_trial=junos secret99"})
	if !strings.Contains(stderr, "entry 2 of 2") {
		t.Errorf("the position is not given: %s", stderr)
	}
}

// The count is given only when the run reached its end: a refused reload means nothing was backed up, and a number would read as the total.
func TestAFailedRunGivesNoCount(t *testing.T) {
	code, stderr, _, _ := runCase(t, scenario{tsv: leafAndJunos + "fw7\t10.0.0.77\tpaloalto_panos\tsvc-oxidized\tTOKENFW7\t2026-10-08T03:00:00Z\n",
		fail: map[string]bool{"GET /reload": true}})
	if code != 75 || strings.Contains(stderr, "device(s) skipped") ||
		lastLine(stderr) != "port49-oxidized-run: the run did not finish, so no count is given: the lines above say which devices were skipped and NOT backed up" {
		t.Fatalf("exit %d stderr %s", code, stderr)
	}
}

// If nobody reads stderr any more (cron's mail is gone, the terminal closed), the files that hold tokens are still deleted: the
// trap deletes before it says anything.
func TestNoTokenFileIsLeftWhenStderrIsGone(t *testing.T) {
	_, _, _, db := runCase(t, scenario{tsv: minted, stderrGone: true, seed: []string{"10.0.0.11", "10.0.0.21"}})
	entries, err := os.ReadDir(filepath.Dir(db))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "router.db.") && e.Name() != "router.db.lock" {
			t.Errorf("a file was left beside router.db: %s", e.Name())
		}
	}
}

// Nothing the run prints holds a token, whatever the platforms and entries are.
func TestNoTokenIsEverPrintedWithModelsSet(t *testing.T) {
	for _, models := range []string{"", "junos_trial=junos", "junos_trial", "x=y=z"} {
		_, stderr, _, _ := runCase(t, scenario{tsv: minted + ownPlatform, models: models})
		if strings.Contains(stderr, "TOKEN") {
			t.Errorf("%q: a token on stderr: %s", models, stderr)
		}
	}
}

// 75 from port49: nothing was minted, so Oxidized keeps its last router.db
// and is not reloaded, and the run exits 75 for cron.
func TestATemporaryFailureLeavesOxidizedAlone(t *testing.T) {
	code, stderr, calls, db := run(t, "", 75, "old\tdb\n")
	raw, _ := os.ReadFile(db)
	if code != 75 || string(raw) != "old\tdb\n" || len(calls) != 0 ||
		!strings.Contains(stderr, "no tokens minted (port49 workload token exited 75); Oxidized keeps its last router.db and was not reloaded") {
		t.Fatalf("exit %d router.db %q calls %v stderr %s", code, raw, calls, stderr)
	}
}

// 75 because the output could not be written: the fake port49 leaves --out
// empty, so the wrapper's fresh file holds nothing and it takes its
// nothing-minted path; the last router.db stands and nothing is reloaded.
func TestAnUnwritableOutputLeavesOxidizedAlone(t *testing.T) {
	code, stderr, calls, db := runWith(t, minted, 75, "old\tdb\n", false)
	raw, _ := os.ReadFile(db)
	if code != 75 || string(raw) != "old\tdb\n" || len(calls) != 0 ||
		!strings.Contains(stderr, "no tokens minted (port49 workload token exited 75); Oxidized keeps its last router.db and was not reloaded") ||
		strings.Contains(stderr, "TOKEN") {
		t.Fatalf("exit %d router.db %q calls %v stderr %s", code, raw, calls, stderr)
	}
}

// 1 from port49: one device was not permitted; the rest are queued, and the
// run exits 1.
func TestADeniedNodeStillQueuesTheRest(t *testing.T) {
	code, _, calls, _ := run(t, "leaf1\t10.0.0.11\tarista_eos\tsvc-oxidized\tTOKENLEAF1\t2026-10-08T03:00:00Z\n", 1, "")
	if code != 1 || strings.Join(calls, ",") != "GET /reload,PUT /node/next/leaf1" {
		t.Fatalf("exit %d calls %v", code, calls)
	}
}

// 77 from port49 (the certificate expired while the CA was down, a revoked
// principal, every node denied): nothing was minted, so Oxidized keeps its
// last router.db and is not reloaded, never an empty one (pre-flight I-1).
func TestAnExpiredCertificateLeavesOxidizedAlone(t *testing.T) {
	code, stderr, calls, db := run(t, "", 77, "old\tdb\n")
	raw, _ := os.ReadFile(db)
	if code != 77 || string(raw) != "old\tdb\n" || len(calls) != 0 ||
		!strings.Contains(stderr, "no tokens minted (port49 workload token exited 77); Oxidized keeps its last router.db and was not reloaded") {
		t.Fatalf("exit %d router.db %q calls %v stderr %s", code, raw, calls, stderr)
	}
}

// 75 with a page minted before the deadline: the minted nodes are written
// and queued, the run says not every node was, and exits 75 (pre-flight M-7).
func TestAPartialRunQueuesWhatWasMinted(t *testing.T) {
	code, stderr, calls, db := run(t, "leaf1\t10.0.0.11\tarista_eos\tsvc-oxidized\tTOKENLEAF1\t2026-10-08T03:00:00Z\n", 75,
		"old\tdb\n")
	raw, _ := os.ReadFile(db)
	if code != 75 || string(raw) != "leaf1\t10.0.0.11\teos\tsvc-oxidized\tTOKENLEAF1\n" ||
		strings.Join(calls, ",") != "GET /reload,PUT /node/next/leaf1" ||
		!strings.Contains(stderr, "not every node was minted (port49 workload token exited 75") ||
		strings.Contains(stderr, "no tokens minted") {
		t.Fatalf("exit %d router.db %q calls %v stderr %s", code, raw, calls, stderr)
	}
}

// A node name goes into a REST path: one outside A-Z a-z 0-9 . _ - is
// skipped with a line, never put in a path (pre-flight M-13).
func TestANodeNameOutsideTheSafeSetIsSkipped(t *testing.T) {
	code, stderr, calls, _ := run(t, "core/sw#1\t10.0.0.9\tarista_eos\tsvc-oxidized\tTOKENBAD\t2026-10-08T03:00:00Z\n"+
		"leaf1\t10.0.0.11\tarista_eos\tsvc-oxidized\tTOKENLEAF1\t2026-10-08T03:00:00Z\n", 0, "")
	if code != 1 || strings.Join(calls, ",") != "GET /reload,PUT /node/next/leaf1" ||
		!strings.Contains(stderr, "core/sw#1: a node name outside A-Z a-z 0-9 . _ - is never put in a REST path; skipped") ||
		lastLine(stderr) != skippedLine ||
		strings.Contains(stderr, "TOKEN") {
		t.Fatalf("exit %d calls %v stderr %s", code, calls, stderr)
	}
}

const leafAndJunos = "leaf1\t10.0.0.11\tarista_eos\tsvc-oxidized\tTOKENLEAF1\t2026-10-08T03:00:00Z\n" +
	"vjunos1\t10.0.0.21\tjuniper_junos\tsvc-oxidized\tTOKENJUNOS1\t2026-10-08T03:00:00Z\n"

// Every minted node is skipped: nothing replaces the last router.db, nothing
// is reloaded, and the run exits 1.
func TestEveryNodeSkippedLeavesOxidizedAlone(t *testing.T) {
	code, stderr, calls, db := run(t, "fw7\t10.0.0.77\tpaloalto_panos\tsvc-oxidized\tTOKENFW7\t2026-10-08T03:00:00Z\n", 0, "old\tdb\n")
	raw, _ := os.ReadFile(db)
	if code != 1 || string(raw) != "old\tdb\n" || len(calls) != 0 ||
		!strings.Contains(stderr, "no minted node has a name and a model this script can use") {
		t.Fatalf("exit %d router.db %q calls %v stderr %s", code, raw, calls, stderr)
	}
}

// One node Oxidized refuses must not stop the nodes after it; the run says
// which and exits 75.
func TestARestFailureOnOneNodeStillQueuesTheRest(t *testing.T) {
	code, stderr, calls, _ := runCase(t, scenario{tsv: leafAndJunos, fail: map[string]bool{"PUT /node/next/leaf1": true}})
	if code != 75 || strings.Join(calls, ",") != "GET /reload,PUT /node/next/leaf1,PUT /node/next/vjunos1" ||
		!strings.Contains(stderr, "leaf1: Oxidized refused the queue request") || strings.Contains(stderr, "TOKEN") {
		t.Fatalf("exit %d calls %v stderr %s", code, calls, stderr)
	}
}

// A failed reload: router.db was replaced, Oxidized was not told; say so and
// exit 75.
func TestAFailedReloadIsSaidAndExits75(t *testing.T) {
	code, stderr, calls, db := runCase(t, scenario{tsv: leafAndJunos, fail: map[string]bool{"GET /reload": true}})
	raw, _ := os.ReadFile(db)
	if code != 75 || !strings.HasPrefix(string(raw), "leaf1\t") || strings.Join(calls, ",") != "GET /reload" ||
		!strings.Contains(stderr, "router.db was replaced but Oxidized was not reloaded") {
		t.Fatalf("exit %d router.db %q calls %v stderr %s", code, raw, calls, stderr)
	}
}

// Another run holds the lock: this one says so and changes nothing.
func TestAHeldLockStopsTheRun(t *testing.T) {
	code, stderr, calls, db := runCase(t, scenario{tsv: leafAndJunos, oldDB: "old\tdb\n", hold: true})
	raw, _ := os.ReadFile(db)
	if code != 75 || string(raw) != "old\tdb\n" || len(calls) != 0 ||
		!strings.Contains(stderr, "another run holds the lock") {
		t.Fatalf("exit %d router.db %q calls %v stderr %s", code, raw, calls, stderr)
	}
}

// PORT49_SCOPE replaces the node list: port49 is asked for the scope's
// devices, and the nodes file is not read (decision 42 ruling 5).
func TestAScopeReplacesTheNodeList(t *testing.T) {
	code, stderr, calls, db := runCase(t, scenario{tsv: minted, exit: 0, scope: "backup_targets"})
	args, err := os.ReadFile(filepath.Join(filepath.Dir(db), "args"))
	if err != nil || !strings.Contains(string(args), "--scope\nbackup_targets\n") ||
		strings.Contains(string(args), "--devices-file") {
		t.Fatalf("exit %d args %q stderr %s", code, args, stderr)
	}
	if len(calls) == 0 || calls[0] != "GET /reload" {
		t.Fatalf("calls %v", calls)
	}
}

// Exit 1 on a scope sweep may be a sweep a final answer cut short: the nodes
// minted are queued, and the run says router.db may be short.
func TestAScopeSweepAtExit1SaysItMayBeShort(t *testing.T) {
	code, stderr, calls, _ := runCase(t, scenario{tsv: minted, exit: 1, scope: "backup_targets"})
	if code != 1 || len(calls) == 0 || calls[0] != "GET /reload" ||
		!strings.Contains(stderr, "port49 workload token exited 1 for scope backup_targets: the sweep may have stopped early") {
		t.Fatalf("exit %d calls %v stderr %s", code, calls, stderr)
	}
	code, stderr, _, _ = runCase(t, scenario{tsv: minted, exit: 1})
	if code != 1 || strings.Contains(stderr, "the sweep may have stopped early") {
		t.Fatalf("a node list: exit %d stderr %s", code, stderr)
	}
}

// router.db's directory is missing: files cannot be made beside it, which is
// temporary (75), not the 1 of "a node not permitted".
func TestAMissingRouterDBDirectoryExits75(t *testing.T) {
	code, stderr, calls, _ := runCase(t, scenario{tsv: leafAndJunos, noDir: true})
	if code != 75 || len(calls) != 0 || !strings.Contains(stderr, "cannot make files beside") {
		t.Fatalf("exit %d calls %v stderr %s", code, calls, stderr)
	}
}

// Ruling 9 (L90): Oxidized with secure: true refuses a host key not in known_hosts and sends no
// token (cell a); one OpenSSH's accept-new wrote it reads (cells c, c2). The wrapper writes that
// entry for each node absent from known_hosts, with a line that sends no credential and no
// signature, and never for a node already there and never with StrictHostKeyChecking=no.
func TestTheWrapperPrepopulatesUnknownNodes(t *testing.T) {
	res := &sshResult{}
	code, stderr, calls, _ := runCase(t, scenario{tsv: minted, oldDB: "", seed: []string{"10.0.0.11"}, res: res})
	khFile := res.khPath
	if code != 1 { // fw7 skipped
		t.Fatalf("exit %d stderr %s", code, stderr)
	}
	if len(res.calls) != 1 {
		t.Fatalf("want one ssh call, for the one node absent from known_hosts: %v", res.calls)
	}
	// the measured line (lab L90 c), whole: the operator's ssh config is not read, the key is saved
	// at key exchange, and nothing that could send a credential or a signature is on
	want := []string{"-F", "/dev/null", "-o", "UserKnownHostsFile=" + khFile, "-o", "StrictHostKeyChecking=accept-new",
		"-o", "BatchMode=yes", "-o", "PreferredAuthentications=none", "-o", "PubkeyAuthentication=no",
		"-o", "IdentityAgent=none", "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=15", "--", "10.0.0.21", "exit"}
	if strings.Join(res.calls[0], " ") != strings.Join(want, " ") {
		t.Fatalf("the line is not the measured one:\n got %v\nwant %v", res.calls[0], want)
	}
	if !strings.Contains(res.knownHosts, "10.0.0.21 ") {
		t.Errorf("known_hosts lacks the saved entry: %q", res.knownHosts)
	}
	if strings.Join(calls, ",") != "GET /reload,PUT /node/next/leaf1,PUT /node/next/vjunos1" {
		t.Errorf("calls %v", calls)
	}
	if strings.Contains(stderr, "TOKEN") {
		t.Errorf("a token on stderr: %s", stderr)
	}
}

func TestTheWrapperLeavesAKnownNodeAlone(t *testing.T) {
	res := &sshResult{}
	code, stderr, _, _ := runCase(t, scenario{tsv: minted, seed: []string{"10.0.0.11", "10.0.0.21"}, res: res})
	if code != 1 || len(res.calls) != 0 {
		t.Fatalf("exit %d, ssh calls %v, stderr %s", code, res.calls, stderr)
	}
}

// An entry that was not saved means Oxidized will refuse the node: the run says so and exits 1.
func TestAnEntryThatWasNotSavedIsSaid(t *testing.T) {
	res := &sshResult{}
	code, stderr, calls, _ := runCase(t, scenario{tsv: minted[:strings.Index(minted, "vjunos1")], sshNoSave: true, res: res})
	if code != 1 || !strings.Contains(stderr, "leaf1: no host key for 10.0.0.11 was saved to ") ||
		!strings.Contains(stderr, "Oxidized will refuse the node") {
		t.Fatalf("exit %d stderr %s", code, stderr)
	}
	if strings.Join(calls, ",") != "GET /reload,PUT /node/next/leaf1" {
		t.Fatalf("the node is still queued: %v", calls)
	}
}

// nodes returns n minted eos lines, n01 at 10.1.0.1 and on.
func nodes(n int) string {
	var b strings.Builder
	for i := 1; i <= n; i++ {
		b.WriteString("n" + strconv.Itoa(i) + "\t10.1.0." + strconv.Itoa(i) + "\tarista_eos\tsvc-oxidized\tTOKEN" + strconv.Itoa(i) + "\t2026-10-08T03:00:00Z\n")
	}
	return b.String()
}

// The visits run in parallel, up to OXIDIZED_HOSTKEY_JOBS at once.
func TestTheHostKeyVisitsRunInParallelUpToTheCap(t *testing.T) {
	res := &sshResult{}
	code, stderr, _, _ := runCase(t, scenario{tsv: nodes(6), sshSleep: "0.4", jobs: 2, res: res})
	if code != 0 || len(res.calls) != 6 {
		t.Fatalf("exit %d, %d ssh calls, stderr %s", code, len(res.calls), stderr)
	}
	if res.maxConc != 2 {
		t.Fatalf("at most 2 at once and 2 reached, got %d", res.maxConc)
	}
}

// No visit starts after the budget; each node not reached is named, the run exits 1, and every
// node is still queued (its own backup fails at the host key, with no token sent).
func TestTheHostKeyBudgetStopsTheSweepAndNamesTheRest(t *testing.T) {
	res := &sshResult{}
	start := time.Now()
	code, stderr, calls, _ := runCase(t, scenario{tsv: nodes(6), sshSleep: "0.8", jobs: 1, budget: 1, res: res})
	if took := time.Since(start); took > 6*time.Second {
		t.Fatalf("the run took %s with a 1s budget", took)
	}
	if code != 1 || len(res.calls) == 0 || len(res.calls) >= 6 {
		t.Fatalf("exit %d, %d ssh calls (want some, not all), stderr %s", code, len(res.calls), stderr)
	}
	if !strings.Contains(stderr, "n6: not reached within the 1s host-key budget; no key saved, retried at the next window") {
		t.Fatalf("n6 is not named: %s", stderr)
	}
	if len(calls) != 7 { // reload, then six queue requests
		t.Fatalf("calls %v", calls)
	}
}

// The addresses come from the mint, so the sweep follows one; a run that visited a node mints again
// after it, so the tokens it queues did not age through the sweep. A run with nothing to visit mints once.
func TestTheMintFollowsTheSweep(t *testing.T) {
	res := &sshResult{}
	if code, stderr, _, _ := runCase(t, scenario{tsv: nodes(2), sshSleep: "0.1", res: res}); code != 0 {
		t.Fatalf("exit %d %s", code, stderr)
	}
	if got := strings.Join(res.order, ","); got != "mint,ssh,ssh,mint" {
		t.Fatalf("order %s, want mint,ssh,ssh,mint", got)
	}
	res = &sshResult{}
	runCase(t, scenario{tsv: nodes(2), seed: []string{"10.1.0.1", "10.1.0.2"}, res: res})
	if got := strings.Join(res.order, ","); got != "mint" {
		t.Fatalf("order %s, want one mint and no ssh", got)
	}
}

// An address that is not an IP literal never reaches ssh (it could be taken for an option).
func TestAnAddressThatIsNotAnIPLiteralIsNeverVisited(t *testing.T) {
	res := &sshResult{}
	tsv := "n1\t-oProxyCommand=x\tarista_eos\tsvc-oxidized\tTOKEN1\t2026-10-08T03:00:00Z\n"
	code, stderr, _, _ := runCase(t, scenario{tsv: tsv, res: res})
	if code != 1 || len(res.calls) != 0 || !strings.Contains(stderr, "n1: the address is not an IP literal") {
		t.Fatalf("exit %d, ssh calls %v, stderr %s", code, res.calls, stderr)
	}
}

// A missing ssh is named, the run exits 2 and Oxidized is left as it was (no router.db, no reload).
func TestAMissingSSHLeavesOxidizedAlone(t *testing.T) {
	code, stderr, calls, db := runCase(t, scenario{tsv: nodes(2), sshBin: "/nonexistent/ssh"})
	if code != 2 || !strings.Contains(stderr, "/nonexistent/ssh is not installed: the host-key step needs it; nothing changed") {
		t.Fatalf("exit %d stderr %s", code, stderr)
	}
	if _, err := os.Stat(db); err == nil || len(calls) != 0 {
		t.Fatalf("router.db written (%v) or Oxidized called: %v", err, calls)
	}
}

// A known_hosts directory that cannot be made is the cannot-make-files exit.
func TestAnUnmakeableKnownHostsDirectoryExits75(t *testing.T) {
	file := filepath.Join(t.TempDir(), "afile")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	code, stderr, calls, db := runCase(t, scenario{tsv: nodes(2), khPath: filepath.Join(file, "sub", "known_hosts")})
	if code != 75 || !strings.Contains(stderr, "cannot make the directory of") {
		t.Fatalf("exit %d stderr %s", code, stderr)
	}
	if _, err := os.Stat(db); err == nil || len(calls) != 0 {
		t.Fatalf("router.db written (%v) or Oxidized called: %v", err, calls)
	}
}

// A scope that grew between the two mints: its new node is visited too, without a third mint.
func TestANodeFirstSeenInTheSecondMintIsVisited(t *testing.T) {
	res := &sshResult{}
	code, stderr, _, _ := runCase(t, scenario{tsv: nodes(2), tsv2: nodes(3), res: res})
	if code != 0 || len(res.calls) != 3 {
		t.Fatalf("exit %d, %d ssh calls, stderr %s", code, len(res.calls), stderr)
	}
	if got := strings.Join(res.order, ","); got != "mint,ssh,ssh,mint,ssh" {
		t.Fatalf("order %s", got)
	}
}

// Host keys are filed under a node's name as well as its address (README, "If a backup is
// missing"). hostFixture is leaf1 at 10.0.0.11 alone.
const leaf1Only = "leaf1\t10.0.0.11\tarista_eos\tsvc-oxidized\tTOKENLEAF1\t2026-10-08T03:00:00Z\n"

func leaf1At(addr string) string {
	return strings.Replace(leaf1Only, "10.0.0.11", addr, 1)
}

// filedUnder returns the key letters known_hosts lists under host.
func filedUnder(res *sshResult, host string) []string {
	var got []string
	for _, ln := range strings.Split(res.knownHosts, "\n") {
		f := strings.Fields(ln)
		if len(f) >= 3 && f[0] == host {
			for k, v := range res.keys {
				if v == f[1]+" "+f[2] {
					got = append(got, k)
				}
			}
		}
	}
	return got
}

func queuedLeaf1(calls []string) bool {
	return strings.Contains(strings.Join(calls, ","), "PUT /node/next/leaf1")
}

func routerHasToken(t *testing.T, db string) bool {
	t.Helper()
	raw, _ := os.ReadFile(db)
	return strings.Contains(string(raw), "TOKENLEAF1")
}

// A node with no key anywhere is a first contact: visited, and its key filed under both.
func TestANewNodeIsFiledUnderItsNameAndAddress(t *testing.T) {
	res := &sshResult{}
	code, stderr, calls, db := runCase(t, scenario{tsv: leaf1Only, answers: map[string]string{"10.0.0.11": "A"}, res: res})
	if code != 0 || !routerHasToken(t, db) || !queuedLeaf1(calls) {
		t.Fatalf("exit %d stderr %s calls %v", code, stderr, calls)
	}
	if strings.Join(filedUnder(res, "node+leaf1"), "") != "A" || strings.Join(filedUnder(res, "10.0.0.11"), "") != "A" {
		t.Fatalf("known_hosts:\n%s", res.knownHosts)
	}
}

// A node that moves to a new address with the same key needs no hand work.
func TestAMovedNodeWithTheSameKeyIsBackedUp(t *testing.T) {
	res := &sshResult{}
	code, stderr, calls, db := runCase(t, scenario{tsv: leaf1At("10.9.0.11"), seedKeys: []string{"node+leaf1 A", "10.0.0.11 A"},
		answers: map[string]string{"10.9.0.11": "A"}, res: res})
	if code != 0 || !routerHasToken(t, db) || !queuedLeaf1(calls) {
		t.Fatalf("exit %d stderr %s calls %v", code, stderr, calls)
	}
	if strings.Join(filedUnder(res, "10.9.0.11"), "") != "A" {
		t.Fatalf("known_hosts:\n%s", res.knownHosts)
	}
}

// A node that moves to an address showing another key gets no token, and the log says what to run.
func TestAMovedNodeShowingAnotherKeyGetsNoToken(t *testing.T) {
	res := &sshResult{}
	code, stderr, calls, db := runCase(t, scenario{tsv: leaf1At("10.9.0.11"), seedKeys: []string{"node+leaf1 A", "10.0.0.11 A"},
		answers: map[string]string{"10.9.0.11": "B"}, res: res})
	if code != 1 || routerHasToken(t, db) || queuedLeaf1(calls) {
		t.Fatalf("exit %d stderr %s calls %v", code, stderr, calls)
	}
	for _, want := range []string{"leaf1: NOT backed up", "no password is given out", "10.9.0.11",
		"\n    ssh-keygen -R node+leaf1 -f ", "run this on the backup server"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr lacks %q: %s", want, stderr)
		}
	}
	if strings.Contains(stderr, "TOKEN") || strings.Contains(stderr, "-R 10.9.0.11") || strings.HasSuffix(strings.TrimSpace(stderr), ".") {
		t.Errorf("the line gives one command, ending its own line, and no token: %s", stderr)
	}
	if len(filedUnder(res, "10.9.0.11")) != 0 {
		t.Errorf("the stranger's key stays trusted at the address:\n%s", res.knownHosts)
	}
}

// The editor lists another device at the address first, then moves leaf1 there: the address is
// known, so the keys of the name and of the address are compared.
func TestAnAddressAnotherDeviceHoldsGivesNoToken(t *testing.T) {
	res := &sshResult{}
	code, stderr, calls, db := runCase(t, scenario{tsv: leaf1At("203.0.113.9"),
		seedKeys: []string{"node+leaf1 A", "10.0.0.11 A", "203.0.113.9 B", "mine B"}, answers: map[string]string{"203.0.113.9": "B"}, res: res})
	if code != 1 || routerHasToken(t, db) || queuedLeaf1(calls) {
		t.Fatalf("exit %d stderr %s calls %v ssh %v", code, stderr, calls, res.calls)
	}
	if !strings.Contains(stderr, "leaf1: NOT backed up") || !strings.Contains(stderr, "ssh-keygen -R node+leaf1 -f ") {
		t.Fatalf("stderr %s", stderr)
	}
}

// A replaced device: the run refuses it, the command in the line is run as written, and the next
// run saves the new key.
func TestAReplacedDeviceIsBackedUpAfterTheMessagesCommand(t *testing.T) {
	res := &sshResult{}
	seed := []string{"node+leaf1 A", "10.0.0.11 A"}
	code, stderr, calls, db := runCase(t, scenario{tsv: leaf1At("10.9.0.11"), seedKeys: seed, answers: map[string]string{"10.9.0.11": "B"}, res: res})
	if code != 1 || routerHasToken(t, db) || queuedLeaf1(calls) {
		t.Fatalf("exit %d stderr %s calls %v", code, stderr, calls)
	}
	var cmdLine string
	for _, ln := range strings.Split(stderr, "\n") {
		if strings.HasPrefix(ln, "    ssh-keygen -R ") {
			cmdLine = strings.TrimSpace(ln)
		}
	}
	if !strings.HasPrefix(cmdLine, "ssh-keygen -R node+leaf1 -f ") || !strings.HasSuffix(cmdLine, res.khPath) {
		t.Fatalf("the command is not the one for this file: %q", cmdLine)
	}
	if out, err := exec.Command("bash", "-c", cmdLine).CombinedOutput(); err != nil { // -f names the test's file
		t.Fatalf("%s: %v: %s", cmdLine, err, out)
	}
	code, stderr, calls, db = runCase(t, scenario{tsv: leaf1At("10.9.0.11"), khPath: res.khPath, answers: map[string]string{"10.9.0.11": "B"}, res: res})
	if code != 0 || !routerHasToken(t, db) || !queuedLeaf1(calls) || strings.Join(filedUnder(res, "node+leaf1"), "") != "B" {
		t.Fatalf("exit %d stderr %s calls %v\n%s", code, stderr, calls, res.knownHosts)
	}
}

// An address another device had: the device is asked again, and its own key replaces the old one.
func TestAnAddressTheOldDeviceHadIsFixedByAskingAgain(t *testing.T) {
	res := &sshResult{}
	code, stderr, calls, db := runCase(t, scenario{tsv: leaf1At("203.0.113.9"),
		seedKeys: []string{"node+leaf1 A", "10.0.0.11 A", "203.0.113.9 B", "gone B"}, answers: map[string]string{"203.0.113.9": "A"}, res: res})
	if code != 0 || !routerHasToken(t, db) || !queuedLeaf1(calls) || strings.Join(filedUnder(res, "203.0.113.9"), "") != "A" {
		t.Fatalf("exit %d stderr %s calls %v\n%s", code, stderr, calls, res.knownHosts)
	}
	if strings.Count(strings.Join(res.order, ","), "mint") != 2 {
		t.Errorf("a run that asked mints again, so that no token is old: %v", res.order)
	}
}

// A device with a new key type: it shows ed25519 first, and its name has the ecdsa key.
func TestANewKeyTypeNeedsNoHandWork(t *testing.T) {
	res := &sshResult{}
	code, stderr, calls, db := runCase(t, scenario{tsv: leaf1At("10.9.0.11"), seedKeys: []string{"node+leaf1 D", "10.0.0.11 D"},
		answers: map[string]string{"10.9.0.11": "A,D"}, res: res})
	if code != 0 || !routerHasToken(t, db) || !queuedLeaf1(calls) || strings.Join(filedUnder(res, "10.9.0.11"), "") != "D" {
		t.Fatalf("exit %d stderr %s calls %v\n%s", code, stderr, calls, res.knownHosts)
	}
	if len(res.calls) != 2 || !strings.Contains(strings.Join(res.calls[1], " "), "HostKeyAlgorithms=ecdsa-sha2-nistp256") {
		t.Errorf("the second visit asks for the name's key type only: %v", res.calls)
	}
}

// A moved node that does not answer stays as it is, with a line; nothing is filed for it, so the next
// device at that address is not tied to it.
func TestAMovedNodeThatDoesNotAnswerFilesNothingAndIsNamed(t *testing.T) {
	res := &sshResult{}
	code, stderr, _, _ := runCase(t, scenario{tsv: leaf1At("10.0.0.13"), seedKeys: []string{"node+leaf1 A", "10.0.0.11 A"}, sshNoSave: true, res: res})
	if code != 1 || !strings.Contains(stderr, "leaf1: no host key for 10.0.0.13 was saved") || len(filedUnder(res, "10.0.0.13")) != 0 {
		t.Fatalf("exit %d stderr %s\n%s", code, stderr, res.knownHosts)
	}
	// leaf9 gets the address when it answers; leaf1's key is not filed under leaf9
	leaf9 := strings.Replace(leaf1At("10.0.0.13"), "leaf1", "leaf9", 1)
	code, stderr, calls, db := runCase(t, scenario{tsv: leaf9, khPath: res.khPath, answers: map[string]string{"10.0.0.13": "C"}, res: res})
	if code != 0 || !routerHasToken(t, db) || strings.Join(filedUnder(res, "node+leaf9"), "") != "C" || strings.Join(filedUnder(res, "10.0.0.13"), "") != "C" {
		t.Fatalf("exit %d stderr %s calls %v\n%s", code, stderr, calls, res.knownHosts)
	}
}

func skipIfRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root can write a read-only file")
	}
}

// A known_hosts this user can't write: said, exit 1, the devices whose keys match are backed up,
// and no first contact is accepted that can't be saved.
func TestAReadOnlyKnownHostsIsSaidAndMatchingDevicesAreBackedUp(t *testing.T) {
	skipIfRoot(t)
	res := &sshResult{}
	two := leaf1Only + "leaf2\t10.0.0.12\tarista_eos\tsvc-oxidized\tTOKENLEAF2\t2026-10-08T03:00:00Z\n"
	code, stderr, calls, db := runCase(t, scenario{tsv: two, seedKeys: []string{"10.0.0.11 A"}, readOnly: true,
		answers: map[string]string{"10.0.0.12": "A"}, res: res})
	if code != 1 || !routerHasToken(t, db) || !queuedLeaf1(calls) {
		t.Fatalf("exit %d stderr %s calls %v", code, stderr, calls)
	}
	for _, want := range []string{"can't be written by this user", "leaf2: no host key for 10.0.0.12 was saved"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr lacks %q: %s", want, stderr)
		}
	}
	if len(filedUnder(res, "10.0.0.12")) != 0 {
		t.Errorf("a key was accepted that could not be saved:\n%s", res.knownHosts)
	}
}

// A refused node's address entry that ssh-keygen can't remove: its reason is said, only that node is left
// out and gets no token, the others are backed up, and the run exits 1.
func TestARefusalThatCannotRemoveTheAddressLeavesOutOnlyThatNode(t *testing.T) {
	skipIfRoot(t)
	two := leaf1At("203.0.113.9") + "leaf2\t10.0.0.12\tarista_eos\tsvc-oxidized\tTOKENLEAF2\t2026-10-08T03:00:00Z\n"
	for name, c := range map[string]scenario{
		"folder can't be written": {lockDir: true, seedKeys: []string{"node+leaf1 A", "203.0.113.9 B", "node+leaf2 A", "10.0.0.12 A"}},
		"one line can't be read":  {seedKeys: []string{"node+leaf1 A", "203.0.113.9 B", "node+leaf2 A", "10.0.0.12 A"}, seedRaw: []string{"bogus ssh-dss AAAAB3NzaC1kc3M"}},
	} {
		t.Run(name, func(t *testing.T) {
			kh := filepath.Join(t.TempDir(), "known_hosts")
			c.tsv, c.khPath, c.res = two, kh, &sshResult{}
			c.answers = map[string]string{"203.0.113.9": "B"}
			code, stderr, calls, db := runCase(t, c)
			raw, _ := os.ReadFile(db)
			if code != 1 || strings.Contains(string(raw), "TOKENLEAF1") || queuedLeaf1(calls) || !strings.Contains(string(raw), "TOKENLEAF2") {
				t.Fatalf("exit %d stderr %s calls %v router.db %q", code, stderr, calls, raw)
			}
			i := strings.Index(stderr, "the key saved for 203.0.113.9 can't be removed from "+kh+": ")
			if i < 0 || strings.HasPrefix(strings.SplitN(stderr[i:], "\n", 2)[0][len("the key saved for 203.0.113.9 can't be removed from "+kh+": "):], "\n") ||
				len(strings.SplitN(stderr[i:], "\n", 2)[0]) <= len("the key saved for 203.0.113.9 can't be removed from "+kh+": ") {
				t.Fatalf("the reason is not said: %s", stderr)
			}
		})
	}
}

// A refused node that can't be taken out of router.db: stop with 75, nothing replaced or queued.
func TestARefusalThatCannotEditTheListStopsWith75(t *testing.T) {
	res := &sshResult{}
	two := leaf1Only + "leaf2\t10.0.0.12\tarista_eos\tsvc-oxidized\tTOKENLEAF2\t2026-10-08T03:00:00Z\n"
	code, stderr, calls, db := runCase(t, scenario{tsv: two, awkFails: true, seedKeys: []string{"node+leaf1 A", "10.0.0.11 B", "10.0.0.12 B"},
		answers: map[string]string{"10.0.0.11": "B"}, res: res})
	if code != 75 || len(calls) != 0 || routerHasToken(t, db) || !strings.Contains(stderr, "can't be taken out of the list") {
		t.Fatalf("exit %d stderr %s calls %v", code, stderr, calls)
	}
}

// The count of skipped devices is still said when a node is refused too, and a refusal takes out
// only its own node, whatever the names look like as numbers.
func TestARefusalKeepsTheSkippedCountAndOnlyItsOwnNode(t *testing.T) {
	res := &sshResult{}
	tsv := "7e0\t203.0.113.9\tarista_eos\tsvc-oxidized\tTOKENX\t2026-10-08T03:00:00Z\n" +
		"7\t10.0.0.12\tarista_eos\tsvc-oxidized\tTOKENSEVEN\t2026-10-08T03:00:00Z\n" +
		"fw7\t10.0.0.77\tpaloalto_panos\tsvc-oxidized\tTOKENFW7\t2026-10-08T03:00:00Z\n"
	code, stderr, calls, db := runCase(t, scenario{tsv: tsv, res: res,
		seedKeys: []string{"node+7e0 A", "10.0.0.11 A", "203.0.113.9 B", "node+7 A", "10.0.0.12 A"}, answers: map[string]string{"203.0.113.9": "B"}})
	raw, _ := os.ReadFile(db)
	if code != 1 || strings.Contains(string(raw), "TOKENX") || !strings.Contains(string(raw), "TOKENSEVEN") {
		t.Fatalf("exit %d stderr %s calls %v router.db %q", code, stderr, calls, raw)
	}
	if !strings.Contains(lastLine(stderr), "1 device(s) skipped") {
		t.Fatalf("the count is lost: %s", stderr)
	}
}

// A name of digits and dots is filed with a prefix, so that its entry never speaks for an address.
func TestADigitNameIsFiledWithAPrefix(t *testing.T) {
	res := &sshResult{}
	tsv := strings.Replace(leaf1At("203.0.113.9"), "leaf1", "1001", 1)
	code, stderr, calls, db := runCase(t, scenario{tsv: tsv, seedKeys: []string{"node+1001 A", "10.0.0.11 A", "203.0.113.9 B"},
		answers: map[string]string{"203.0.113.9": "B"}, res: res})
	if code != 1 || routerHasToken(t, db) || queuedLeaf1(calls) {
		t.Fatalf("exit %d stderr %s calls %v", code, stderr, calls)
	}
	res = &sshResult{}
	code, stderr, _, _ = runCase(t, scenario{tsv: strings.Replace(leaf1Only, "leaf1", "1001", 1), seedKeys: []string{"10.0.0.11 A"}, res: res})
	if code != 0 || strings.Join(filedUnder(res, "node+1001"), "") != "A" || len(filedUnder(res, "1001")) != 0 {
		t.Fatalf("exit %d stderr %s\n%s", code, stderr, res.knownHosts)
	}
}

// An installation with address-only entries keeps working: the run files each key under the node's
// name, with no visit and no hand work.
func TestAnAddressOnlyEntryIsTakenOverUnderTheName(t *testing.T) {
	res := &sshResult{}
	code, stderr, calls, db := runCase(t, scenario{tsv: leaf1Only, seedKeys: []string{"10.0.0.11 A"}, res: res})
	if code != 0 || !routerHasToken(t, db) || !queuedLeaf1(calls) || len(res.calls) != 0 {
		t.Fatalf("exit %d stderr %s calls %v ssh %v", code, stderr, calls, res.calls)
	}
	if strings.Join(filedUnder(res, "node+leaf1"), "") != "A" {
		t.Fatalf("known_hosts:\n%s", res.knownHosts)
	}
}

// Two nodes behind one new address cause one visit.
func TestTwoNodesAtOneNewAddressAreVisitedOnce(t *testing.T) {
	res := &sshResult{}
	two := leaf1Only + strings.Replace(leaf1Only, "leaf1", "leaf2", 1)
	code, stderr, _, _ := runCase(t, scenario{tsv: strings.ReplaceAll(two, "TOKENLEAF1", "TOKENX"), answers: map[string]string{"10.0.0.11": "A"}, res: res})
	if code != 0 || len(res.calls) != 1 {
		t.Fatalf("exit %d stderr %s ssh %v", code, stderr, res.calls)
	}
}

// A node named like an address is never filed by name: that entry would speak for the address.
func TestANodeNamedLikeAnAddressIsNotFiledByName(t *testing.T) {
	res := &sshResult{}
	tsv := strings.Replace(leaf1Only, "leaf1", "10.7.7.7", 1)
	code, stderr, _, _ := runCase(t, scenario{tsv: tsv, answers: map[string]string{"10.0.0.11": "A"}, res: res})
	if code != 0 || len(filedUnder(res, "10.7.7.7")) != 0 || strings.Join(filedUnder(res, "node+10.7.7.7"), "") != "A" {
		t.Fatalf("exit %d stderr %s\n%s", code, stderr, res.knownHosts)
	}
}

// A known_hosts whose last line has no newline stays readable when keys are filed after it.
func TestFilingAfterAnUnterminatedLineKeepsBothLines(t *testing.T) {
	res := &sshResult{}
	runCase(t, scenario{tsv: leaf1Only, seedKeys: []string{"10.0.0.11 A"}, noEOL: true, res: res})
	if strings.Join(filedUnder(res, "node+leaf1"), "") != "A" || strings.Join(filedUnder(res, "10.0.0.11"), "") != "A" {
		t.Fatalf("known_hosts:\n%s", res.knownHosts)
	}
}

// Asking again counts against the host-key budget: with none left, the node is refused.
func TestAskingAgainStopsWhenTheBudgetIsSpent(t *testing.T) {
	res := &sshResult{}
	code, stderr, calls, db := runCase(t, scenario{tsv: leaf1At("10.9.0.11"), seedKeys: []string{"node+leaf1 D", "10.0.0.11 D"},
		answers: map[string]string{"10.9.0.11": "A,D"}, budget: 1, sshAfter: "1.5", res: res})
	if code != 1 || routerHasToken(t, db) || queuedLeaf1(calls) || len(res.calls) != 1 {
		t.Fatalf("exit %d stderr %s calls %v ssh %v", code, stderr, calls, res.calls)
	}
	if !strings.Contains(stderr, "no time left to ask the device again") || strings.Contains(stderr, "is not the key at its address") {
		t.Errorf("the line must say that nobody asked: %s", stderr)
	}
	if strings.Count(strings.Join(res.order, ","), "mint") != 2 {
		t.Errorf("tokens must be minted again after a second ask: %v", res.order)
	}
}

// Before an address entry goes, the other hosts of its line get a line of their own, so a name
// that shared the line keeps its key.
func TestAnAddressLineThatHeldANameKeepsTheName(t *testing.T) {
	res := &sshResult{}
	tsv := "leaf2\t10.0.0.11\tarista_eos\tsvc-oxidized\tTOKENLEAF2\t2026-10-08T03:00:00Z\n" + leaf1At("203.0.113.9")
	code, stderr, calls, db := runCase(t, scenario{tsv: tsv, seedKeys: []string{"node+leaf1,10.0.0.11 A", "node+leaf2 C", "203.0.113.9 B"},
		answers: map[string]string{"10.0.0.11": "B", "203.0.113.9": "B"}, res: res})
	raw, _ := os.ReadFile(db)
	if code != 1 || strings.Contains(string(raw), "TOKEN") || queuedLeaf1(calls) {
		t.Fatalf("exit %d stderr %s calls %v router.db %q", code, stderr, calls, raw)
	}
	if strings.Join(filedUnder(res, "node+leaf1"), "") != "A" {
		t.Fatalf("leaf1 lost its key:\n%s", res.knownHosts)
	}
}

// A takeover that can't be written still backs the device up, and says so with exit 1.
func TestATakeoverThatCannotBeWrittenIsSaidWithExit1(t *testing.T) {
	skipIfRoot(t)
	res := &sshResult{}
	code, stderr, calls, db := runCase(t, scenario{tsv: leaf1Only, seedKeys: []string{"10.0.0.11 A"}, readOnly: true, res: res})
	if code != 1 || !routerHasToken(t, db) || !queuedLeaf1(calls) || !strings.Contains(stderr, "can't be written by this user") {
		t.Fatalf("exit %d stderr %s calls %v", code, stderr, calls)
	}
}

// The device shows its own key when asked again, but the old entry at the address can't be removed:
// it gets no token, and the line is not the one that blames the address.
func TestAnAskThatCannotReplaceTheEntryLeavesTheNodeOut(t *testing.T) {
	skipIfRoot(t)
	kh := filepath.Join(t.TempDir(), "known_hosts")
	code, stderr, calls, db := runCase(t, scenario{tsv: leaf1At("203.0.113.9"), khPath: kh, lockDir: true,
		seedKeys: []string{"node+leaf1 D", "203.0.113.9 B"}, answers: map[string]string{"203.0.113.9": "A,D"}, res: &sshResult{}})
	if code != 1 || routerHasToken(t, db) || queuedLeaf1(calls) || !strings.Contains(stderr, "can't be removed from") ||
		strings.Contains(stderr, "is not the key at its address") || !strings.Contains(stderr, "leaf1: NOT backed up in this run") {
		t.Fatalf("exit %d stderr %s calls %v", code, stderr, calls)
	}
}

func found(t *testing.T, kh, host string) string {
	t.Helper()
	out, _ := exec.Command("ssh-keygen", "-F", host, "-f", kh).Output() // -f: the test's file
	return string(out)
}

// A device named like a real host leaves nothing the user's own ssh would trust under that name.
func TestADeviceNamedLikeARealHostLeavesNoEntryForThatHost(t *testing.T) {
	for name, hashed := range map[string]bool{"plain": false, "hashed": true} {
		t.Run(name, func(t *testing.T) {
			res := &sshResult{}
			tsv := strings.Replace(leaf1Only, "leaf1", "git.example.com", 1)
			// the host is known already, with a key of its own: the device is not refused for it
			sc := scenario{tsv: tsv, answers: map[string]string{"10.0.0.11": "A"}, res: res}
			if hashed {
				sc.seedKeys, sc.hashSeed = []string{"git.example.com B"}, true
			}
			code, stderr, calls, db := runCase(t, sc)
			if code != 0 || !routerHasToken(t, db) || len(calls) == 0 {
				t.Fatalf("exit %d stderr %s calls %v", code, stderr, calls)
			}
			got := found(t, res.khPath, "git.example.com")
			if hashed && !strings.Contains(got, res.keys["B"]) {
				t.Errorf("the host's own entry is gone: %q", got)
			}
			if strings.Contains(got, res.keys["A"]) {
				t.Errorf("the device's key is filed under the host's name: %q", got)
			}
			if !hashed && got != "" {
				t.Errorf("ssh-keygen -F git.example.com finds %q", got)
			}
			if strings.Join(filedUnder(res, "node+git.example.com"), "") != "A" {
				t.Errorf("not filed under its prefixed name:\n%s", res.knownHosts)
			}
		})
	}
}
