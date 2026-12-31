//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/broker"
	"github.com/blanketfish/port49/internal/inventory"
	"github.com/blanketfish/port49/internal/synccmd"
	"github.com/blanketfish/port49/internal/termstyle"
)

// `port49 inventory sync` through your agent and a broker (decision 85). The service is a real one, in this process; the broker and the
// agent are the lab's, with a software touch key. A sync takes no touch, an approval takes one after the list is printed.

// viaBroker is the service as the broker reaches it, with the calls counted and a failure to give.
type viaBroker struct {
	inner broker.InventoryService
	mu    sync.Mutex
	// calls counts every call to the service; starts the runs started.
	calls, starts int
	startErr      error
	waitErr       error
	stateErr      error
	// waitFn, when set, answers a call of Waiting in place of the service: handled false goes on to the service.
	waitFn func(id string) (inventory.Waiting, bool)
	// onState runs before each State, for a test that takes something down in the middle of a run.
	onState func()
	// before runs before each Start, for a test that changes the service between the look and the approval.
	before func()
}

func (v *viaBroker) Start(ctx context.Context, req inventory.RunRequest) (inventory.RunState, error) {
	v.mu.Lock()
	v.calls++
	err, before := v.startErr, v.before
	v.mu.Unlock()
	if before != nil {
		before()
	}
	if err != nil {
		return inventory.RunState{}, err
	}
	v.mu.Lock()
	v.starts++
	v.mu.Unlock()
	return v.inner.Start(ctx, req)
}

func (v *viaBroker) State(ctx context.Context, run string) (inventory.RunState, error) {
	v.mu.Lock()
	v.calls++
	err, hook := v.stateErr, v.onState
	v.mu.Unlock()
	if hook != nil {
		hook()
	}
	if err != nil {
		return inventory.RunState{}, err
	}
	return v.inner.State(ctx, run)
}

func (v *viaBroker) Waiting(ctx context.Context, id string) (inventory.Waiting, error) {
	v.mu.Lock()
	v.calls++
	err, fn := v.waitErr, v.waitFn
	v.mu.Unlock()
	if err != nil {
		return inventory.Waiting{}, err
	}
	if fn != nil {
		if wt, ok := fn(id); ok {
			return wt, nil
		}
	}
	return v.inner.Waiting(ctx, id)
}

func (v *viaBroker) count() (calls, starts int) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.calls, v.starts
}

// syncLab is a broker whose alice has sync_inventory, in front of a real service that holds back what changes.
type syncLab struct {
	*mfaLab
	svc *testService
	via *viaBroker
}

func newSyncLab(t *testing.T) *syncLab {
	t.Helper()
	defer func(a, b time.Duration) { synccmd.PollEvery, synccmd.StillWaiting = a, b }(synccmd.PollEvery, synccmd.StillWaiting)
	synccmd.PollEvery = 5 * time.Millisecond
	t.Cleanup(func() { synccmd.PollEvery = time.Second })
	m := adminLab(t, nil)
	svc := startService(t) // its limit is 0: every change is held
	v := &viaBroker{inner: svc.broker}
	m.b.Inventory = v
	return &syncLab{mfaLab: m, svc: svc, via: v}
}

// hold makes a list of two changes wait, and answers its ID.
func (l *syncLab) hold(t *testing.T) string {
	t.Helper()
	const two = "  - {name: leaf-01, platform: arista_eos, addresses: [10.0.0.1], transport: TR}\n" +
		"  - {name: leaf-02, platform: arista_eos, addresses: [10.0.0.2], transport: TR}\n"
	l.svc.writeSource(t, strings.ReplaceAll(two, "TR", "tls"))
	l.svc.sync(t)
	l.svc.writeSource(t, strings.ReplaceAll(two, "TR", "tcp"))
	code, out, _ := cli("inventory", "sync", "--dry-run", "--json")
	var r inventory.Result
	if code != 1 || json.Unmarshal([]byte(out), &r) != nil || len(r.HeldID) != 16 {
		t.Fatalf("exit %d: %s", code, out)
	}
	return r.HeldID
}

// both runs the command with one writer for both streams, to see the order of what it prints.
func both(args ...string) (int, string) {
	var w bytes.Buffer
	code := run(args, &w, &w)
	return code, w.String()
}

func TestAPlainSyncGoesThroughTheBrokerAndAsksForNoTouch(t *testing.T) {
	l := newSyncLab(t)
	code, so, se := cli("inventory", "sync")
	if code != 0 || !strings.Contains(so, "published bundle 1 (") || se != "" || l.touch.Signs() != 0 {
		t.Fatalf("exit %d, signs %d\n%s\n%s", code, l.touch.Signs(), so, se)
	}
	if _, starts := l.via.count(); starts != 1 {
		t.Fatalf("%d runs started", starts)
	}
}

func TestTheOldFlagsAreGone(t *testing.T) {
	for _, flag := range []string{"--service", "--ca", "--cert", "--key"} {
		if code, _, se := cli("inventory", "sync", flag, "x"); code != 2 || !strings.Contains(se, "there is no flag "+flag) {
			t.Errorf("%s: exit %d %q", flag, code, se)
		}
	}
}

// The list is printed first, then the prompt, then the key is touched; the result follows.
func TestAnApprovalPrintsTheListThenAsksForTheTouch(t *testing.T) {
	l := newSyncLab(t)
	id := l.hold(t)
	code, out := both("inventory", "sync", "--approve", id)
	list := strings.Index(out, "Approve list "+id+": 2 devices")
	prompt := strings.Index(out, "Touch your YubiKey to approve 2 devices")
	done := strings.Index(out, "Approved: 2 devices")
	if code != 0 || list < 0 || prompt < list || done < prompt || l.touch.Signs() != 1 {
		t.Fatalf("exit %d, signs %d, at %d %d %d:\n%s", code, l.touch.Signs(), list, prompt, done, out)
	}
	if !strings.Contains(out, "(list "+id+")") {
		t.Fatalf("the prompt does not name the list:\n%s", out)
	}
}

// With --json the prompt goes to standard error and standard output is the result alone.
func TestJSONKeepsThePromptOffStandardOutput(t *testing.T) {
	l := newSyncLab(t)
	id := l.hold(t)
	code, so, se := cli("inventory", "sync", "--approve", id, "--json")
	var res inventory.Result
	if code != 0 || json.Unmarshal([]byte(so), &res) != nil || !strings.Contains(se, "Touch your YubiKey to approve") ||
		strings.Contains(so, "Touch your YubiKey") || strings.Contains(so, "Approve list") {
		t.Fatalf("exit %d\nstdout %s\nstderr %s", code, so, se)
	}
}

// An ID the service doesn't keep, a device not on the list: said before any touch, and no approval is sent.
func TestARefusedApprovalAsksForNoTouchAndSendsNothing(t *testing.T) {
	l := newSyncLab(t)
	id := l.hold(t)
	_, startsBefore := l.via.count()
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--approve", "0000000000000000"}, "port49 inventory sync: there is no list 0000000000000000 any more. A list is kept for a day after it " +
			"changed. See what waits now: port49 inventory sync --dry-run. No touch was asked for\n"},
		{[]string{"--approve", id, "--device", "leaf-70"}, "port49 inventory sync: leaf-70 is not on list " + id + ". No touch was asked for\n"},
	} {
		code, so, se := cli(append([]string{"inventory", "sync"}, c.args...)...)
		if code != 1 || se != c.want || so != "" || l.touch.Signs() != 0 {
			t.Errorf("%v: exit %d, signs %d\nstdout %q\nstderr %q\nwant   %q", c.args, code, l.touch.Signs(), so, se, c.want)
		}
	}
	if _, starts := l.via.count(); starts != startsBefore {
		t.Fatal("a refused approval started a run")
	}
}

// A list that changed after it was shown: the service refuses it after the touch, and the words say that nothing was approved.
func TestAListThatChangedAfterItWasShownIsRefused(t *testing.T) {
	l := newSyncLab(t)
	id := l.hold(t)
	l.via.mu.Lock()
	l.via.startErr = inventory.ErrWrongCount
	l.via.mu.Unlock()
	code, so, se := cli("inventory", "sync", "--approve", id)
	want := "port49 inventory sync: list " + id + " has changed since it was shown to you, so nothing was approved. " +
		"See what waits now: port49 inventory sync --dry-run\n"
	if code != 1 || !strings.HasSuffix(se, want) || !strings.Contains(so, "Approve list "+id) {
		t.Fatalf("exit %d\n%q\n%q", code, so, se)
	}
}

// What is said with each part down, and whether anything was asked for.
func TestWhatThePersonSeesWithEachPartDown(t *testing.T) {
	down := fmt.Errorf("%w: dial tcp 10.0.0.9:8445: connect: connection refused", inventory.ErrNoConnection)
	for _, c := range []struct {
		name   string
		set    func(*syncLab)
		args   []string
		code   int
		want   string
		signed int
	}{
		{"the service is down", func(l *syncLab) { l.via.startErr = down }, nil, 1,
			"port49 inventory sync: the broker can't reach port49-inventory (dial tcp 10.0.0.9:8445: connect: connection refused). No sync was asked for. " +
				"Logins go on with the last list. Root can do the same on the port49-inventory server: sudo port49-inventory sync\n", 0},
		{"the broker is not listed", func(l *syncLab) { l.via.startErr = inventory.ErrNotListed }, nil, 1,
			"port49 inventory sync: port49-inventory doesn't take a sync from this broker. Add the name that port49-inventory's log shows for this broker under brokers: in " +
				"port49-inventory.yaml, then start port49-inventory again\n", 0},
		{"the service is busy", func(l *syncLab) { l.via.startErr = inventory.ErrBusy }, nil, 1,
			"port49 inventory sync: port49-inventory is busy with other syncs. Try again in a minute\n", 0},
		{"the service restarted during the run", func(l *syncLab) { l.via.stateErr = inventory.ErrUnknownRun }, nil, 1,
			"port49 inventory sync: port49-inventory restarted during this sync. What was published stays; an approval may not have been carried out. " +
				"Run the command again\n", 0},
		{"the service stops answering during the run", func(l *syncLab) {
			l.via.stateErr = fmt.Errorf("%w: dial tcp 10.0.0.9:8445: connect: connection refused", inventory.ErrNoConnection)
		}, nil, 1,
			"port49 inventory sync: port49-inventory did not answer while you waited. What was published stays; an approval may not have been carried out. " +
				"Run the command again to see the result\n", 0},
		{"the service is older than the broker", func(l *syncLab) {
			l.via.startErr = fmt.Errorf("the inventory service answered 404 (not_found): %w", inventory.ErrNotFound)
		}, nil, 1,
			"port49 inventory sync: port49-inventory is older than this broker and doesn't know this call. Upgrade port49-inventory to the version of the broker, " +
				"then run the command again\n", 0},
		{"no inventory service", func(l *syncLab) { l.b.Inventory = nil }, nil, 1,
			"port49 inventory sync: this install has no inventory sync: port49 reads its devices from a file. Edit the file, and put it in place\n", 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := newSyncLab(t)
			c.set(l)
			code, so, se := cli(append([]string{"inventory", "sync"}, c.args...)...)
			if code != c.code || se != c.want || so != "" || l.touch.Signs() != c.signed {
				t.Fatalf("exit %d, signs %d\nstdout %q\nstderr %q\nwant   %q", code, l.touch.Signs(), so, se, c.want)
			}
		})
	}
}

// Without the right: the words of the table, no touch, nothing started.
func TestWithoutTheRightNothingIsAskedFor(t *testing.T) {
	withNoQuestion(t)
	m := newMFALabWith(t, true, nil, "", labOpts{}) // alice has no api: right
	t.Setenv("PORT49_TEST_AGENT_SOCKET", m.socket)
	v := &viaBroker{inner: startService(t).broker}
	m.b.Inventory = v
	for _, args := range [][]string{{"inventory", "sync"}, {"inventory", "sync", "--dry-run"}, {"inventory", "sync", "--approve", "3f2a9c01d4e5b678"}} {
		code, so, se := cli(args...)
		want := "port49 inventory sync: refused: you need the right sync_inventory. Ask whoever owns the policy to add it under your subject's api:. " +
			"No touch was asked for\n"
		if code != 1 || se != want || so != "" || m.touch.Signs() != 0 {
			t.Errorf("%v: exit %d\n%q\nwant %q", args, code, se, want)
		}
	}
	if calls, _ := v.count(); calls != 0 {
		t.Fatalf("the service was asked %d times", calls)
	}
}

// The count is of the list that was printed. A list that has fewer devices on the screen than at the service now is refused before the
// touch, and the key signs nothing.
func TestTheCountIsOfTheListThatWasPrinted(t *testing.T) {
	l := newSyncLab(t)
	id := l.hold(t)
	_, startsBefore := l.via.count()
	first := true
	l.via.mu.Lock()
	l.via.waitFn = func(id string) (inventory.Waiting, bool) {
		if !first {
			return inventory.Waiting{}, false
		}
		first = false
		wt, err := l.svc.broker.Waiting(context.Background(), id)
		if err != nil || len(wt.Held) < 2 {
			t.Errorf("the list: %v %+v", err, wt)
		}
		wt.Held = wt.Held[:1] // the screen showed one device
		return wt, true
	}
	l.via.mu.Unlock()
	code, so, se := cli("inventory", "sync", "--approve", id)
	want := "port49 inventory sync: list " + id + " has changed since it was shown to you. See what waits now: port49 inventory sync --dry-run. " +
		"No touch was asked for\n"
	if code != 1 || se != want || !strings.Contains(so, "Approve list "+id+": 1 device") || l.touch.Signs() != 0 {
		t.Fatalf("exit %d, signs %d\n%q\n%q", code, l.touch.Signs(), so, se)
	}
	if _, starts := l.via.count(); starts != startsBefore {
		t.Fatal("a run was started")
	}
}

// A list kept with nothing on it is not a failure: nothing is asked for.
func TestNothingOnTheListWaitsAnyMore(t *testing.T) {
	l := newSyncLab(t)
	l.via.waitFn = func(id string) (inventory.Waiting, bool) { return inventory.Waiting{ID: id}, true }
	code, so, se := cli("inventory", "sync", "--approve", "3f2a9c01d4e5b678")
	if code != 0 || so != "nothing on this list waits any more\n" || se != "" || l.touch.Signs() != 0 {
		t.Fatalf("exit %d\n%q\n%q", code, so, se)
	}
}

func TestWithNoAgentTheCommandSaysToLogIn(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PORT49_TEST_AGENT_SOCKET", filepath.Join(dir, "none.sock"))
	code, so, se := cli("inventory", "sync")
	if code != 1 || so != "" || se != "port49 inventory sync: no agent is running for you; run `port49 login`, then run this again\n" {
		t.Fatalf("exit %d\n%q\n%q", code, so, se)
	}
}

// Every broker down: no sync was asked for, and root has a way.
func TestWithTheBrokerDownNoSyncWasAskedFor(t *testing.T) {
	l := newSyncLab(t)
	l.stop()
	code, so, se := cli("inventory", "sync")
	// The agent may not have noticed yet that its open connection is gone. Then the request was sent on it, and the command says what it
	// knows: the sync may have started. The next one finds no broker.
	if se == "port49 inventory sync: the broker did not answer, and the sync may have started. Run the command again to see the result\n" {
		code, so, se = cli("inventory", "sync")
	}
	want := "port49 inventory sync: the broker at " + l.url + " is unreachable. No sync was asked for. Root can do the same on the " +
		"port49-inventory server: sudo port49-inventory sync\n"
	if code != 1 || so != "" || se != want {
		t.Fatalf("exit %d\n%q\nwant %q", code, se, want)
	}
}

// The broker goes away after the sync began: the sync goes on, and the command says to run it again.
func TestTheBrokerGoingAwayDuringASyncLeavesItRunning(t *testing.T) {
	l := newSyncLab(t)
	once := sync.Once{}
	l.via.onState = func() { once.Do(l.stop) }
	code, so, se := cli("inventory", "sync")
	want := "port49 inventory sync: the broker stopped answering. The sync goes on at port49-inventory. Run the command again to see the result\n"
	if code != 1 || so != "" || se != want {
		t.Fatalf("exit %d\n%q\nwant %q", code, se, want)
	}
}

// Ctrl-C leaves the sync at the service and says so; the exit code is 130.
func TestCtrlCLeavesTheSyncRunning(t *testing.T) {
	l := newSyncLab(t)
	once := sync.Once{}
	l.via.onState = func() {
		once.Do(func() {
			_ = syscall.Kill(os.Getpid(), syscall.SIGINT)
			time.Sleep(300 * time.Millisecond)
		})
	}
	code, _, se := cli("inventory", "sync")
	want := "port49 inventory sync: stopped. The sync goes on at port49-inventory. Run the command again to see the result\n"
	if code != 130 || se != want {
		t.Fatalf("exit %d\n%q\nwant %q", code, se, want)
	}
}

// A directory that is down for a group right is the broker's refusal: it says whom it still lets in.
func TestADirectoryThatIsDownIsSaidInWords(t *testing.T) {
	front := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/v1/inventory/") {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(503)
				fmt.Fprintln(w, `{"error":"directory_unavailable","detail":"no directory server answered"}`)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
	withNoQuestion(t)
	m := newMFALabWith(t, true, nil, "", labOpts{admin: true, front: front})
	t.Setenv("PORT49_TEST_AGENT_SOCKET", m.socket)
	code, so, se := cli("inventory", "sync")
	want := "port49 inventory sync: the directory can't be reached, so the broker can't check your groups. An admin named by principal: " +
		"can run this, or root on the port49-inventory server\n"
	if code != 1 || so != "" || se != want || m.touch.Signs() != 0 {
		t.Fatalf("exit %d\n%q\nwant %q", code, se, want)
	}
}

// Three of eight devices go, and the list is looked at through one broker and approved through another: the run is the service's, the
// touch is the person's at the broker that asked for it, and only the approved devices go.
func TestALookAtOneBrokerAndAnApprovalAtAnother(t *testing.T) {
	first := newSyncLab(t)
	var eight strings.Builder
	for i := 1; i <= 8; i++ {
		fmt.Fprintf(&eight, "  - {name: leaf-%02d, platform: arista_eos, addresses: [10.0.0.%d]}\n", i, i)
	}
	first.svc.writeSource(t, eight.String())
	first.svc.sync(t)
	first.svc.writeSource(t, strings.Join(strings.SplitAfter(eight.String(), "\n")[:5], ""))

	code, out, _ := cli("inventory", "sync", "--dry-run", "--json")
	var res inventory.Result
	if code != 1 || json.Unmarshal([]byte(out), &res) != nil || len(res.HeldRemovals) != 3 {
		t.Fatalf("exit %d: %s", code, out)
	}

	// The second broker is another process in front of the same service, with its own agent and key.
	second := adminLab(t, nil)
	second.b.Inventory = &viaBroker{inner: first.svc.broker}
	code, so, se := cli("inventory", "sync", "--approve", res.HeldID, "--device", "leaf-07")
	if code != 0 || second.touch.Signs() != 1 || first.touch.Signs() != 0 ||
		!strings.Contains(se, "Touch your YubiKey to approve 1 device: leaf-07 (list "+res.HeldID+")") {
		t.Fatalf("exit %d, signs %d and %d\n%s\n%s", code, second.touch.Signs(), first.touch.Signs(), so, se)
	}
	cur := first.svc.syncer.Current().Doc
	inv := string(cur.Inventory)
	if strings.Contains(inv, "leaf-07") || !strings.Contains(inv, "leaf-06") || !strings.Contains(inv, "leaf-08") || len(cur.HeldRemovals) != 2 ||
		len(cur.ApprovedRemovals) != 1 || cur.ApprovedRemovals[0].Device != "leaf-07" {
		t.Fatalf("held %v, approved %v", cur.HeldRemovals, cur.ApprovedRemovals)
	}
}

// A right that is taken away while an approval runs: the person is told that the sync goes on and that its result can't be read now, not
// that no touch was asked for.
func TestARightTakenAwayDuringARunIsSaid(t *testing.T) {
	var polls int
	front := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/v1/inventory/runs/") {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(403)
				fmt.Fprintln(w, `{"error":"api_right_missing","detail":"needs the right"}`)
				polls++
				return
			}
			next.ServeHTTP(w, r)
		})
	}
	withNoQuestion(t)
	m := newMFALabWith(t, true, nil, "", labOpts{admin: true, front: front})
	t.Setenv("PORT49_TEST_AGENT_SOCKET", m.socket)
	m.b.Inventory = &viaBroker{inner: startService(t).broker}
	code, _, se := cli("inventory", "sync")
	want := "port49 inventory sync: your right sync_inventory was taken away while this ran. The sync goes on at port49-inventory, and its result " +
		"can't be read now: look in port49-inventory's log, or run the command again when you have the right\n"
	if code != 1 || se != want {
		t.Fatalf("exit %d\n%q\nwant %q", code, se, want)
	}
}

// resultService answers every run with one result, as port49-inventory would after a source left its file.
type resultService struct{ res inventory.Result }

func (s resultService) Start(context.Context, inventory.RunRequest) (inventory.RunState, error) {
	return inventory.RunState{Run: "0123456789abcdef", State: inventory.RunDone, Result: &s.res}, nil
}
func (s resultService) State(_ context.Context, run string) (inventory.RunState, error) {
	return inventory.RunState{Run: run, State: inventory.RunDone, Result: &s.res}, nil
}
func (s resultService) Waiting(context.Context, string) (inventory.Waiting, error) {
	return inventory.Waiting{}, inventory.ErrUnknownChange
}

// What a person reads through a broker is what port49-inventory's own command prints for the same answer, `sources` and all: the line that
// says a source isn't in port49-inventory.yaml any more needs the field to get through the broker.
func TestTheBrokerPassesTheSourcesOnSoTheOutputIsTheSame(t *testing.T) {
	res := inventory.Result{Outcome: "unchanged", Sequence: 4, HeldID: "83a94fbb50416621", RemovalLimit: 10,
		SourceDevices: map[string]int{"old": 1, "a": 19}, Sources: []string{"a"}, HeldRemovals: []inventory.HeldRemoval{{
			Device: "leaf-02", Source: "old", Reasons: []string{"removed"}, Platform: "arista_eos", Addresses: "10.5.0.2", Note: inventory.NoteOver,
			Why: []string{"no longer in old (3 of 20 devices of old would be gone within an hour; 0 are gone already)"}}}}
	withNoQuestion(t)
	m := newMFALabWith(t, true, nil, "", labOpts{admin: true})
	t.Setenv("PORT49_TEST_AGENT_SOCKET", m.socket)
	m.b.Inventory = resultService{res}
	code, so, se := cli("inventory", "sync")
	var want bytes.Buffer
	wantCode := synccmd.PrintResultAs(&want, res, false, "port49 inventory sync", termstyle.Style{})
	if code != wantCode || so != want.String() || se != "" || !strings.Contains(so, "old isn't in port49-inventory.yaml any more") {
		t.Fatalf("exit %d, want %d\n%s\nwant\n%s\n%s", code, wantCode, so, want.String(), se)
	}
}
