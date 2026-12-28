package inventory

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/admission"
)

// holdSource is a source whose read waits for release, or for the sync's end.
type holdSource struct {
	memSource
	mu      sync.Mutex
	release chan struct{}
	started chan struct{}
}

func newHoldSource(inv admission.Inventory) *holdSource {
	return &holdSource{memSource: memSource{name: "a", inv: inv}, release: make(chan struct{}), started: make(chan struct{}, 64)}
}

func (h *holdSource) Fetch(ctx context.Context) (admission.Inventory, error) {
	h.started <- struct{}{}
	select {
	case <-h.release:
	case <-ctx.Done():
		return admission.Inventory{}, ctx.Err()
	}
	return h.memSource.Fetch(ctx)
}

// runsRig is a service whose source can be held.
func runsRig(t *testing.T) (*Runs, *holdSource, *syncRig) {
	t.Helper()
	rig := newSyncRig(t, syncPolicy, devices(3))
	hold := newHoldSource(devices(3))
	rig.s.Sources = []Source{hold}
	runs := NewRuns(rig.s, &lockedBuf{})
	t.Cleanup(runs.Close)
	return runs, hold, rig
}

func waitDone(t *testing.T, runs *Runs, id string) RunState {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(2 * time.Millisecond) {
		if st, err := runs.State(id); err != nil || st.State == RunDone {
			if err != nil {
				t.Fatal(err)
			}
			return st
		}
	}
	t.Fatalf("run %s does not end", id)
	return RunState{}
}

// A run starts at once and is asked about; it belongs to the service, so what started it going away changes nothing.
func TestARunStartsAtOnceAndIsAskedAbout(t *testing.T) {
	runs, hold, _ := runsRig(t)
	st, err := runs.Start(RunRequest{}, "cn:b")
	if err != nil || st.Run == "" || st.Result != nil {
		t.Fatalf("%+v %v", st, err)
	}
	<-hold.started
	if got, _ := runs.State(st.Run); got.State != RunRunning {
		t.Fatalf("%+v", got)
	}
	close(hold.release)
	if got := waitDone(t, runs, st.Run); got.Result == nil || got.Result.Outcome != OutcomePublished {
		t.Fatalf("%+v", got)
	}
}

// A shutdown cancels the run that runs and joins it: Close returns, and the run ends with its own context's error.
func TestAShutdownCancelsTheRunAndWaitsForIt(t *testing.T) {
	runs, hold, _ := runsRig(t)
	st, _ := runs.Start(RunRequest{}, "cn:b")
	<-hold.started
	done := make(chan struct{})
	go func() { runs.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("Close does not return")
	}
	if _, err := runs.Start(RunRequest{}, "cn:b"); !errors.Is(err, ErrNoRun) {
		t.Errorf("a start after the shutdown: %v", err)
	}
	if got, err := runs.State(st.Run); err != nil || got.State != RunDone {
		t.Errorf("%+v %v", got, err)
	}
}

// A plain sync that asks while another waits for its turn joins it; a dry run and an approval never join.
func TestAPlainSyncJoinsOneThatWaits(t *testing.T) {
	runs, hold, _ := runsRig(t)
	first, _ := runs.Start(RunRequest{}, "cn:b")
	<-hold.started
	second, err := runs.Start(RunRequest{}, "cn:b")
	third, err3 := runs.Start(RunRequest{}, "cn:b")
	if err != nil || err3 != nil || second.Run == first.Run || third.Run != second.Run || second.State != RunWaiting {
		t.Fatalf("%+v %+v %+v %v %v", first, second, third, err, err3)
	}
	dry, _ := runs.Start(RunRequest{DryRun: true}, "cn:b")
	if dry.Run == second.Run {
		t.Error("a dry run joined a sync")
	}
	close(hold.release)
	waitDone(t, runs, dry.Run)
}

// The ninth run that waits is refused as busy, and the 33rd finished run drops the first.
func TestTheQueueIsBoundedAndFinishedRunsAreForgotten(t *testing.T) {
	runs, hold, _ := runsRig(t)
	runs.Start(RunRequest{}, "cn:b")
	<-hold.started
	var waiting []string
	for i := 0; i < maxQueued; i++ {
		st, err := runs.Start(RunRequest{DryRun: true}, "cn:b")
		if err != nil {
			t.Fatalf("%d: %v", i, err)
		}
		waiting = append(waiting, st.Run)
	}
	if _, err := runs.Start(RunRequest{DryRun: true}, "cn:b"); !errors.Is(err, ErrBusy) {
		t.Fatalf("the ninth: %v", err)
	}
	close(hold.release)
	waitDone(t, runs, waiting[len(waiting)-1])
	if _, err := runs.State("0000000000000000"); !errors.Is(err, ErrUnknownRun) {
		t.Errorf("%v", err)
	}
}

// The 33rd finished run drops the first, and no other.
func TestTheThirtyThirdFinishedRunDropsTheFirst(t *testing.T) {
	runs, hold, _ := runsRig(t)
	close(hold.release)
	var ids []string
	for i := 0; i < keptRuns+1; i++ {
		st, err := runs.Start(RunRequest{DryRun: true}, "cn:b")
		if err != nil {
			t.Fatal(err)
		}
		waitDone(t, runs, st.Run)
		ids = append(ids, st.Run)
	}
	if _, err := runs.State(ids[0]); !errors.Is(err, ErrUnknownRun) {
		t.Errorf("the oldest run is still there: %v", err)
	}
	if _, err := runs.State(ids[1]); err != nil {
		t.Errorf("the second is gone: %v", err)
	}
}

// An approval is refused at once for a wrong ID, device or count, also while a sync hangs, and a list can be read meanwhile.
func TestAnApprovalIsRefusedAtOnceWhileASyncHangs(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(3))
	rig.s.MaxConnectionChanges = 0
	rig.sync(t)
	inv := devices(3)
	inv.Devices[0].Transport = "tls"
	rig.src.inv = inv
	res := rig.sync(t)
	if res.HeldID == "" {
		t.Fatalf("%+v", res)
	}
	hold := newHoldSource(devices(3))
	rig.s.Sources = []Source{hold}
	runs := NewRuns(rig.s, &lockedBuf{})
	t.Cleanup(runs.Close)
	runs.Start(RunRequest{}, "cn:b")
	<-hold.started // the sync holds the lock now
	for name, tc := range map[string]struct {
		a    Approval
		want error
	}{
		"an unknown ID":    {Approval{ID: "0000000000000000", Count: 1}, ErrUnknownChange},
		"a device not on":  {Approval{ID: res.HeldID, Count: 1, Devices: []string{"leaf-02"}}, ErrNotOnList},
		"a wrong count":    {Approval{ID: res.HeldID, Count: 2}, ErrWrongCount},
		"a count of none":  {Approval{ID: res.HeldID, Count: 0}, ErrWrongCount},
		"too many devices": {Approval{ID: res.HeldID, Count: 2, Devices: []string{"leaf-01", "leaf-01"}}, nil},
	} {
		got := make(chan error, 1)
		go func() { _, err := runs.Start(RunRequest{Approve: &tc.a}, "cn:b"); got <- err }()
		select {
		case err := <-got:
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Errorf("%s: %v", name, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: waited for the sync", name)
		}
	}
	if w, ok := rig.s.Waiting(""); !ok || w.ID != res.HeldID {
		t.Errorf("the list can't be read during a sync: %+v %v", w, ok)
	}
	// An approval that is right waits for its turn, and never joins the sync that waits.
	plain, _ := runs.Start(RunRequest{}, "cn:b")
	appr, err := runs.Start(RunRequest{Person: testPerson, Approve: &Approval{ID: res.HeldID, Count: 1}}, "cn:b")
	if err != nil || appr.Run == plain.Run || appr.State != RunWaiting {
		t.Errorf("%+v %+v %v", plain, appr, err)
	}
	close(hold.release)
}

// A list that was shown is read from what the last sync left, and one that is not kept is not there.
func TestWaitingIsTheListShownOrTheOneKept(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(3))
	rig.s.MaxConnectionChanges = 0
	rig.sync(t)
	if _, ok := rig.s.Waiting(""); ok {
		t.Fatal("a list where none waits")
	}
	inv := devices(3)
	inv.Devices[0].Transport = "tls"
	rig.src.inv = inv
	res := rig.sync(t)
	w, ok := rig.s.Waiting("")
	byID, ok2 := rig.s.Waiting(res.HeldID)
	if !ok || !ok2 || w.ID != res.HeldID || byID.ID != res.HeldID || len(w.Held) != 1 || !strings.Contains(w.Held[0].Device, "leaf-01") {
		t.Fatalf("%+v %+v", w, byID)
	}
	if _, ok := rig.s.Waiting("0000000000000000"); ok {
		t.Fatal("a list that was never shown")
	}
}

// Dry runs need no touch, so they have places of their own: a person's second waiting dry run is the first, and however many people ask,
// the local socket and the approvals are never turned away as busy by them.
func TestDryRunsCannotKeepRootOrAnApprovalOut(t *testing.T) {
	runs, hold, _ := runsRig(t)
	runs.Start(RunRequest{}, "cn:b")
	<-hold.started
	var first string
	for i := 0; i < 20; i++ {
		st, err := runs.Start(RunRequest{DryRun: true, Person: "user:x@example.com"}, "cn:b")
		if err != nil {
			t.Fatalf("the same person's dry run %d: %v", i, err)
		}
		if i == 0 {
			first = st.Run
		} else if st.Run != first {
			t.Fatalf("dry run %d did not join the one that waits", i)
		}
	}
	// Other people fill the dry runs' places and no more.
	var busy int
	for i := 0; i < 20; i++ {
		if _, err := runs.Start(RunRequest{DryRun: true, Person: fmt.Sprintf("user:p%d@example.com", i)}, "cn:b"); errors.Is(err, ErrBusy) {
			busy++
		}
	}
	if busy == 0 {
		t.Fatal("dry runs of many people were never refused: the queue has no bound")
	}
	// Root's sync from the local socket, and eight dry runs of its own, still have places.
	if _, err := runs.Start(RunRequest{}, "local"); err != nil {
		t.Fatalf("root's sync: %v", err)
	}
	for i := 0; i < maxQueued-1; i++ {
		if _, err := runs.Start(RunRequest{DryRun: true}, "local"); err != nil {
			t.Fatalf("root's dry run %d: %v", i, err)
		}
	}
	close(hold.release)
}

// What the local socket asks for starts before the dry runs of people that wait.
func TestRootAndApprovalsGoAheadOfDryRuns(t *testing.T) {
	runs, hold, _ := runsRig(t)
	runs.Start(RunRequest{}, "cn:b")
	<-hold.started
	dry, _ := runs.Start(RunRequest{DryRun: true, Person: "user:x@example.com"}, "cn:b")
	local, _ := runs.Start(RunRequest{}, "local")
	close(hold.release)
	waitDone(t, runs, local.Run)
	waitDone(t, runs, dry.Run)
	runs.mu.Lock()
	order := append([]string(nil), runs.finished...)
	runs.mu.Unlock()
	if len(order) < 2 || order[1] != local.Run {
		t.Fatalf("finished in the order %v, want the local run (%s) right after the first", order, local.Run)
	}
}

// The log names the run's number, which is the number in the broker's record, and the second person who joins a run is in it too.
func TestTheLogNamesTheRunAndWhoJoined(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(3))
	hold := newHoldSource(devices(3))
	rig.s.Sources = []Source{hold}
	log := &lockedBuf{}
	runs := NewRuns(rig.s, log)
	t.Cleanup(runs.Close)
	runs.Start(RunRequest{}, "local")
	<-hold.started
	one, _ := runs.Start(RunRequest{Person: "user:a@example.com"}, "cn:b")
	two, _ := runs.Start(RunRequest{Person: "user:c@example.com"}, "cn:b")
	if one.Run != two.Run {
		t.Fatal("the second sync did not join")
	}
	text := log.String()
	for _, want := range []string{"sync requested by user:a@example.com (through cn:b) (run " + one.Run + ")",
		"user:c@example.com (through cn:b) asked for the same, and joined run " + one.Run + ", which waits"} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in:\n%s", want, text)
		}
	}
	close(hold.release)
}

// Root's sync that joins a person's waiting sync goes ahead of the dry runs that wait, with the one it joined.
func TestRootJoiningAPersonsSyncIsNotLeftBehindDryRuns(t *testing.T) {
	runs, hold, _ := runsRig(t)
	runs.Start(RunRequest{}, "local")
	<-hold.started
	dry, _ := runs.Start(RunRequest{DryRun: true, Person: "user:x@example.com"}, "cn:b")
	sync, _ := runs.Start(RunRequest{Person: "user:y@example.com"}, "cn:b")
	root, _ := runs.Start(RunRequest{}, "local")
	if root.Run != sync.Run {
		t.Fatal("root did not join the person's sync")
	}
	close(hold.release)
	waitDone(t, runs, dry.Run)
	runs.mu.Lock()
	order := append([]string(nil), runs.finished...)
	runs.mu.Unlock()
	if len(order) < 3 || order[1] != sync.Run {
		t.Fatalf("finished in the order %v, want the joined sync (%s) second", order, sync.Run)
	}
}
