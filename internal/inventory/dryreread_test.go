package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/admission"
)

// changedFile is a Reread for a file that now gives the sources src and the limit percent.
func changedFile(src Source, percent int) func() (Reread, error) {
	return func() (Reread, error) {
		return Reread{Sources: []Source{src}, MaxRemovedPercent: percent, MaxConnectionChanges: 3}, nil
	}
}

// The file is edited after the start: the dry run shows what the edited file would do after a restart, says so, and a real sync still
// uses the file that the service started with.
func TestADryRunReadsTheEditedFileAndSaysSo(t *testing.T) {
	rig := newSyncRig(t, siteSyncPolicy, inSite(20, 0, ""))
	rig.sync(t)
	edited := &memSource{name: "a", inv: inSite(20, 3, "lab")} // the edited map gives three devices another site
	rig.s.Reread = changedFile(edited, 10)
	dry := rig.s.Preview(t.Context())
	if !strings.Contains(dry.ConfigChanged, "port49-inventory.yaml or a secret it names has changed since the service started; this is what it would do after a restart") {
		t.Fatalf("no line about the file: %+v", dry)
	}
	if edited.reads == 0 || len(dry.Changes) == 0 && len(dry.NoAccess) == 0 && len(dry.HeldRemovals) == 0 {
		t.Fatalf("the edited file's source was not read, or showed nothing: reads %d, %+v", edited.reads, dry)
	}
	body, _ := json.Marshal(dry)
	if !strings.Contains(string(body), `"config_changed"`) {
		t.Errorf("not in the JSON: %s", body)
	}
	// Nothing changes until the restart.
	if res := rig.sync(t); res.ConfigChanged != "" || edited.reads != 1 {
		t.Fatalf("a sync uses the file of the start: %q, edited source read %d times", res.ConfigChanged, edited.reads)
	}
}

// A file that is the same as at the start is no news, and a dry run prints what it printed before.
func TestADryRunOfAnUnchangedFileSaysNothingAboutIt(t *testing.T) {
	rig := newSyncRig(t, siteSyncPolicy, inSite(20, 0, ""))
	rig.sync(t)
	rig.s.Reread = func() (Reread, error) { return Reread{Same: true}, nil }
	if dry := rig.s.Preview(t.Context()); dry.ConfigChanged != "" {
		t.Fatalf("%q", dry.ConfigChanged)
	}
}

// A file that can't be loaded now: the dry run uses the config of the start and says what is wrong.
func TestADryRunOfAFileThatCannotBeLoadedUsesTheStartAndSaysWhy(t *testing.T) {
	rig := newSyncRig(t, siteSyncPolicy, inSite(20, 0, ""))
	rig.sync(t)
	rig.s.Reread = func() (Reread, error) { return Reread{}, errors.New("sync[0].map: no such field") }
	dry := rig.s.Preview(t.Context())
	if !strings.Contains(dry.ConfigChanged, "can't be loaded now (sync[0].map: no such field)") ||
		!strings.Contains(dry.ConfigChanged, "this is what the service does with the file it started with") {
		t.Fatalf("%q", dry.ConfigChanged)
	}
}

// The list that a dry run of an edited file shows is not kept for approval: the running service would judge an approval with the old file.
func TestTheListOfADryRunOfAnEditedFileIsNotKept(t *testing.T) {
	rig := newSyncRig(t, siteSyncPolicy, inSite(20, 0, ""))
	rig.sync(t)
	rig.s.Reread = changedFile(&memSource{name: "a", inv: admission.Inventory{Devices: inSite(20, 0, "").Devices[:5]}}, 10) // 15 of 20 go
	dry := rig.s.Preview(t.Context())
	if len(dry.HeldRemovals) == 0 || dry.HeldID == "" {
		t.Fatalf("the edited file should hold removals: %+v", dry)
	}
	if _, err := rig.s.Approve(t.Context(), "user:alice@example.com", dry.HeldID, nil); err == nil {
		t.Fatal("the ID of a dry run of an edited file is approved before the restart")
	}
}

// The sentence about the ID is there only when a list with an ID follows.
func TestTheIDSentenceIsOnlyForAListWithAnID(t *testing.T) {
	rig := newSyncRig(t, siteSyncPolicy, inSite(20, 0, ""))
	rig.sync(t)
	rig.s.Reread = changedFile(&memSource{name: "a", inv: inSite(20, 0, "")}, 10) // an edited limit, nothing waits
	dry := rig.s.Preview(t.Context())
	if !dry.ConfigEdited || strings.Contains(dry.ConfigChanged, "The ID below") || dry.HeldID != "" {
		t.Fatalf("no list waits, so no sentence about an ID: %+v", dry)
	}
	rig.s.Reread = changedFile(&memSource{name: "a", inv: inSite(20, 3, "lab")}, 10)
	dry = rig.s.Preview(t.Context())
	if dry.HeldID != "" && !strings.Contains(dry.ConfigChanged, "The ID below can't be approved before the restart") {
		t.Fatalf("a list with an ID waits: %+v", dry)
	}
}

// A source that hung past its timeout is not asked again until its call returns. An edited file may have corrected that source, and a dry
// run of the edited file asks the corrected one; a dry run of a file that is not edited still waits as the service does.
func TestADryRunOfAnEditedFileAsksASourceThatHungBeforeItWasCorrected(t *testing.T) {
	defer func(g time.Duration) { fetchGrace = g }(fetchGrace)
	fetchGrace = 20 * time.Millisecond
	rig := newSyncRig(t, siteSyncPolicy, inSite(20, 0, ""))
	stuck := &stuckSource{name: "a", release: make(chan struct{}), inv: inSite(20, 0, "")}
	defer close(stuck.release)
	rig.s.Sources, rig.s.Timeout = []Source{stuck}, 50*time.Millisecond
	if res := rig.sync(t); res.Outcome != OutcomeFailed {
		t.Fatalf("the source did not hang: %+v", res)
	}
	// the same file: the dry run waits as the service does
	rig.s.Reread = func() (Reread, error) { return Reread{Same: true}, nil }
	if dry := rig.s.Preview(t.Context()); !strings.Contains(fmt.Sprintf("%+v", dry), "it is not asked again until it does") {
		t.Fatalf("an unchanged file's dry run asked a source that is still out: %+v", dry)
	}
	// the edited file names a corrected source of the same name
	corrected := &memSource{name: "a", inv: inSite(20, 3, "lab")}
	rig.s.Reread = changedFile(corrected, 10)
	dry := rig.s.Preview(t.Context())
	if corrected.reads == 0 || strings.Contains(fmt.Sprintf("%+v", dry), "not asked again") {
		t.Fatalf("the corrected source was asked %d times: %+v", corrected.reads, dry)
	}
}

// The policy decides the keys, so a dry run of an edited policy_file reads that file; and an edited sync_timeout bounds the dry run.
func TestADryRunUsesTheEditedPolicyFileAndSyncTimeout(t *testing.T) {
	rig := newSyncRig(t, siteSyncPolicy, inSite(20, 0, ""))
	rig.sync(t)
	edited := &memSource{name: "a", inv: inSite(20, 3, "lab")} // three devices leave site dc1
	rig.s.Reread = changedFile(edited, 10)
	before := rig.s.Preview(t.Context())
	if len(before.HeldRemovals) != 3 {
		t.Fatalf("under the running policy the three devices that leave site dc1 wait: %+v", before)
	}
	// a policy that serves every device: the move takes none out of scope
	other := filepath.Join(rig.dir, "policy-new.yaml")
	if err := os.WriteFile(other, []byte(syncPolicy), 0o600); err != nil {
		t.Fatal(err)
	}
	rig.s.Reread = func() (Reread, error) {
		rr, _ := changedFile(edited, 10)()
		rr.PolicyFile = other
		return rr, nil
	}
	if after := rig.s.Preview(t.Context()); len(after.HeldRemovals) != 0 {
		t.Fatalf("the dry run kept the running policy_file: %+v", after)
	}
	// the running policy_file is unchanged
	if rig.s.PolicyFile == other {
		t.Fatal("the dry run changed the service's policy_file")
	}
}

func TestADryRunBoundedByTheEditedSyncTimeout(t *testing.T) {
	defer func(g time.Duration) { fetchGrace = g }(fetchGrace)
	fetchGrace = 20 * time.Millisecond
	rig := newSyncRig(t, siteSyncPolicy, inSite(20, 0, ""))
	rig.sync(t)
	rig.s.Timeout = time.Hour // the service's own
	stuck := &stuckSource{name: "a", release: make(chan struct{}), inv: inSite(20, 0, "")}
	defer close(stuck.release)
	rig.s.Reread = func() (Reread, error) {
		return Reread{Sources: []Source{stuck}, MaxRemovedPercent: 10, MaxConnectionChanges: 3, Timeout: 50 * time.Millisecond}, nil
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second) // a dry run that keeps the service's hour ends here
	defer cancel()
	start := time.Now()
	dry := rig.s.Preview(ctx)
	if time.Since(start) > 3*time.Second || !strings.Contains(fmt.Sprintf("%+v", dry), "sync_timeout (50ms)") {
		t.Fatalf("the dry run kept the service's timeout: %s, %+v", time.Since(start), dry)
	}
}

// The dry run of an edited file uses the edited removal limit: 5 of 20 devices going is held by a limit of 10 percent and let through by one of 50,
// and the service's own limit stays the one it started with.
func TestADryRunUsesTheEditedRemovalLimit(t *testing.T) {
	rig := newSyncRig(t, siteSyncPolicy, inSite(20, 0, ""))
	rig.sync(t)
	five := &memSource{name: "a", inv: admission.Inventory{Devices: inSite(20, 0, "").Devices[:15]}}
	rig.s.Reread = changedFile(five, 50)
	if dry := rig.s.Preview(t.Context()); len(dry.HeldRemovals) != 0 || dry.HeldID != "" {
		t.Fatalf("the edited limit of 50 percent lets 5 of 20 go: %+v", dry)
	}
	rig.s.Reread = changedFile(five, 10)
	if dry := rig.s.Preview(t.Context()); len(dry.HeldRemovals) != 5 {
		t.Fatalf("the limit of 10 percent holds 5 of 20: %+v", dry)
	}
	if rig.s.MaxRemovedPercent != 10 {
		t.Fatal("the dry run changed the service's limit")
	}
}

// The filter lines of a dry run of an edited file are the edited file's, not the lines the service started with.
func TestADryRunShowsTheEditedFilterLines(t *testing.T) {
	rig := newSyncRig(t, siteSyncPolicy, inSite(20, 0, ""))
	rig.s.FilterLines = []string{"source a reads the devices that have the tag \"port49\" (the default; filter.tags changes it)"}
	rig.sync(t)
	rig.s.Reread = func() (Reread, error) {
		return Reread{Sources: []Source{&memSource{name: "a", inv: inSite(20, 0, "")}}, MaxRemovedPercent: 10, MaxConnectionChanges: 3,
			FilterLines: []string{"source a reads the devices that have the tag \"lab\""}}, nil
	}
	dry := rig.s.Preview(t.Context())
	got := strings.Join(dry.Filters, "|")
	if !strings.Contains(got, `the tag "lab"`) || strings.Contains(got, `the tag "port49"`) {
		t.Fatalf("filter lines: %q", got)
	}
	rig.s.Reread = func() (Reread, error) { return Reread{Same: true}, nil }
	if got := strings.Join(rig.s.Preview(t.Context()).Filters, "|"); !strings.Contains(got, `the tag "port49"`) {
		t.Fatalf("a file that is the same shows the lines of the start: %q", got)
	}
}

// An edited sync_timeout of an hour must not keep the service busy that long: the command gives up after CommandWait, so the dry run stops
// there, and says in plain words that it is the cap and not the file's timeout that ended it.
func TestADryRunStopsAtTheLongestWaitAndSaysSo(t *testing.T) {
	defer func(g time.Duration) { fetchGrace = g }(fetchGrace)
	defer func(m time.Duration) { DryRunMax = m }(DryRunMax)
	fetchGrace, DryRunMax = 20*time.Millisecond, 80*time.Millisecond
	if CommandWait != 6*time.Minute {
		t.Fatalf("CommandWait %s", CommandWait)
	}
	rig := newSyncRig(t, siteSyncPolicy, inSite(20, 0, ""))
	rig.sync(t)
	stuck := &stuckSource{name: "a", release: make(chan struct{}), inv: inSite(20, 0, "")}
	defer close(stuck.release)
	rig.s.Reread = func() (Reread, error) {
		return Reread{Sources: []Source{stuck}, MaxRemovedPercent: 10, MaxConnectionChanges: 3, Timeout: time.Hour}, nil
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	start := time.Now()
	dry := rig.s.Preview(ctx)
	if time.Since(start) > 3*time.Second {
		t.Fatalf("the dry run waited for the edited hour: %s", time.Since(start))
	}
	for _, want := range []string{"within 80ms, the longest a dry run waits (sync_timeout in the file is 1h0m0s)"} {
		if !strings.Contains(dry.Reason, want) {
			t.Fatalf("the reason does not say %q: %s", want, dry.Reason)
		}
	}
	// a timeout under the cap is the file's own and is said as it is
	rig.s.Reread = func() (Reread, error) {
		return Reread{Sources: []Source{stuck}, MaxRemovedPercent: 10, MaxConnectionChanges: 3, Timeout: 40 * time.Millisecond}, nil
	}
	if dry := rig.s.Preview(ctx); strings.Contains(dry.Reason, "longest a dry run waits") || !strings.Contains(dry.Reason, "sync_timeout (40ms)") {
		t.Fatalf("a timeout under the cap: %s", dry.Reason)
	}
}
