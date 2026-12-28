package inventory

import (
	"encoding/json"
	"errors"
	"fmt"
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
	if !strings.Contains(dry.ConfigChanged, "port49-inventory.yaml has changed since the service started; this is what it would do after a restart") {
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
