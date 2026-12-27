package inventory

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/bundle"
)

// noisy is a source whose dry-run copy says a line to the log it is given when it is read, as sot.Source does for a name that two
// places share.
type noisy struct {
	*memSource
	log io.Writer
}

func (n noisy) Fetch(ctx context.Context) (admission.Inventory, error) {
	if n.log != nil {
		fmt.Fprintf(n.log, "port49-inventory: source a: the name \"dc1\" is used by more than one place\n")
	}
	return n.memSource.Fetch(ctx)
}

func (n noisy) DryCopy(log io.Writer) Source { return noisy{n.memSource, log} }

// A dry run carries what the sources would say that is new, and a sync says nothing of it to the log of the dry run.
func TestADryRunCarriesWhatTheSourcesWouldSay(t *testing.T) {
	rig := newHoldRig(t, 3)
	rig.s.Sources = []Source{noisy{memSource: rig.src}}
	res := rig.s.Preview(context.Background())
	if !res.DryRun || len(res.SourceNotes) != 1 || res.SourceNotes[0] != `source a: the name "dc1" is used by more than one place` {
		t.Errorf("%+v", res.SourceNotes)
	}
}

// Two sites of one name stop that source's sync: the list in force stays, the sync is said to fail, and the first sync, which has no
// list in force, says why in the dry run.
func TestASharedSiteNameFailsTheSyncAndKeepsTheLastList(t *testing.T) {
	rig := newHoldRig(t, 5)
	before := rig.s.Current().Raw
	rig.src.err = errors.New(`map.site: the name of more than one place in Nautobot is the same, "room" (2 places: in emea, in apac), so port49 can't tell which one a device is in, and this sync changed nothing`)
	res := rig.sync(t)
	if res.Outcome != OutcomeFailed || res.Sequence != 1 || !bytes.Equal(rig.s.Current().Raw, before) {
		t.Fatalf("%+v", res)
	}
	if !strings.Contains(res.Reason, `the name of more than one place`) {
		t.Errorf("the reason: %q", res.Reason)
	}
	// The devices in force are the ones with the site they had, so a scope that matches it, a deny or a second factor, still selects them.
	_, inv, err := bundle.Open(rig.s.Current().Raw, rig.pubs())
	if err != nil || len(inv.Devices) != 5 {
		t.Fatalf("%d devices, %v", len(inv.Devices), err)
	}
	for _, d := range inv.Devices {
		if d.Attributes["site"] != "room" {
			t.Errorf("%s: site %q", d.Name, d.Attributes["site"])
		}
	}
	// A dry run says it too.
	dry := rig.s.Preview(context.Background())
	if dry.Outcome != OutcomeFailed || !strings.Contains(dry.Reason, `"room" (2 places`) {
		t.Errorf("%+v", dry)
	}
	t.Log(dry.Reason)
	_ = fmt.Sprint
}
