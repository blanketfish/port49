package synccmd

import (
	"bytes"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/inventory"
)

func TestPrintResultSaysWhenNobodyCanLogInToADeviceAnyMore(t *testing.T) {
	for _, dry := range []bool{false, true} {
		var out bytes.Buffer
		res := inventory.Result{Outcome: "published", Sequence: 2, Bundle: "sha256:abc", Summary: "1 changed", DryRun: dry,
			NoAccess: []string{"mx1"}}
		if code := PrintResult(&out, res, false); code != 0 ||
			!strings.Contains(out.String(), "! nobody can log in to mx1 any more: no scope with a grant selects it now") {
			t.Fatalf("dry run %v, exit %d:\n%s", dry, code, out.String())
		}
	}
	var out bytes.Buffer
	PrintResult(&out, inventory.Result{Outcome: "published", Sequence: 2, Bundle: "sha256:abc", Summary: "1 changed"}, false)
	if strings.Contains(out.String(), "nobody can log in") {
		t.Fatalf("a sync that left nobody without a grant said it:\n%s", out.String())
	}
}

func TestADryRunPrintsWhatTheSourcesWouldSay(t *testing.T) {
	for _, outcome := range []string{"published", "unchanged"} {
		res := inventory.Result{Outcome: outcome, DryRun: true, Summary: "s", SourceNotes: []string{"source a: the name \"dc1\" is used by 2 locations"}}
		var out strings.Builder
		PrintResult(&out, res, false)
		if n := strings.Count(out.String(), "  source a: the name \"dc1\" is used by 2 locations\n"); n != 1 {
			t.Errorf("%s: %q", outcome, out.String())
		}
	}
}

func TestAFailedDryRunStillSaysWhichTagIsInForce(t *testing.T) {
	var out bytes.Buffer
	res := inventory.Result{Outcome: "failed", DryRun: true, Reason: "no device",
		Filters: []string{`source nb reads the devices that have the tag "port49" (the default; filter.tags changes it)`}}
	PrintResult(&out, res, false)
	if !strings.HasPrefix(out.String(), `source nb reads the devices that have the tag "port49" (the default`) {
		t.Fatalf("%s", out.String())
	}
}
