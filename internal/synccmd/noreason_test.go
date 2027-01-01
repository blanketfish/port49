package synccmd

import (
	"bytes"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/inventory"
	"github.com/blanketfish/port49/internal/termstyle"
)

// A removal the answer gives with no reason is printed as a change, not a crash.
func TestARemovalWithNoReasonIsPrintedAsAChange(t *testing.T) {
	for _, dry := range []bool{true, false} {
		res := inventory.Result{HeldID: "0123456789abcdef", DryRun: dry, Outcome: inventory.OutcomeUnchanged, RemovalLimit: 2,
			HeldRemovals: []inventory.HeldRemoval{{Device: "leaf-01", Source: "lab", Platform: "arista_eos"}}}
		var out bytes.Buffer
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("dry run %v: it crashed: %v", dry, r)
				}
			}()
			PrintResultAs(&out, res, false, "port49 inventory sync", termstyle.New(&out, func(string) string { return "" }))
		}()
		if !strings.Contains(out.String(), "change") || !strings.Contains(out.String(), "leaf-01") {
			t.Errorf("dry run %v: the device is not listed as a change:\n%s", dry, out.String())
		}
	}
}

// What an approval did lists a device with no reason as changed.
func TestAnApprovedRemovalWithNoReasonIsListedAsChanged(t *testing.T) {
	res := inventory.Result{Outcome: inventory.OutcomeUnchanged, RemovalLimit: 2,
		ApprovedRemovals: []inventory.HeldRemoval{{Device: "leaf-01", Source: "lab"}}}
	var out bytes.Buffer
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("it crashed: %v", r)
		}
	}()
	PrintResultAs(&out, res, false, "port49 inventory sync", termstyle.New(&out, func(string) string { return "" }))
	if !strings.Contains(out.String(), "  changed  leaf-01\n") {
		t.Fatalf("the device is not listed as changed:\n%s", out.String())
	}
}
